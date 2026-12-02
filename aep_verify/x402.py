"""x402 payer authorization (§3.9.11 rule 7): v1.0.3 as published and the upstream #108 wording.

Not a conformance claim. v1.0.3 rule 7 says: when `scheme` is `exact` and the normalized
`network` starts with `eip155:`, recover the EIP-712 signer from `x402_payment_signature` and
assert it equals `payer`. Upstream #108 (A-Comm-Tech/a-comm-evidence-protocol) showed that this
cannot pass for contract payers (EIP-1271), counterfactual payers (ERC-6492) or the `erc7710`
transfer method, and the editor proposed this wording on 2026-11-13:

* rule 7 applies only to the `eip3009` and `permit2` transfer methods with a 65-byte signature;
* equal: `verified`;
* not equal, and the verifier established that `payer` had no contract code at the block of
  `transaction_hash`: `failed`;
* not equal, and `payer` had contract code at that block: `unverifiable` / `no_rule`;
* not equal in any other case: `unverifiable` / `state_unavailable` (a new reason);
* any other transfer method or signature form: `unverifiable` / `no_rule`.

`allow_eip2098=True` adds the 64-byte compact Permit2 signature the reporter suggested.

Chain state is an input. This module never queries a chain: whether `payer` had code at the
settlement block is supplied by the caller (`payer_has_code`), and `None` means unknown.

Keccak-256, secp256k1 recovery, RFC 6979 signing and EIP-712 hashing are implemented here in
pure Python so the package keeps its single dependency. They are for verifying and building test
vectors, not for protecting secrets: nothing here is constant-time.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

# --------------------------------------------------------------------------------------------
# Keccak-256 (the pre-FIPS padding Ethereum uses; hashlib.sha3_256 is a different function)
# --------------------------------------------------------------------------------------------

_MASK64 = (1 << 64) - 1


def _rol(value: int, shift: int) -> int:
    shift %= 64
    return ((value << shift) | (value >> (64 - shift))) & _MASK64


def _keccak_f(lanes: list[list[int]]) -> list[list[int]]:
    """Keccak-f[1600] on lanes[x][y], following the Keccak team's compact reference."""
    lfsr = 1
    for _ in range(24):
        c = [lanes[x][0] ^ lanes[x][1] ^ lanes[x][2] ^ lanes[x][3] ^ lanes[x][4] for x in range(5)]
        d = [c[(x + 4) % 5] ^ _rol(c[(x + 1) % 5], 1) for x in range(5)]
        lanes = [[lanes[x][y] ^ d[x] for y in range(5)] for x in range(5)]
        x, y = 1, 0
        current = lanes[x][y]
        for t in range(24):
            x, y = y, (2 * x + 3 * y) % 5
            current, lanes[x][y] = lanes[x][y], _rol(current, (t + 1) * (t + 2) // 2)
        for y in range(5):
            row = [lanes[x][y] for x in range(5)]
            for x in range(5):
                lanes[x][y] = row[x] ^ ((~row[(x + 1) % 5]) & row[(x + 2) % 5])
        for j in range(7):
            lfsr = ((lfsr << 1) ^ ((lfsr >> 7) * 0x71)) % 256
            if lfsr & 2:
                lanes[0][0] ^= 1 << ((1 << j) - 1)
    return lanes


def keccak256(data: bytes) -> bytes:
    rate = 136
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate:
        padded.append(0)
    padded[-1] |= 0x80
    lanes = [[0] * 5 for _ in range(5)]
    for offset in range(0, len(padded), rate):
        block = padded[offset : offset + rate]
        for i in range(rate // 8):
            lanes[i % 5][i // 5] ^= int.from_bytes(block[8 * i : 8 * i + 8], "little")
        lanes = _keccak_f(lanes)
    return b"".join(lanes[i % 5][i // 5].to_bytes(8, "little") for i in range(4))


# --------------------------------------------------------------------------------------------
# secp256k1: recovery and deterministic signing
# --------------------------------------------------------------------------------------------

P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)
Point = tuple[int, int] | None


def _add(a: Point, b: Point) -> Point:
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0] and (a[1] + b[1]) % P == 0:
        return None
    if a == b:
        slope = 3 * a[0] * a[0] * pow(2 * a[1], -1, P) % P
    else:
        slope = (b[1] - a[1]) * pow(b[0] - a[0], -1, P) % P
    x = (slope * slope - a[0] - b[0]) % P
    return x, (slope * (a[0] - x) - a[1]) % P


def _mul(k: int, point: Point) -> Point:
    result: Point = None
    addend = point
    while k:
        if k & 1:
            result = _add(result, addend)
        addend = _add(addend, addend)
        k >>= 1
    return result


def checksum_address(raw: bytes) -> str:
    """EIP-55 mixed-case form of a 20-byte address."""
    if len(raw) != 20:
        raise ValueError("an address is 20 bytes")
    lower = raw.hex()
    digest = keccak256(lower.encode("ascii")).hex()
    return "0x" + "".join(
        ch.upper() if ch.isalpha() and int(digest[i], 16) >= 8 else ch for i, ch in enumerate(lower)
    )


def address_of(point: tuple[int, int]) -> str:
    return checksum_address(
        keccak256(point[0].to_bytes(32, "big") + point[1].to_bytes(32, "big"))[12:]
    )


def public_point(private_key: int) -> tuple[int, int]:
    if not 1 <= private_key < N:
        raise ValueError("private key out of range")
    point = _mul(private_key, G)
    assert point is not None
    return point


def _rfc6979_k(private_key: int, digest: bytes) -> int:
    x = private_key.to_bytes(32, "big")
    h = (int.from_bytes(digest, "big") % N).to_bytes(32, "big")
    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + x + h, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + x + h, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        candidate = int.from_bytes(v, "big")
        if 1 <= candidate < N:
            return candidate
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def sign_digest(private_key: int, digest: bytes) -> bytes:
    """65-byte r || s || v signature, RFC 6979 nonce, low s, v in {27, 28}."""
    if len(digest) != 32:
        raise ValueError("digest must be 32 bytes")
    k = _rfc6979_k(private_key, digest)
    point = _mul(k, G)
    assert point is not None
    r = point[0] % N
    s = pow(k, -1, N) * (int.from_bytes(digest, "big") + r * private_key) % N
    recid = point[1] & 1
    if s > N // 2:
        s = N - s
        recid ^= 1
    return r.to_bytes(32, "big") + s.to_bytes(32, "big") + bytes([27 + recid])


def to_compact(signature: bytes) -> bytes:
    """EIP-2098 64-byte form of a 65-byte low-s signature."""
    if len(signature) != 65 or signature[64] not in (27, 28):
        raise ValueError("expected a 65-byte signature with v 27 or 28")
    vs = int.from_bytes(signature[32:64], "big") | ((signature[64] - 27) << 255)
    return signature[:32] + vs.to_bytes(32, "big")


def recover_address(digest: bytes, signature: bytes) -> str | None:
    """Signer address for a 65-byte (v 27/28 or 0/1) or 64-byte EIP-2098 signature, else None."""
    if len(signature) == 65:
        r = int.from_bytes(signature[:32], "big")
        s = int.from_bytes(signature[32:64], "big")
        v = signature[64]
        recid = v - 27 if v >= 27 else v
    elif len(signature) == 64:
        r = int.from_bytes(signature[:32], "big")
        vs = int.from_bytes(signature[32:], "big")
        recid = vs >> 255
        s = vs & ((1 << 255) - 1)
    else:
        return None
    if recid not in (0, 1) or not (1 <= r < N and 1 <= s < N):
        return None
    alpha = (pow(r, 3, P) + 7) % P
    beta = pow(alpha, (P + 1) // 4, P)
    if beta * beta % P != alpha:
        return None
    y = beta if beta % 2 == recid else P - beta
    e = int.from_bytes(digest, "big") % N
    r_inv = pow(r, -1, N)
    q = _add(_mul(s * r_inv % N, (r, y)), _mul(-e * r_inv % N, G))
    return None if q is None else address_of(q)


# --------------------------------------------------------------------------------------------
# EIP-712
# --------------------------------------------------------------------------------------------

TypeDefs = Mapping[str, list[tuple[str, str]]]
DOMAIN_FIELDS: tuple[tuple[str, str], ...] = (
    ("name", "string"),
    ("version", "string"),
    ("chainId", "uint256"),
    ("verifyingContract", "address"),
    ("salt", "bytes32"),
)


def _dependencies(primary: str, types: TypeDefs, found: list[str]) -> list[str]:
    if primary in found or primary not in types:
        return found
    found.append(primary)
    for _, field_type in types[primary]:
        _dependencies(field_type, types, found)
    return found


def encode_type(primary: str, types: TypeDefs) -> str:
    deps = _dependencies(primary, types, [])
    deps.remove(primary)
    return "".join(
        f"{name}({','.join(f'{t} {f}' for f, t in types[name])})"
        for name in [primary, *sorted(deps)]
    )


def _hex_bytes(value: Any, what: str) -> bytes:
    if not isinstance(value, str) or not value.startswith("0x"):
        raise ValueError(f"{what} must be a 0x-prefixed hex string")
    try:
        return bytes.fromhex(value[2:])
    except ValueError:
        raise ValueError(f"{what} is not valid hex") from None


def _uint(value: Any, bits: int) -> int:
    if isinstance(value, bool):
        raise ValueError("a uint cannot be a boolean")
    if isinstance(value, int):
        number = value
    elif isinstance(value, str) and value.isdigit():
        number = int(value)
    elif isinstance(value, str) and value.startswith("0x"):
        number = int(value, 16)
    else:
        raise ValueError(f"not a uint{bits}: {value!r}")
    if not 0 <= number < 1 << bits:
        raise ValueError(f"out of range for uint{bits}: {value!r}")
    return number


def _encode_value(field_type: str, value: Any, types: TypeDefs) -> bytes:
    if field_type in types:
        if not isinstance(value, Mapping):
            raise ValueError(f"{field_type} must be an object")
        return hash_struct(field_type, value, types)
    if field_type == "address":
        raw = _hex_bytes(value, "address")
        if len(raw) != 20:
            raise ValueError("an address is 20 bytes")
        return raw.rjust(32, b"\x00")
    if field_type == "string":
        if not isinstance(value, str):
            raise ValueError("string field is not a string")
        return keccak256(value.encode("utf-8"))
    if field_type == "bytes32":
        raw = _hex_bytes(value, "bytes32")
        if len(raw) != 32:
            raise ValueError("bytes32 is 32 bytes")
        return raw
    if field_type.startswith("uint"):
        bits = int(field_type[4:] or 256)
        return _uint(value, bits).to_bytes(32, "big")
    raise ValueError(f"unsupported EIP-712 type {field_type!r}")


def hash_struct(primary: str, value: Mapping[str, Any], types: TypeDefs) -> bytes:
    encoded = keccak256(encode_type(primary, types).encode("utf-8"))
    for field_name, field_type in types[primary]:
        if field_name not in value:
            raise ValueError(f"{primary}.{field_name} missing")
        encoded += _encode_value(field_type, value[field_name], types)
    return keccak256(encoded)


def domain_separator(domain: Mapping[str, Any]) -> bytes:
    fields = [(name, kind) for name, kind in DOMAIN_FIELDS if name in domain]
    return hash_struct("EIP712Domain", domain, {"EIP712Domain": fields})


def typed_data_digest(
    domain: Mapping[str, Any], primary: str, types: TypeDefs, message: Mapping[str, Any]
) -> bytes:
    return keccak256(b"\x19\x01" + domain_separator(domain) + hash_struct(primary, message, types))


# --------------------------------------------------------------------------------------------
# x402 exact on EVM: the signed message for each transfer method
# --------------------------------------------------------------------------------------------

# x402 reference implementation at 14bc0fb, typescript/packages/mechanisms/evm/src/constants.ts.
EIP3009_TYPES: dict[str, list[tuple[str, str]]] = {
    "TransferWithAuthorization": [
        ("from", "address"),
        ("to", "address"),
        ("value", "uint256"),
        ("validAfter", "uint256"),
        ("validBefore", "uint256"),
        ("nonce", "bytes32"),
    ]
}
PERMIT2_TYPES: dict[str, list[tuple[str, str]]] = {
    "PermitWitnessTransferFrom": [
        ("permitted", "TokenPermissions"),
        ("spender", "address"),
        ("nonce", "uint256"),
        ("deadline", "uint256"),
        ("witness", "Witness"),
    ],
    "TokenPermissions": [("token", "address"), ("amount", "uint256")],
    "Witness": [("to", "address"), ("validAfter", "uint256")],
}
PERMIT2_ADDRESS = "0x000000000022D473030F116dDEE9F6B43aC78BA3"
ERC6492_MAGIC = bytes.fromhex("6492" * 16)

# §3.9.10 network alias table (EVM rows), v1.0.3.
NETWORK_ALIASES: dict[str, str] = {
    "base": "eip155:8453",
    "base-sepolia": "eip155:84532",
    "polygon": "eip155:137",
    "polygon-amoy": "eip155:80002",
    "avalanche": "eip155:43114",
    "avalanche-fuji": "eip155:43113",
    "abstract": "eip155:2741",
    "abstract-testnet": "eip155:11124",
    "sei": "eip155:1329",
    "sei-testnet": "eip155:1328",
    "iotex": "eip155:4689",
    "peaq": "eip155:3338",
    "story": "eip155:1514",
    "educhain": "eip155:41923",
    "skale-base-sepolia": "eip155:324705682",
}

VERIFIED = "verified"
FAILED = "failed"
UNVERIFIABLE = "unverifiable"
NO_RULE = "no_rule"
STATE_UNAVAILABLE = "state_unavailable"


def normalize_network(network: Any) -> str | None:
    if not isinstance(network, str):
        return None
    return NETWORK_ALIASES.get(network, network)


def decode_envelope(value: Any, what: str) -> dict[str, Any]:
    if not isinstance(value, str):
        raise ValueError(f"{what} is not a base64 string")
    try:
        decoded = json.loads(base64.b64decode(value, validate=True))
    except (binascii.Error, ValueError, UnicodeDecodeError):
        raise ValueError(f"{what} is not base64-encoded JSON") from None
    if not isinstance(decoded, dict):
        raise ValueError(f"{what} does not decode to an object")
    return decoded


def _requirements(http_payment: Mapping[str, Any], payload: Mapping[str, Any]) -> dict[str, Any]:
    """PaymentRequirements the client accepted: echoed in a v2 payload, else from the 402."""
    accepted = payload.get("accepted")
    if isinstance(accepted, dict):
        return accepted
    required = decode_envelope(http_payment.get("x402_payment_required"), "x402_payment_required")
    for option in required.get("accepts") or []:
        if (
            isinstance(option, dict)
            and option.get("scheme") == payload.get("scheme")
            and option.get("network") == payload.get("network")
        ):
            return option
    raise ValueError("no PaymentRequirements in the 402 challenge match the payload")


def transfer_method(requirements: Mapping[str, Any]) -> str:
    extra = requirements.get("extra")
    method = extra.get("assetTransferMethod") if isinstance(extra, dict) else None
    return method if isinstance(method, str) else "eip3009"


def signed_digest(
    method: str, inner: Mapping[str, Any], requirements: Mapping[str, Any], chain_id: int
) -> bytes:
    """EIP-712 digest the payer signed, rebuilt from the payload (x402 exact-EVM, 14bc0fb)."""
    if method == "eip3009":
        extra = requirements.get("extra")
        if not isinstance(extra, dict):
            raise ValueError("eip3009 needs extra.name and extra.version for the EIP-712 domain")
        domain = {
            "name": extra.get("name"),
            "version": extra.get("version"),
            "chainId": chain_id,
            "verifyingContract": requirements.get("asset"),
        }
        authorization = inner.get("authorization")
        if not isinstance(authorization, dict):
            raise ValueError("eip3009 payload has no authorization")
        return typed_data_digest(domain, "TransferWithAuthorization", EIP3009_TYPES, authorization)
    if method == "permit2":
        domain = {"name": "Permit2", "chainId": chain_id, "verifyingContract": PERMIT2_ADDRESS}
        authorization = inner.get("permit2Authorization")
        if not isinstance(authorization, dict):
            raise ValueError("permit2 payload has no permit2Authorization")
        return typed_data_digest(domain, "PermitWitnessTransferFrom", PERMIT2_TYPES, authorization)
    raise ValueError(f"no EIP-712 message is defined for transfer method {method!r}")


@dataclass(frozen=True)
class Rule7Result:
    """status None means the text gives no outcome for this input (reported as `undefined`)."""

    status: str | None
    unverifiable_reason: str | None
    in_scope: bool
    transfer_method: str | None
    signature_length: int | None
    recovered: str | None
    note: str

    def outcome(self) -> dict[str, str | None]:
        return {
            "status": self.status if self.status is not None else "undefined",
            "unverifiable_reason": self.unverifiable_reason,
        }


@dataclass(frozen=True)
class _Parsed:
    method: str
    signature: bytes | None
    digest: bytes | None
    digest_error: str | None


def _parse(http_payment: Mapping[str, Any], chain_id: int) -> _Parsed:
    payload = decode_envelope(http_payment.get("x402_payment_signature"), "x402_payment_signature")
    requirements = _requirements(http_payment, payload)
    method = transfer_method(requirements)
    inner = payload.get("payload")
    if not isinstance(inner, dict):
        raise ValueError("PaymentPayload has no payload object")
    raw_signature = inner.get("signature")
    signature = None if raw_signature is None else _hex_bytes(raw_signature, "payload.signature")
    digest: bytes | None = None
    error: str | None = None
    if signature is not None:
        try:
            digest = signed_digest(method, inner, requirements, chain_id)
        except ValueError as exc:
            error = str(exc)
    return _Parsed(method, signature, digest, error)


def _scope(http_payment: Mapping[str, Any]) -> tuple[int | None, str]:
    """(chain id, note): chain id None when rule 7's scheme/network scope excludes the envelope."""
    scheme = http_payment.get("scheme")
    network = normalize_network(http_payment.get("network"))
    if scheme != "exact":
        return None, f"scheme {scheme!r} is outside rule 7"
    if network is None or not network.startswith("eip155:"):
        return None, f"network {http_payment.get('network')!r} is outside rule 7"
    try:
        return int(network.split(":", 1)[1]), f"in scope as {network}"
    except ValueError:
        return None, f"network {network!r} has no numeric chain id"


def _same_address(a: str | None, b: Any) -> bool:
    return isinstance(b, str) and a is not None and a.lower() == b.lower()


def rule7_published(http_payment: Mapping[str, Any]) -> Rule7Result:
    """v1.0.3 rule 7 read literally: recover and compare for every in-scope envelope."""
    chain_id, note = _scope(http_payment)
    if chain_id is None:
        return Rule7Result(UNVERIFIABLE, NO_RULE, False, None, None, None, note)
    parsed = _parse(http_payment, chain_id)
    length = None if parsed.signature is None else len(parsed.signature)
    if parsed.signature is None:
        return Rule7Result(
            None, None, True, parsed.method, None, None,
            "rule 7 applies but the payload carries no signature to recover",
        )  # fmt: skip
    if length != 65 or parsed.digest is None:
        return Rule7Result(
            None, None, True, parsed.method, length, None,
            f"{length}-byte signature: the text does not say which encodings to recover from",
        )  # fmt: skip
    recovered = recover_address(parsed.digest, parsed.signature)
    if recovered is None:
        return Rule7Result(
            None, None, True, parsed.method, length, None,
            "65-byte signature does not recover to any address",
        )  # fmt: skip
    if _same_address(recovered, http_payment.get("payer")):
        return Rule7Result(VERIFIED, None, True, parsed.method, length, recovered, "equal")
    return Rule7Result(FAILED, None, True, parsed.method, length, recovered, "not equal")


def rule7_proposed(
    http_payment: Mapping[str, Any],
    payer_has_code: bool | None,
    *,
    allow_eip2098: bool = False,
) -> Rule7Result:
    """The #108 wording. `payer_has_code`: whether `payer` had contract code at the block of
    `transaction_hash`, as the caller established it; None when unknown. It is ignored when
    `transaction_hash` is absent, since there is then no block to establish it at."""
    chain_id, note = _scope(http_payment)
    if chain_id is None:
        return Rule7Result(UNVERIFIABLE, NO_RULE, False, None, None, None, note)
    parsed = _parse(http_payment, chain_id)
    length = None if parsed.signature is None else len(parsed.signature)
    if parsed.method not in ("eip3009", "permit2"):
        return Rule7Result(
            UNVERIFIABLE, NO_RULE, False, parsed.method, length, None,
            f"transfer method {parsed.method!r} is outside rule 7",
        )  # fmt: skip
    accepted_lengths = {65, 64} if allow_eip2098 and parsed.method == "permit2" else {65}
    if parsed.signature is None or length not in accepted_lengths:
        wrapped = parsed.signature is not None and parsed.signature.endswith(ERC6492_MAGIC)
        form = "ERC-6492-wrapped" if wrapped else f"{length}-byte" if length else "absent"
        return Rule7Result(
            UNVERIFIABLE, NO_RULE, False, parsed.method, length, None,
            f"signature form {form} is outside rule 7",
        )  # fmt: skip
    if parsed.digest is None:
        return Rule7Result(
            None, None, True, parsed.method, length, None,
            f"cannot rebuild the signed message: {parsed.digest_error}",
        )  # fmt: skip
    recovered = recover_address(parsed.digest, parsed.signature)
    if recovered is None:
        return Rule7Result(
            None, None, True, parsed.method, length, None,
            "the signature does not recover to any address; the wording has no outcome for this",
        )  # fmt: skip
    if _same_address(recovered, http_payment.get("payer")):
        return Rule7Result(VERIFIED, None, True, parsed.method, length, recovered, "equal")
    if not http_payment.get("transaction_hash"):
        return Rule7Result(
            UNVERIFIABLE, STATE_UNAVAILABLE, True, parsed.method, length, recovered,
            "not equal, and no transaction_hash, so no block to check payer's code at",
        )  # fmt: skip
    if payer_has_code is False:
        return Rule7Result(
            FAILED, None, True, parsed.method, length, recovered,
            "not equal, and payer had no contract code at the settlement block",
        )  # fmt: skip
    if payer_has_code is True:
        return Rule7Result(
            UNVERIFIABLE, NO_RULE, True, parsed.method, length, recovered,
            "not equal, and payer had contract code at the settlement block",
        )  # fmt: skip
    return Rule7Result(
        UNVERIFIABLE, STATE_UNAVAILABLE, True, parsed.method, length, recovered,
        "not equal, and whether payer had contract code is unknown",
    )  # fmt: skip


def projection_mismatches(http_payment: Mapping[str, Any]) -> list[str]:
    """§3.9.10 scalar projections that differ from the signed authorization they are taken from.

    Rule 7 checks who signed, not what was signed. This lists projections a reader of the
    wrapper would trust that the signature does not support. Empty when nothing can be compared.
    """
    try:
        payload = decode_envelope(
            http_payment.get("x402_payment_signature"), "x402_payment_signature"
        )
        requirements = _requirements(http_payment, payload)
    except ValueError:
        return []
    inner = payload.get("payload")
    if not isinstance(inner, dict):
        return []
    method = transfer_method(requirements)
    signed: dict[str, Any] = {}
    if method == "eip3009" and isinstance(inner.get("authorization"), dict):
        a = inner["authorization"]
        signed = {
            "payer": a.get("from"),
            "pay_to": a.get("to"),
            "amount_atomic": a.get("value"),
            "asset": requirements.get("asset"),
            "nonce": a.get("nonce"),
            "valid_after": a.get("validAfter"),
            "valid_before": a.get("validBefore"),
        }
    elif method == "permit2" and isinstance(inner.get("permit2Authorization"), dict):
        a = inner["permit2Authorization"]
        permitted = a.get("permitted") if isinstance(a.get("permitted"), dict) else {}
        witness = a.get("witness") if isinstance(a.get("witness"), dict) else {}
        signed = {
            "payer": a.get("from"),
            "pay_to": witness.get("to"),
            "amount_atomic": permitted.get("amount"),
            "asset": permitted.get("token"),
            "valid_after": witness.get("validAfter"),
            "valid_before": a.get("deadline"),
        }
    out = []
    for key, value in signed.items():
        recorded = http_payment.get(key)
        if recorded is None or value is None:
            continue
        if str(recorded).lower() != str(value).lower():
            out.append(key)
    return out
