"""Upstream #108: rule 7 crypto checked against outside references, and the vector (g) cases."""

from __future__ import annotations

import base64
import copy
import hashlib
import json
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed, encode_dss_signature

from aep_verify import x402
from aep_verify.rule7_vectors import (
    OTHER_KEY,
    OWNER_KEY,
    PAYER,
    PAYER_KEY,
    cases,
    run,
    vector,
)
from aep_verify.x402 import (
    _keccak_f,
    address_of,
    domain_separator,
    hash_struct,
    keccak256,
    projection_mismatches,
    public_point,
    recover_address,
    rule7_proposed,
    rule7_published,
    sign_digest,
    to_compact,
    typed_data_digest,
)

COMMITTED = Path(__file__).resolve().parent.parent / "vectors" / "proposals" / "108-rule7.json"


# -- the primitives against outside references -----------------------------------------------


def test_keccak256_known_digests() -> None:
    assert keccak256(b"").hex() == (
        "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    )
    assert keccak256(b"abc").hex() == (
        "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
    )


def _sha3_256_with_our_permutation(data: bytes) -> bytes:
    """FIPS 202 SHA3-256: our absorb loop and Keccak-f with the 0x06 domain byte."""
    rate = 136
    padded = bytearray(data)
    padded.append(0x06)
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


@pytest.mark.parametrize("length", [0, 1, 135, 136, 137, 192, 271, 272, 273, 1000])
def test_permutation_and_block_boundaries_match_hashlib_sha3(length: int) -> None:
    # Keccak-256 and SHA3-256 differ only in the padding byte, so this checks the permutation and
    # the multi-block absorb (Permit2 messages exceed one 136-byte block) against OpenSSL.
    data = bytes((i * 7 + 3) % 256 for i in range(length))
    assert _sha3_256_with_our_permutation(data) == hashlib.sha3_256(data).digest()


EIP712_MAIL_TYPES = {
    "Person": [("name", "string"), ("wallet", "address")],
    "Mail": [("from", "Person"), ("to", "Person"), ("contents", "string")],
}
EIP712_MAIL_DOMAIN = {
    "name": "Ether Mail",
    "version": "1",
    "chainId": 1,
    "verifyingContract": "0xCcCCccccCCCCcCCCCCCcCcCccCcCCCcCcccccccC",
}
EIP712_MAIL = {
    "from": {"name": "Cow", "wallet": "0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826"},
    "to": {"name": "Bob", "wallet": "0xbBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB"},
    "contents": "Hello, Bob!",
}


def test_eip712_specification_example() -> None:
    """The worked example in EIP-712 (Example.js): hashes, digest and the signature itself."""
    assert domain_separator(EIP712_MAIL_DOMAIN).hex() == (
        "f2cee375fa42b42143804025fc449deafd50cc031ca257e0b194a650a912090f"
    )
    assert hash_struct("Mail", EIP712_MAIL, EIP712_MAIL_TYPES).hex() == (
        "c52c0ee5d84264471806290a3f2c4cecfc5490626bf912d01f240d7a274b371e"
    )
    digest = typed_data_digest(EIP712_MAIL_DOMAIN, "Mail", EIP712_MAIL_TYPES, EIP712_MAIL)
    assert digest.hex() == "be609aee343fb3c4b28e1df9e632fca64fcfaede20f02e86244efddf30957bd2"
    cow = int.from_bytes(keccak256(b"cow"), "big")
    assert address_of(public_point(cow)) == "0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826"
    signature = sign_digest(cow, digest)
    assert signature[64] == 28
    assert signature[:32].hex() == (
        "4355c47d63924e8a72e509b65029052eb6c299d53a04e167c5775fd466751c9d"
    )
    assert signature[32:64].hex() == (
        "07299936d304c153f6443dfa05f40ff007d72911b6f72307f996231605b91562"
    )
    assert recover_address(digest, signature) == "0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826"


@pytest.mark.parametrize("key", [PAYER_KEY, OTHER_KEY, OWNER_KEY])
def test_public_keys_and_signatures_agree_with_the_cryptography_library(key: int) -> None:
    private = ec.derive_private_key(key, ec.SECP256K1())
    numbers = private.public_key().public_numbers()
    assert public_point(key) == (numbers.x, numbers.y)
    digest = keccak256(f"cross-check {key}".encode())
    signature = sign_digest(key, digest)
    der = encode_dss_signature(
        int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:64], "big")
    )
    private.public_key().verify(der, digest, ec.ECDSA(Prehashed(hashes.SHA256())))
    other = ec.derive_private_key(key % (x402.N - 1) + 1 + 1, ec.SECP256K1())
    with pytest.raises(InvalidSignature):
        other.public_key().verify(der, digest, ec.ECDSA(Prehashed(hashes.SHA256())))


def test_signatures_are_low_s_and_compact_form_recovers_the_same_address() -> None:
    for i in range(20):
        digest = keccak256(f"low-s {i}".encode())
        signature = sign_digest(PAYER_KEY, digest)
        assert int.from_bytes(signature[32:64], "big") <= x402.N // 2
        assert recover_address(digest, signature) == PAYER
        assert recover_address(digest, to_compact(signature)) == PAYER


def test_recovery_rejects_malformed_signatures() -> None:
    digest = keccak256(b"malformed")
    signature = sign_digest(PAYER_KEY, digest)
    assert recover_address(digest, signature[:64] + bytes([29])) is None
    assert recover_address(digest, bytes(32) + signature[32:]) is None  # r = 0
    assert recover_address(digest, signature[:63]) is None


# -- the vector (g) cases -------------------------------------------------------------------


def test_every_case_matches_its_three_expected_outcomes(tmp_path: Path) -> None:
    results = run(tmp_path)
    assert len(results["rows"]) == 16
    failing = [row["case"] for row in results["rows"] if not row["match"]]
    assert failing == []


def test_committed_file_is_the_generated_one(tmp_path: Path) -> None:
    run(tmp_path)
    assert COMMITTED.read_text() == (tmp_path / "108-rule7.json").read_text()


def test_the_vector_is_deterministic() -> None:
    assert vector() == vector()


def test_published_and_proposed_differ_exactly_where_the_issue_says() -> None:
    by_name = {c.name: c for c in cases()}
    changed = {name for name, c in by_name.items() if c.published != c.proposed}
    assert changed == {
        "contract-payer-code-present",
        "contract-payer-state-unknown",
        "mismatch-no-transaction-hash",
        "erc6492-counterfactual-payer",
        "eip1271-130-byte-signature",
        "permit2-eip2098-compact",
        "eip3009-eip2098-compact",
        "erc7710-no-signature",
    }
    eip2098 = {name for name, c in by_name.items() if c.proposed != c.proposed_with_eip2098}
    assert eip2098 == {"permit2-eip2098-compact"}


def _case(name: str) -> dict:
    return copy.deepcopy(next(c for c in cases() if c.name == name).http_payment)


def test_chain_state_is_not_consulted_when_the_signer_matches() -> None:
    wrapper = _case("eip3009-eoa-match")
    for state in (True, False, None):
        assert rule7_proposed(wrapper, state).status == "verified"


def test_chain_state_is_ignored_without_a_transaction_hash() -> None:
    wrapper = _case("mismatch-no-transaction-hash")
    for state in (True, False, None):
        result = rule7_proposed(wrapper, state)
        assert (result.status, result.unverifiable_reason) == ("unverifiable", "state_unavailable")


def test_contract_payer_recovers_to_the_owner_not_the_payer() -> None:
    wrapper = _case("contract-payer-code-present")
    result = rule7_proposed(wrapper, True)
    assert result.recovered == address_of(public_point(OWNER_KEY))
    assert result.recovered.lower() != wrapper["payer"].lower()


def test_payer_field_is_compared_not_authorization_from() -> None:
    # Rule 7 compares with `payer`. A wrapper whose payer differs from the signed `from` fails
    # even though the signature recovers to `from`.
    wrapper = _case("eip3009-eoa-match")
    wrapper["payer"] = address_of(public_point(OTHER_KEY))
    assert rule7_published(wrapper).status == "failed"
    assert rule7_proposed(wrapper, False).status == "failed"
    assert "payer" in projection_mismatches(wrapper)


def test_a_tampered_authorization_changes_the_recovered_signer() -> None:
    wrapper = _case("eip3009-eoa-match")
    payload = json.loads(base64.b64decode(wrapper["x402_payment_signature"]))
    payload["payload"]["authorization"]["value"] = "20000"
    wrapper["x402_payment_signature"] = base64.b64encode(json.dumps(payload).encode()).decode()
    result = rule7_proposed(wrapper, False)
    assert result.status == "failed" and result.recovered != PAYER


def test_projection_check_flags_only_the_amount() -> None:
    assert projection_mismatches(_case("projection-amount-mismatch")) == ["amount_atomic"]
    for c in cases():
        if c.name != "projection-amount-mismatch":
            assert projection_mismatches(c.http_payment) == [], c.name


def test_legacy_network_alias_is_normalized_and_unknown_names_are_not() -> None:
    wrapper = _case("eip3009-v1-legacy-network")
    assert rule7_proposed(wrapper, None).status == "verified"
    wrapper["network"] = "base-goerli"  # not in the §3.9.10 table
    result = rule7_proposed(wrapper, None)
    assert (result.status, result.unverifiable_reason) == ("unverifiable", "no_rule")


def test_every_recovered_signature_in_the_vector_verifies_under_openssl() -> None:
    """Independent of our recovery code: each 65-byte or 64-byte signature that recovers to a
    test key also verifies under the cryptography library's secp256k1 for that key."""
    keys = {address_of(public_point(k)): k for k in (PAYER_KEY, OTHER_KEY, OWNER_KEY)}
    checked = 0
    for c in cases():
        result = rule7_proposed(c.http_payment, c.payer_has_code, allow_eip2098=True)
        if result.recovered is None:
            continue
        payload = json.loads(base64.b64decode(c.http_payment["x402_payment_signature"]))
        signature = bytes.fromhex(payload["payload"]["signature"][2:])
        chain_id = int(str(x402.normalize_network(c.http_payment["network"])).split(":")[1])
        digest = x402._parse(c.http_payment, chain_id).digest
        assert digest is not None
        r = int.from_bytes(signature[:32], "big")
        s = int.from_bytes(signature[32:64], "big") & ((1 << 255) - 1)
        public = ec.derive_private_key(keys[result.recovered], ec.SECP256K1()).public_key()
        public.verify(encode_dss_signature(r, s), digest, ec.ECDSA(Prehashed(hashes.SHA256())))
        checked += 1
    assert checked == 9  # the other seven stop before recovery or recover nothing


def test_test_keys_published_in_the_vector_derive_their_addresses() -> None:
    for entry in vector()["test_keys"]:
        key = int(entry["private_key"], 16)
        assert address_of(public_point(key)) == entry["address"]
