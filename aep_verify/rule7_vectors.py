"""Candidate vector (g) cases for upstream #108: §3.9.11 rule 7 as published and as reworded.

Each case is an `http_payment` wrapper (§3.9.10) plus the chain state a verifier would have
established, with three expected outcomes: v1.0.3 rule 7 read literally, the #108 wording, and
the #108 wording with the 64-byte EIP-2098 Permit2 signature the reporter suggested. `undefined`
means the text gives no outcome for the input.

Every key, address and transaction hash here is a test value derived from a fixed label. None is
on any chain. Chain state is part of the vector input, never looked up.
"""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .x402 import (
    EIP3009_TYPES,
    ERC6492_MAGIC,
    PERMIT2_ADDRESS,
    PERMIT2_TYPES,
    N,
    address_of,
    checksum_address,
    keccak256,
    projection_mismatches,
    public_point,
    rule7_proposed,
    rule7_published,
    sign_digest,
    to_compact,
    typed_data_digest,
)

CHAIN_ID = 84532
NETWORK = "eip155:84532"
ASSET = "0x036CbD53842c5426634e7929541eC2318f3dCF7e"  # USDC on Base Sepolia, as in the x402 spec
PAY_TO = "0x209693Bc6afc0C5328bA36FaF03C514EF312287C"  # x402 spec example payee
PERMIT2_PROXY = "0x402085c248EeA27D92E8b30b2C58ed07f9E20001"  # canonical x402ExactPermit2Proxy
X402_COMMIT = "14bc0fbf784914a6eb24bf87cdcd8d827e2b3ff3"


def _key(label: str) -> int:
    return int.from_bytes(keccak256(label.encode("ascii")), "big") % N


PAYER_KEY = _key("aep-verify x402 test payer")
OTHER_KEY = _key("aep-verify x402 test other signer")
OWNER_KEY = _key("aep-verify x402 test contract owner")
PAYER = address_of(public_point(PAYER_KEY))
OTHER = address_of(public_point(OTHER_KEY))
OWNER = address_of(public_point(OWNER_KEY))
CONTRACT_PAYER = checksum_address(keccak256(b"aep-verify x402 test contract payer")[12:])
FACTORY = checksum_address(keccak256(b"aep-verify x402 test wallet factory")[12:])


def _b64(value: dict[str, Any]) -> str:
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return base64.b64encode(raw.encode("utf-8")).decode("ascii")


def _tx(name: str) -> str:
    return "0x" + keccak256(f"aep-verify x402 test tx {name}".encode("ascii")).hex()


def _eip3009(frm: str, value: str = "10000") -> dict[str, Any]:
    return {
        "from": frm,
        "to": PAY_TO,
        "value": value,
        "validAfter": "1740672089",
        "validBefore": "1740672154",
        "nonce": "0x" + keccak256(b"aep-verify x402 test nonce").hex(),
    }


def _permit2(frm: str) -> dict[str, Any]:
    return {
        "permitted": {"token": ASSET, "amount": "10000"},
        "from": frm,
        "spender": PERMIT2_PROXY,
        "nonce": str(int.from_bytes(keccak256(b"aep-verify x402 test permit2 nonce"), "big")),
        "deadline": "1740672154",
        "witness": {"to": PAY_TO, "validAfter": "1740672089"},
    }


def _eip3009_digest(authorization: dict[str, Any]) -> bytes:
    domain = {"name": "USDC", "version": "2", "chainId": CHAIN_ID, "verifyingContract": ASSET}
    return typed_data_digest(domain, "TransferWithAuthorization", EIP3009_TYPES, authorization)


def _permit2_digest(authorization: dict[str, Any]) -> bytes:
    domain = {"name": "Permit2", "chainId": CHAIN_ID, "verifyingContract": PERMIT2_ADDRESS}
    message = {k: v for k, v in authorization.items() if k != "from"}
    return typed_data_digest(domain, "PermitWitnessTransferFrom", PERMIT2_TYPES, message)


def _requirements(method: str | None, network: str = NETWORK) -> dict[str, Any]:
    extra: dict[str, Any] = {"name": "USDC", "version": "2"}
    if method is not None:
        extra["assetTransferMethod"] = method
    return {
        "scheme": "exact",
        "network": network,
        "amount": "10000",
        "asset": ASSET,
        "payTo": PAY_TO,
        "maxTimeoutSeconds": 60,
        "extra": extra,
    }


def _wrapper(
    payload: dict[str, Any],
    *,
    payer: str,
    signed: dict[str, Any],
    scheme: str = "exact",
    network: str = NETWORK,
    tx: str | None,
    version: int = 2,
    required: dict[str, Any] | None = None,
    amount_atomic: str = "10000",
) -> dict[str, Any]:
    wrapper: dict[str, Any] = {
        "x402_version": version,
        "x402_payment_signature": _b64(payload),
        "scheme": scheme,
        "network": network,
        "transaction_hash": tx,
        "payer": payer,
        "pay_to": PAY_TO,
        "amount_atomic": amount_atomic,
        "asset": ASSET,
        "settlement_finalized": tx is not None,
        "partial_settlement": False,
    }
    if required is not None:
        wrapper["x402_payment_required"] = _b64(required)
    if "nonce" in signed and isinstance(signed["nonce"], str) and signed["nonce"].startswith("0x"):
        wrapper["nonce"] = signed["nonce"]
    if "validAfter" in signed:
        wrapper["valid_after"] = int(signed["validAfter"])
        wrapper["valid_before"] = int(signed["validBefore"])
    return wrapper


def _v2(method: str | None, inner: dict[str, Any], network: str = NETWORK) -> dict[str, Any]:
    return {"x402Version": 2, "accepted": _requirements(method, network), "payload": inner}


@dataclass(frozen=True)
class Case:
    name: str
    description: str
    http_payment: dict[str, Any]
    payer_has_code: bool | None
    published: str
    proposed: str
    proposed_with_eip2098: str


def _outcome(text: str) -> dict[str, str | None]:
    status, _, reason = text.partition("/")
    return {"status": status, "unverifiable_reason": reason or None}


def cases() -> list[Case]:
    out: list[Case] = []

    auth = _eip3009(PAYER)
    sig = sign_digest(PAYER_KEY, _eip3009_digest(auth))
    inner = {"signature": "0x" + sig.hex(), "authorization": auth}
    out.append(
        Case(
            "eip3009-eoa-match",
            "EIP-3009 payment signed by an EOA payer; the signature recovers to payer.",
            _wrapper(_v2(None, inner), payer=PAYER, signed=auth, tx=_tx("1")),
            None,
            "verified",
            "verified",
            "verified",
        )
    )

    v1_payload = {"x402Version": 1, "scheme": "exact", "network": "base-sepolia", "payload": inner}
    v1_required = {
        "x402Version": 1,
        "error": "",
        "accepts": [
            {
                "scheme": "exact",
                "network": "base-sepolia",
                "maxAmountRequired": "10000",
                "resource": "https://api.example.com/premium-data",
                "description": "test resource",
                "mimeType": "application/json",
                "payTo": PAY_TO,
                "maxTimeoutSeconds": 60,
                "asset": ASSET,
                "extra": {"name": "USDC", "version": "2"},
            }
        ],
    }
    out.append(
        Case(
            "eip3009-v1-legacy-network",
            "Same signature in an x402 v1 envelope with the legacy network name base-sepolia. "
            "§3.9.10 normalizes it to eip155:84532, so rule 7 applies. v1 payloads do not echo "
            "the requirements, so the EIP-712 domain comes from x402_payment_required.",
            _wrapper(
                v1_payload,
                payer=PAYER,
                signed=auth,
                network="base-sepolia",
                tx=_tx("2"),
                version=1,
                required=v1_required,
            ),
            None,
            "verified",
            "verified",
            "verified",
        )
    )

    p2 = _permit2(PAYER)
    p2_sig = sign_digest(PAYER_KEY, _permit2_digest(p2))
    out.append(
        Case(
            "permit2-eoa-match",
            "Permit2 payment signed by an EOA payer with a 65-byte signature.",
            _wrapper(
                _v2("permit2", {"signature": "0x" + p2_sig.hex(), "permit2Authorization": p2}),
                payer=PAYER,
                signed={},
                tx=_tx("3"),
            ),
            None,
            "verified",
            "verified",
            "verified",
        )
    )

    other_sig = sign_digest(OTHER_KEY, _eip3009_digest(auth))
    other_inner = {"signature": "0x" + other_sig.hex(), "authorization": auth}
    out.append(
        Case(
            "eoa-mismatch-no-code",
            "Signed by a key other than payer's. The verifier established that payer had no "
            "contract code at the settlement block, so a mismatch is a failure.",
            _wrapper(_v2(None, other_inner), payer=PAYER, signed=auth, tx=_tx("4")),
            False,
            "failed",
            "failed",
            "failed",
        )
    )

    c_auth = _eip3009(CONTRACT_PAYER)
    owner_sig = sign_digest(OWNER_KEY, _eip3009_digest(c_auth))
    owner_inner = {"signature": "0x" + owner_sig.hex(), "authorization": c_auth}
    out.append(
        Case(
            "contract-payer-code-present",
            "payer is a contract account (EIP-1271) whose owner key signed a 65-byte signature. "
            "Recovery returns the owner, not payer. The verifier established that payer had code "
            "at the settlement block, so rule 7 has no rule for it.",
            _wrapper(_v2(None, owner_inner), payer=CONTRACT_PAYER, signed=c_auth, tx=_tx("5")),
            True,
            "failed",
            "unverifiable/no_rule",
            "unverifiable/no_rule",
        )
    )
    out.append(
        Case(
            "contract-payer-state-unknown",
            "Same bytes as contract-payer-code-present, but the verifier could not establish "
            "whether payer had code. An offline verifier cannot tell this from a forged signature.",
            _wrapper(_v2(None, owner_inner), payer=CONTRACT_PAYER, signed=c_auth, tx=_tx("5")),
            None,
            "failed",
            "unverifiable/state_unavailable",
            "unverifiable/state_unavailable",
        )
    )
    out.append(
        Case(
            "mismatch-no-transaction-hash",
            "Mismatched signer on a payment sealed before settlement: no transaction_hash. The "
            "verifier knows payer has no code today, but there is no settlement block to check "
            "it at, so the result falls to state_unavailable (#108, second comment, point 2).",
            _wrapper(_v2(None, other_inner), payer=PAYER, signed=auth, tx=None),
            False,
            "failed",
            "unverifiable/state_unavailable",
            "unverifiable/state_unavailable",
        )
    )

    calldata = keccak256(b"aep-verify x402 test factory calldata")  # 32 opaque bytes
    wrapped = (
        bytes(12)
        + bytes.fromhex(FACTORY[2:])
        + (96).to_bytes(32, "big")
        + (160).to_bytes(32, "big")
        + len(calldata).to_bytes(32, "big")
        + calldata
        + (65).to_bytes(32, "big")
        + owner_sig
        + bytes(31)
        + ERC6492_MAGIC
    )
    out.append(
        Case(
            "erc6492-counterfactual-payer",
            "Counterfactual payer: the owner signature wrapped per ERC-6492 "
            "(abi.encode(factory, calldata, signature) followed by the magic suffix).",
            _wrapper(
                _v2(None, {"signature": "0x" + wrapped.hex(), "authorization": c_auth}),
                payer=CONTRACT_PAYER,
                signed=c_auth,
                tx=_tx("8"),
            ),
            None,
            "undefined",
            "unverifiable/no_rule",
            "unverifiable/no_rule",
        )
    )

    multisig = owner_sig + sign_digest(OTHER_KEY, _eip3009_digest(c_auth))
    out.append(
        Case(
            "eip1271-130-byte-signature",
            "Contract payer whose wallet takes two concatenated owner signatures (130 bytes), "
            "a multisig format chosen by the wallet.",
            _wrapper(
                _v2(None, {"signature": "0x" + multisig.hex(), "authorization": c_auth}),
                payer=CONTRACT_PAYER,
                signed=c_auth,
                tx=_tx("9"),
            ),
            True,
            "undefined",
            "unverifiable/no_rule",
            "unverifiable/no_rule",
        )
    )

    out.append(
        Case(
            "permit2-eip2098-compact",
            "Permit2 payment from an EOA with the 64-byte EIP-2098 compact form of the same "
            "signature as permit2-eoa-match. Permit2 accepts it on chain.",
            _wrapper(
                _v2(
                    "permit2",
                    {"signature": "0x" + to_compact(p2_sig).hex(), "permit2Authorization": p2},
                ),
                payer=PAYER,
                signed={},
                tx=_tx("10"),
            ),
            None,
            "undefined",
            "unverifiable/no_rule",
            "verified",
        )
    )
    out.append(
        Case(
            "eip3009-eip2098-compact",
            "The 64-byte compact form on EIP-3009, which USDC's transferWithAuthorization does "
            "not accept. Stays outside rule 7 under both wordings.",
            _wrapper(
                _v2(None, {"signature": "0x" + to_compact(sig).hex(), "authorization": auth}),
                payer=PAYER,
                signed=auth,
                tx=_tx("11"),
            ),
            None,
            "undefined",
            "unverifiable/no_rule",
            "unverifiable/no_rule",
        )
    )

    erc7710 = {
        "delegationManager": checksum_address(keccak256(b"aep-verify x402 test dm")[12:]),
        "permissionContext": "0x" + keccak256(b"aep-verify x402 test context").hex(),
        "delegator": CONTRACT_PAYER,
    }
    out.append(
        Case(
            "erc7710-no-signature",
            "erc7710 transfer method: the payload carries a delegation reference and no "
            "signature. x402 verifies it only by simulation.",
            _wrapper(_v2("erc7710", erc7710), payer=CONTRACT_PAYER, signed={}, tx=_tx("12")),
            True,
            "undefined",
            "unverifiable/no_rule",
            "unverifiable/no_rule",
        )
    )

    eth_sign_v = sig[:64] + bytes([sig[64] + 4])
    out.append(
        Case(
            "eip3009-65-byte-v-above-30",
            "A 65-byte signature with v = 31 or 32, from which plain EIP-712 recovery yields no "
            "address. It meets the #108 conditions (eip3009, 65 bytes), but none of the four "
            "outcomes covers a recovery that fails. It is not necessarily invalid: Safe accepts "
            "v above 30 from an owner as an eth_sign signature (safe-smart-account@247b8ce3, "
            "contracts/Safe.sol checkNSignatures), so a contract payer can produce it.",
            _wrapper(
                _v2(None, {"signature": "0x" + eth_sign_v.hex(), "authorization": auth}),
                payer=PAYER,
                signed=auth,
                tx=_tx("13"),
            ),
            False,
            "undefined",
            "undefined",
            "undefined",
        )
    )

    upto = _v2(None, inner)
    upto["accepted"]["scheme"] = "upto"
    out.append(
        Case(
            "upto-scheme",
            "Same EIP-3009 payload under scheme upto, outside rule 7 in both wordings.",
            _wrapper(upto, payer=PAYER, signed=auth, scheme="upto", tx=_tx("14")),
            None,
            "unverifiable/no_rule",
            "unverifiable/no_rule",
            "unverifiable/no_rule",
        )
    )
    solana = "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1"
    out.append(
        Case(
            "non-evm-network",
            "A Solana network identifier, outside rule 7 in both wordings.",
            _wrapper(_v2(None, inner, solana), payer=PAYER, signed=auth, network=solana, tx=None),
            None,
            "unverifiable/no_rule",
            "unverifiable/no_rule",
            "unverifiable/no_rule",
        )
    )

    one = _eip3009(PAYER, value="1")
    one_sig = sign_digest(PAYER_KEY, _eip3009_digest(one))
    out.append(
        Case(
            "projection-amount-mismatch",
            "The payer really signed, but for value 1, while the wrapper's amount_atomic says "
            "10000. Rule 7 checks who signed, not what, so both wordings report verified. "
            "projection_mismatches lists amount_atomic.",
            _wrapper(
                _v2(None, {"signature": "0x" + one_sig.hex(), "authorization": one}),
                payer=PAYER,
                signed=one,
                tx=_tx("16"),
                amount_atomic="10000",
            ),
            None,
            "verified",
            "verified",
            "verified",
        )
    )
    return out


def vector() -> dict[str, Any]:
    return {
        "description": "Candidate vector (g) cases for upstream #108: §3.9.11 rule 7 (x402 payer "
        "authorization) as published in v1.0.3 and as reworded on #108. Test keys, addresses and "
        "transaction hashes only; none is on any chain. chain_state is input, not looked up. "
        "'undefined' means the text gives no outcome for the input.",
        "sources": {
            "aep": "spec/aep-v1.0.3.html §3.9.10, §3.9.11 rule 7, §5",
            "rewording": "A-Comm-Tech/a-comm-evidence-protocol#108, editor comment 2026-11-13",
            "x402": f"x402-foundation/x402@{X402_COMMIT} specs/schemes/exact/scheme_exact_evm.md "
            "and typescript/packages/mechanisms/evm/src/constants.ts",
        },
        "test_keys": [
            {
                "label": label,
                "private_key": f"0x{key:064x}",
                "address": address_of(public_point(key)),
            }
            for label, key in (
                ("payer", PAYER_KEY),
                ("other signer", OTHER_KEY),
                ("contract owner", OWNER_KEY),
            )
        ],
        "contract_payer": CONTRACT_PAYER,
        "cases": [
            {
                "name": c.name,
                "description": c.description,
                "http_payment": c.http_payment,
                "chain_state": {"payer_has_code_at_settlement_block": c.payer_has_code},
                "expected": {
                    "published_v1_0_3": _outcome(c.published),
                    "proposed_108": _outcome(c.proposed),
                    "proposed_108_with_eip2098": _outcome(c.proposed_with_eip2098),
                },
            }
            for c in cases()
        ],
    }


def run(out_dir: Path) -> dict[str, Any]:
    """Write vectors/proposals/108-rule7.json, re-read it, and evaluate every case."""
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / "108-rule7.json"
    path.write_text(json.dumps(vector(), indent=2, ensure_ascii=False) + "\n")
    loaded = json.loads(path.read_text())
    rows = []
    for case in loaded["cases"]:
        wrapper = case["http_payment"]
        state = case["chain_state"]["payer_has_code_at_settlement_block"]
        observed = {
            "published_v1_0_3": rule7_published(wrapper).outcome(),
            "proposed_108": rule7_proposed(wrapper, state).outcome(),
            "proposed_108_with_eip2098": rule7_proposed(
                wrapper, state, allow_eip2098=True
            ).outcome(),
        }
        rows.append(
            {
                "case": case["name"],
                "expected": case["expected"],
                "observed": observed,
                "recovered": rule7_proposed(wrapper, state, allow_eip2098=True).recovered,
                "projection_mismatches": projection_mismatches(wrapper),
                "match": observed == case["expected"],
            }
        )
    return {"file": str(path), "rows": rows}


def _short(outcome: dict[str, Any]) -> str:
    reason = outcome["unverifiable_reason"]
    return str(outcome["status"]) + (f" / {reason}" if reason else "")


def format_report(results: dict[str, Any]) -> str:
    lines = [
        "#108 rule 7: v1.0.3 as published vs the #108 wording (test keys, chain state supplied)",
        "",
        "| case | v1.0.3 | #108 | #108 + EIP-2098 | projections | match |",
        "|---|---|---|---|---|---|",
    ]
    for row in results["rows"]:
        o = row["observed"]
        lines.append(
            f"| {row['case']} | {_short(o['published_v1_0_3'])} | {_short(o['proposed_108'])} | "
            f"{_short(o['proposed_108_with_eip2098'])} | "
            f"{', '.join(row['projection_mismatches']) or '-'} | "
            f"{'PASS' if row['match'] else 'FAIL'} |"
        )
    return "\n".join(lines)
