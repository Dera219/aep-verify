"""Upstream #79: the layers of ai_referral_standard_checkout, published rule vs proposed list."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from aep_verify.chain import complete_by_layers, verify_chain
from aep_verify.chain import required_layers as published_required_layers
from aep_verify.keys import public_key_from_base64
from aep_verify.upstream_vectors import (
    ISSUE_79_CASES,
    ISSUE_79_LAYERS,
    ISSUE_79_TYPE,
    VERIFIED_AT,
    chain_complete_by_layers,
    issue_79_vectors,
    required_layers,
    run,
)

ROOT = Path(__file__).resolve().parent.parent
COMMITTED = ROOT / "vectors" / "proposals"
NAMES = [case.name for case in ISSUE_79_CASES]


def _types(vector: dict) -> list[str]:
    return [a["artifact_type"] for a in vector["artifacts"]]


def _verify(vector: dict, transaction_type: str | None = None):
    return verify_chain(
        vector["artifacts"],
        public_key_from_base64(vector["ed25519_public_key_base64"]),
        transaction_type=transaction_type or vector["transaction_type"],
        sealed_bundle_hash=vector["sealed_bundle_hash"],
        verified_at=VERIFIED_AT,
    )


def test_there_are_seven_vectors_and_every_one_matches(tmp_path: Path) -> None:
    results = run(tmp_path)
    assert [r["vector"] for r in results["issue_79"]] == NAMES
    assert len(NAMES) == 7
    assert all(r["match"] for r in results["issue_79"])
    assert all(r["errors"] == [] and r["warnings"] == [] for r in results["issue_79"])


def test_committed_files_are_the_generated_ones(tmp_path: Path) -> None:
    run(tmp_path)
    for name in NAMES:
        committed = (COMMITTED / f"{name}.json").read_text()
        assert committed == (tmp_path / f"{name}.json").read_text(), name


@pytest.mark.parametrize("name", NAMES)
def test_every_chain_is_valid_and_sealed_under_v103(name: str) -> None:
    vector = issue_79_vectors()[name]
    result = _verify(vector)
    assert result.spec_version == "aep-1.0.3"
    assert result.valid and result.hash_chain_intact and result.signatures_valid
    assert result.seal_valid is True
    assert result.chain_complete is vector["expected_verification"]["chain_complete"]
    assert vector["transaction_type"] == ISSUE_79_TYPE


def test_published_v103_still_lists_no_layers_for_the_type() -> None:
    # The conformant verifier is unchanged: Appendix B returns null and §5 counts.
    assert published_required_layers(ISSUE_79_TYPE, False) is None
    assert published_required_layers(ISSUE_79_TYPE, True) is None


def test_proposed_list_is_direct_web_plus_referral_and_equals_agent_session() -> None:
    proposed = required_layers(ISSUE_79_TYPE, False)
    assert proposed == frozenset(ISSUE_79_LAYERS)
    assert proposed == required_layers("direct_web", False) | {"referral"}
    assert proposed == required_layers("ai_referral_agent_session", False)
    assert "discovery" not in proposed
    assert required_layers(ISSUE_79_TYPE, True) == proposed | {"delegation"}
    assert required_layers(ISSUE_79_TYPE, True) == required_layers(
        "ai_referral_agent_session", True
    )


def test_the_two_honest_chains_are_complete_under_both_rules() -> None:
    vectors = issue_79_vectors()
    for name in ("79-checkout-six-no-discovery", "79-checkout-seven-with-discovery"):
        vector = vectors[name]
        assert _verify(vector).chain_complete is True
        assert chain_complete_by_layers(
            vector["artifacts"], vector["ed25519_public_key_base64"], ISSUE_79_TYPE
        ) == (True, [])


def test_seven_with_discovery_is_vector_b_as_published() -> None:
    b = json.loads((ROOT / "vectors" / "v1.0.3" / "b-chain.json").read_text())
    assert issue_79_vectors()["79-checkout-seven-with-discovery"]["artifacts"] == b["artifacts"]


@pytest.mark.parametrize(
    ("name", "missing"),
    [
        ("79-checkout-no-fulfillment", "fulfillment"),
        ("79-checkout-no-cart-repeat-fulfillment", "cart"),
        ("79-checkout-no-referral", "referral"),
        ("79-checkout-no-intent", "intent"),
    ],
)
def test_count_minimum_accepts_a_chain_with_a_layer_missing(name: str, missing: str) -> None:
    vector = issue_79_vectors()[name]
    assert missing not in _types(vector)
    assert len(vector["artifacts"]) == 6
    assert _verify(vector).chain_complete is True  # v1.0.3 as published
    assert chain_complete_by_layers(
        vector["artifacts"], vector["ed25519_public_key_base64"], ISSUE_79_TYPE
    ) == (False, [missing])


def test_an_optional_discovery_artifact_decides_the_published_result() -> None:
    vectors = issue_79_vectors()
    with_discovery = vectors["79-checkout-no-intent"]
    without = vectors["79-checkout-five-no-intent-no-discovery"]
    assert _types(with_discovery) == ["discovery", *_types(without)]
    assert _verify(with_discovery).chain_complete is True
    assert _verify(without).chain_complete is False
    for vector in (with_discovery, without):  # the proposed list gives one answer for both
        assert chain_complete_by_layers(
            vector["artifacts"], vector["ed25519_public_key_base64"], ISSUE_79_TYPE
        ) == (False, ["intent"])


def test_relabelling_an_incomplete_agent_session_makes_it_complete_today() -> None:
    vector = issue_79_vectors()["79-checkout-no-fulfillment"]
    as_agent_session = _verify(vector, "ai_referral_agent_session")
    assert as_agent_session.valid and as_agent_session.chain_complete is False
    assert _verify(vector).chain_complete is True
    assert vector["relabel_check"] == {
        "transaction_type": "ai_referral_agent_session",
        "chain_complete": False,
    }
    # Under the proposed list the two labels give the same answer.
    assert chain_complete_by_layers(
        vector["artifacts"], vector["ed25519_public_key_base64"], ISSUE_79_TYPE
    ) == chain_complete_by_layers(
        vector["artifacts"], vector["ed25519_public_key_base64"], "ai_referral_agent_session"
    )


def test_a_tampered_artifact_cannot_fill_a_proposed_layer() -> None:
    vector = copy.deepcopy(issue_79_vectors()["79-checkout-six-no-discovery"])
    cart = next(a for a in vector["artifacts"] if a["artifact_type"] == "cart")
    cart["hash_input"]["payload"]["idempotency_key"] = "tampered"
    complete, missing = chain_complete_by_layers(
        vector["artifacts"], vector["ed25519_public_key_base64"], ISSUE_79_TYPE
    )
    assert complete is False and "cart" in missing


def test_delegation_branch_of_the_published_count_at_function_level() -> None:
    # No signed delegation chain is built here (third-party envelopes are not fabricated), so
    # the delegationPresent branch is checked on artifact types only.
    no_fulfillment = [
        "discovery",
        "referral",
        "intent",
        "delegation",
        "policy",
        "cart",
        "authorization",
    ]
    assert complete_by_layers(ISSUE_79_TYPE, True, no_fulfillment) == (True, [])
    assert complete_by_layers("ai_referral_agent_session", True, no_fulfillment) == (
        False,
        ["fulfillment"],
    )
    assert set(no_fulfillment) >= required_layers(ISSUE_79_TYPE, True) - {"fulfillment"}
