"""AEP v1.0.3-final: the §5 layer rule, the §2.7 presence check, vector (b), and upstream #103."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from aep_verify.chain import (
    CHAIN_LEVEL_FIELDS,
    SPEC_VERSION_1_0_3,
    SUPPORTED_SPEC_VERSIONS,
    complete_by_layers,
    required_layers,
    verify_chain,
)
from aep_verify.keys import public_key_from_base64
from aep_verify.upstream_vectors import (
    _sign_chain,
    _test_key,
    issue_103_vectors,
    rc2_count_complete,
)
from aep_verify.vectors import run_vectors

ROOT = Path(__file__).resolve().parent.parent
V103 = ROOT / "vectors" / "v1.0.3"


def _b() -> dict[str, Any]:
    return json.loads((V103 / "b-chain.json").read_text())


def _verify(vector: dict[str, Any], artifacts: list[dict[str, Any]] | None = None) -> Any:
    return verify_chain(
        artifacts if artifacts is not None else vector["artifacts"],
        public_key_from_base64(vector["ed25519_public_key_base64"]),
        transaction_type=vector["transaction_type"],
        sealed_bundle_hash=vector["sealed_bundle_hash"],
    )


# -- versions --------------------------------------------------------------------------------


def test_both_versions_are_supported() -> None:
    assert SUPPORTED_SPEC_VERSIONS == {"aep-1.0.3-rc.2", "aep-1.0.3"}


def test_unknown_version_is_still_refused() -> None:
    b = _b()
    private, _ = _test_key()
    steps = [copy.deepcopy(a["hash_input"]) for a in b["artifacts"]]
    for step in steps:
        step["metadata"]["spec_version"] = "aep-1.0.4"
    result = _verify(b, _sign_chain(steps, private))
    assert result.valid is False and result.artifacts_verified == 0
    assert "unsupported spec_version 'aep-1.0.4'" in result.errors[0]


# -- vector (b) -----------------------------------------------------------------------------


def test_v103_vector_b_matches_its_expected_verification() -> None:
    b = _b()
    result = _verify(b)
    observed = result.to_dict()
    assert {k: observed[k] for k in b["expected_verification"]} == b["expected_verification"]
    assert result.spec_version == SPEC_VERSION_1_0_3
    assert result.seal_valid is True and result.errors == [] and result.warnings == []


def test_v103_vector_directory_has_no_failures() -> None:
    cases = run_vectors(V103)
    assert [c for c in cases if c.status == "FAIL"] == []
    assert any(c.name == "key-order-non-bmp-utf16" and c.status == "PASS" for c in cases)


# -- §5 layer rule --------------------------------------------------------------------------


def test_required_layers_match_appendix_b() -> None:
    agent = ("referral", "intent", "policy", "cart", "authorization", "fulfillment")
    assert required_layers("ai_referral_agent_session", False) == agent
    assert required_layers("ai_referral_agent_session", True) == (
        "referral",
        "intent",
        "delegation",
        "policy",
        "cart",
        "authorization",
        "fulfillment",
    )
    assert required_layers("ai_referral_standard_checkout", True) is None
    assert required_layers("agent_session_only", False) == agent[1:]
    assert required_layers("direct_web", True) == agent[1:]  # delegation never expected
    assert "discovery" not in sum(
        (required_layers(t, d) or () for t in ("direct_web", "agent_session_only") for d in (0, 1)),
        (),
    )


def test_repeats_and_refunds_do_not_change_the_answer() -> None:
    base = ["intent", "policy", "cart", "authorization", "fulfillment"]
    assert complete_by_layers("direct_web", False, base) == (True, [])
    assert complete_by_layers("direct_web", False, base + ["fulfillment", "refund"]) == (True, [])
    assert complete_by_layers("direct_web", False, [k for k in base if k != "cart"]) == (
        False,
        ["cart"],
    )


def test_standard_checkout_keeps_the_count_minimum() -> None:
    six = ["referral", "intent", "policy", "cart", "authorization", "fulfillment"]
    assert complete_by_layers("ai_referral_standard_checkout", False, six) == (True, [])
    assert complete_by_layers("ai_referral_standard_checkout", False, six[:-1] + ["refund"])[0] is (
        False
    )


def test_a_tampered_artifact_cannot_fill_a_layer() -> None:
    b = _b()
    artifacts = copy.deepcopy(b["artifacts"])
    cart = next(a for a in artifacts if a["artifact_type"] == "cart")
    cart["hash_input"]["payload"]["note"] = "edited after signing"
    result = _verify(b, artifacts)
    assert result.valid is False and result.chain_complete is False
    assert any("['cart']" in w for w in result.warnings)


# -- §2.7 presence check (gated on 1.0.3) ---------------------------------------------------


@pytest.mark.parametrize("field", CHAIN_LEVEL_FIELDS[:3])
def test_v103_chain_missing_a_chain_level_field_is_invalid(field: str) -> None:
    b = _b()
    private, _ = _test_key()
    steps = [copy.deepcopy(a["hash_input"]) for a in b["artifacts"]]
    del steps[2]["metadata"][field]
    result = _verify(b, _sign_chain(steps, private))
    assert result.valid is False
    assert any(f"metadata.{field} missing" in e for e in result.errors)


def test_v103_chain_missing_idempotency_key_is_invalid() -> None:
    b = _b()
    private, _ = _test_key()
    steps = [copy.deepcopy(a["hash_input"]) for a in b["artifacts"]]
    del steps[3]["payload"]["idempotency_key"]
    result = _verify(b, _sign_chain(steps, private))
    assert result.valid is False
    assert any("payload.idempotency_key missing" in e for e in result.errors)


def test_v103_chain_with_a_second_chain_id_is_invalid() -> None:
    b = _b()
    private, _ = _test_key()
    steps = [copy.deepcopy(a["hash_input"]) for a in b["artifacts"]]
    steps[4]["metadata"]["chain_id"] = "00000000-0000-4000-8000-000000000000"
    result = _verify(b, _sign_chain(steps, private))
    assert result.valid is False
    assert any("metadata.chain_id" in e and "differs" in e for e in result.errors)


def test_rc2_chains_are_not_held_to_the_1_0_3_presence_check() -> None:
    rc2 = json.loads((ROOT / "vectors" / "v1.0.3-rc.2" / "b-chain.json").read_text())
    from aep_verify.keys import public_key_from_base64 as pk

    keys = json.loads((ROOT / "vectors" / "v1.0.3-rc.2" / "keys.json").read_text())
    result = verify_chain(
        rc2["artifacts"],
        pk(keys["public_key_base64"]),
        transaction_type=rc2["transaction_type"],
        sealed_bundle_hash=rc2["sealed_bundle_hash"],
    )
    assert result.valid and result.errors == []


# -- upstream #103 ---------------------------------------------------------------------------


def test_issue_103_both_chains_are_complete() -> None:
    vectors = issue_103_vectors()
    six = vectors["103-agent-session-six-no-discovery"]
    seven = vectors["103-agent-session-seven-with-discovery"]
    assert [a["artifact_type"] for a in six["artifacts"]] == [
        "referral",
        "intent",
        "policy",
        "cart",
        "authorization",
        "fulfillment",
    ]
    assert seven["artifacts"] == _b()["artifacts"]  # vector (b) exactly as published
    for vector in (six, seven):
        result = _verify(vector)
        observed = result.to_dict()
        assert {k: observed[k] for k in vector["expected_verification"]} == vector[
            "expected_verification"
        ]
        assert result.seal_valid is True and result.errors == [] and result.warnings == []


def test_issue_103_the_six_artifact_chain_was_incomplete_under_the_rc2_count() -> None:
    vectors = issue_103_vectors()
    six = vectors["103-agent-session-six-no-discovery"]
    seven = vectors["103-agent-session-seven-with-discovery"]
    assert rc2_count_complete(six["artifacts"], six["transaction_type"]) is False
    assert rc2_count_complete(seven["artifacts"], seven["transaction_type"]) is True
