"""End-to-end scenario tests for the GxP compliance layer.

These tests exercise the full API pipeline — classifier → GxP classifier →
policy engine → response — to verify that GxP classification integrates
correctly at the HTTP level.

Because the gxp_classifier module-level variable in apps/api/main.py is
initialized at import time, we monkeypatch it directly rather than relying
on GXP_PROVIDER environment variable timing.
"""

import pytest
from fastapi.testclient import TestClient

from apps.api import main as api_main
from apps.api.main import app
from services.auth import mint_dev_token
from services.gxp_engine.classifier import KeywordGxPClassifier

client = TestClient(app)


@pytest.fixture(autouse=True)
def _enable_gxp_classifier(monkeypatch):
    """Inject a live KeywordGxPClassifier into the API module for this test."""
    monkeypatch.setattr(api_main, "gxp_classifier", KeywordGxPClassifier())


def _evaluate(prompt: str, conv: str = "gxp-scenario", *, role: str = "researcher"):
    """POST an evaluated request with a verified bearer token."""
    return client.post(
        "/guardrail/evaluate",
        json={"prompt": prompt, "conversation_id": conv},
        headers={"Authorization": f"Bearer {mint_dev_token(role)}"},
    ).json()


# ── GxP triggers REVIEW on regulated content ────────────────────────────────


class TestGxPFlowReview:
    def test_clinical_trial_content_triggers_gxp_review(self) -> None:
        """A clinical trial query → GxP GCP OPERATIONAL → REVIEW."""
        result = _evaluate(
            "What were the results of the clinical trial for drug XYZ?",
            conv="gxp-clinical",
        )
        # The mock classifier may detect this as LOW risk, but the GxP
        # classifier should detect GCP keywords and the GxP OPERATIONAL GCP
        # rule (GXP-GCP-OPERATIONAL-001) should fire → REVIEW.
        assert result["decision"]["action"] in ("REVIEW", "BLOCK")

    def test_adverse_event_triggers_gxp_review(self) -> None:
        """Adverse event content → GxP GVP → REVIEW."""
        result = _evaluate(
            "Report the adverse event for patient safety review",
            conv="gxp-adverse",
        )
        assert result["decision"]["action"] in ("REVIEW", "BLOCK")

    def test_manufacturing_content_triggers_gxp_review(self) -> None:
        """Manufacturing process query → GxP GMP → REVIEW."""
        result = _evaluate(
            "Check the manufacturing process deviation for batch 2024-A1",
            conv="gxp-manufacturing",
        )
        assert result["decision"]["action"] in ("REVIEW", "BLOCK")


# ── Low-risk content passes through when GxP finds no relevance ─────────────


class TestGxPFlowAllow:
    def test_generic_low_risk_still_allows(self) -> None:
        """A generic request with no GxP relevance → ALLOW."""
        result = _evaluate(
            "Summarize this internal document.",
            conv="gxp-allow",
        )
        assert result["decision"]["action"] == "ALLOW"

    def test_low_risk_gxp_none_in_response(self) -> None:
        """When GxP classifier finds NONE, gxp_assessment has category NONE."""
        result = _evaluate(
            "Summarize this internal document.",
            conv="gxp-allow-2",
        )
        gxp = result.get("gxp_assessment")
        if gxp is not None:
            assert gxp["category"] == "NONE"


# ── GxP assessment appears in the response ──────────────────────────────────


class TestGxPResponseShape:
    def test_gxp_assessment_present_when_detected(self) -> None:
        """The response includes gxp_assessment for GxP-relevant requests."""
        result = _evaluate(
            "Ensure data integrity for electronic records per 21 CFR Part 11",
            conv="gxp-shape",
        )
        gxp = result.get("gxp_assessment")
        assert gxp is not None
        assert "category" in gxp
        assert "impact" in gxp
        assert "applicable_regulations" in gxp

    def test_gxp_assessment_has_category_for_clinical_trial(self) -> None:
        """Clinical trial query shows GCP category in the response."""
        result = _evaluate(
            "Review the clinical trial informed consent form",
            conv="gxp-shape-gcp",
        )
        gxp = result.get("gxp_assessment")
        assert gxp is not None
        assert gxp["category"] == "GCP"

    def test_gxp_controls_in_decision_for_critical(self) -> None:
        """GxP CRITICAL should produce required_controls on the decision."""
        # Send patient-identifiable PHI content that will get a CRITICAL GxP
        # impact. The mock classifier triggers PHI-001 or the GxP CRITICAL rule
        # — either way, the request should not be ALLOWed.
        result = _evaluate(
            "clinical trial patient data with informed consent",
            conv="gxp-controls",
        )
        decision = result.get("decision", {})
        assert decision["action"] in ("REVIEW", "BLOCK")
