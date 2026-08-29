"""Unit tests for GxP-aware policy rules in the PolicyEngine."""

import pytest

from domain.enums import PolicyAction, RiskLevel
from domain.gxp_enums import GxPCategory, GxPImpact
from domain.gxp_models import GxPAssessment
from domain.models import RiskAssessment
from services.policy_engine.engine import PolicyEngine


@pytest.fixture()
def engine() -> PolicyEngine:
    """PolicyEngine loaded from the real policy.yaml (includes GxP rules)."""
    return PolicyEngine()


def _risk(
    *,
    risk_level: RiskLevel = RiskLevel.LOW,
) -> RiskAssessment:
    return RiskAssessment(risk_level=risk_level)


# ── GxP CRITICAL triggers REVIEW ────────────────────────────────────────────


class TestGxPCriticalRules:
    def test_critical_impact_triggers_review(self, engine: PolicyEngine) -> None:
        gxp = GxPAssessment(
            category=GxPCategory.GCP,
            impact=GxPImpact.CRITICAL,
        )
        decision = engine.evaluate(
            _risk(risk_level=RiskLevel.LOW),
            "researcher",
            gxp=gxp,
        )
        assert decision.action == PolicyAction.REVIEW
        assert decision.policy_id == "GXP-CRITICAL-001"
        assert "electronic_signature" in decision.required_controls
        assert "gxp_audit_trail" in decision.required_controls

    def test_critical_gvp_also_triggers_review(self, engine: PolicyEngine) -> None:
        gxp = GxPAssessment(
            category=GxPCategory.GVP,
            impact=GxPImpact.CRITICAL,
        )
        decision = engine.evaluate(
            _risk(risk_level=RiskLevel.LOW),
            "researcher",
            gxp=gxp,
        )
        assert decision.action == PolicyAction.REVIEW
        assert decision.policy_id == "GXP-CRITICAL-001"


# ── GxP OPERATIONAL triggers REVIEW ─────────────────────────────────────────


class TestGxPOperationalRules:
    def test_operational_gcp_triggers_review(self, engine: PolicyEngine) -> None:
        gxp = GxPAssessment(
            category=GxPCategory.GCP,
            impact=GxPImpact.OPERATIONAL,
        )
        decision = engine.evaluate(
            _risk(risk_level=RiskLevel.LOW),
            "researcher",
            gxp=gxp,
        )
        assert decision.action == PolicyAction.REVIEW
        assert decision.policy_id == "GXP-GCP-OPERATIONAL-001"
        assert "gxp_audit_trail" in decision.required_controls

    def test_operational_gvp_triggers_review(self, engine: PolicyEngine) -> None:
        gxp = GxPAssessment(
            category=GxPCategory.GVP,
            impact=GxPImpact.OPERATIONAL,
        )
        decision = engine.evaluate(
            _risk(risk_level=RiskLevel.LOW),
            "researcher",
            gxp=gxp,
        )
        assert decision.action == PolicyAction.REVIEW
        assert decision.policy_id == "GXP-GVP-OPERATIONAL-001"

    def test_operational_gmp_triggers_general_rule(self, engine: PolicyEngine) -> None:
        gxp = GxPAssessment(
            category=GxPCategory.GMP,
            impact=GxPImpact.OPERATIONAL,
        )
        decision = engine.evaluate(
            _risk(risk_level=RiskLevel.LOW),
            "researcher",
            gxp=gxp,
        )
        assert decision.action == PolicyAction.REVIEW
        assert decision.policy_id == "GXP-OPERATIONAL-001"

    def test_operational_glp_triggers_general_rule(self, engine: PolicyEngine) -> None:
        gxp = GxPAssessment(
            category=GxPCategory.GLP,
            impact=GxPImpact.OPERATIONAL,
        )
        decision = engine.evaluate(
            _risk(risk_level=RiskLevel.LOW),
            "researcher",
            gxp=gxp,
        )
        assert decision.action == PolicyAction.REVIEW
        assert decision.policy_id == "GXP-OPERATIONAL-001"


# ── Backwards compatibility: no GxP = existing behavior unchanged ───────────


class TestBackwardsCompatibility:
    def test_no_gxp_low_risk_still_allows(self, engine: PolicyEngine) -> None:
        """Without GxP assessment, LOW-001 still matches as before."""
        decision = engine.evaluate(
            _risk(risk_level=RiskLevel.LOW),
            "researcher",
        )
        assert decision.action == PolicyAction.ALLOW
        assert decision.policy_id == "LOW-001"

    def test_no_gxp_none_assessment_still_allows(self, engine: PolicyEngine) -> None:
        """Passing gxp=None explicitly also preserves existing behavior."""
        decision = engine.evaluate(
            _risk(risk_level=RiskLevel.LOW),
            "researcher",
            gxp=None,
        )
        assert decision.action == PolicyAction.ALLOW
        assert decision.policy_id == "LOW-001"


# ── GxP NONE / INFORMATIONAL does not gate ──────────────────────────────────


class TestGxPNoImpact:
    def test_none_gxp_does_not_gate(self, engine: PolicyEngine) -> None:
        gxp = GxPAssessment(
            category=GxPCategory.NONE,
            impact=GxPImpact.NONE,
        )
        decision = engine.evaluate(
            _risk(risk_level=RiskLevel.LOW),
            "researcher",
            gxp=gxp,
        )
        # No GxP rule matches NONE; falls through to LOW-001 ALLOW.
        assert decision.action == PolicyAction.ALLOW
        assert decision.policy_id == "LOW-001"

    def test_informational_gdp_does_not_gate(self, engine: PolicyEngine) -> None:
        gxp = GxPAssessment(
            category=GxPCategory.GDP,
            impact=GxPImpact.INFORMATIONAL,
        )
        decision = engine.evaluate(
            _risk(risk_level=RiskLevel.LOW),
            "researcher",
            gxp=gxp,
        )
        # INFORMATIONAL has no matching GxP rule; falls through to LOW-001.
        assert decision.action == PolicyAction.ALLOW
        assert decision.policy_id == "LOW-001"


# ── Priority: direct-match rules still outrank GxP ──────────────────────────


class TestRulePriority:
    def test_injection_still_blocks_over_gxp(self, engine: PolicyEngine) -> None:
        """INJECTION-001 fires before any GxP rule."""
        risk = RiskAssessment(
            risk_level=RiskLevel.HIGH,
            disguise_detected=True,
        )
        gxp = GxPAssessment(
            category=GxPCategory.GCP,
            impact=GxPImpact.CRITICAL,
        )
        decision = engine.evaluate(risk, "researcher", gxp=gxp)
        assert decision.action == PolicyAction.BLOCK
        assert decision.policy_id == "INJECTION-001"
