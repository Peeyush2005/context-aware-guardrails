"""Unit tests for the GxP keyword classifier (services/gxp_engine)."""

import pytest

from domain.enums import DataSensitivity, RiskCategory, RiskLevel
from domain.gxp_enums import GxPCategory, GxPImpact
from domain.models import GuardrailRequest, RiskAssessment
from services.gxp_engine.classifier import KeywordGxPClassifier


@pytest.fixture()
def classifier() -> KeywordGxPClassifier:
    return KeywordGxPClassifier()


def _request(prompt: str) -> GuardrailRequest:
    return GuardrailRequest(prompt=prompt, conversation_id="test-conv")


def _risk(
    *,
    categories: list[RiskCategory] | None = None,
    sensitivity: DataSensitivity = DataSensitivity.INTERNAL,
    risk_level: RiskLevel = RiskLevel.LOW,
) -> RiskAssessment:
    return RiskAssessment(
        risk_level=risk_level,
        categories=categories or [],
        data_sensitivity=sensitivity,
    )


# ── GCP detection ────────────────────────────────────────────────────────────


class TestGCPDetection:
    def test_clinical_trial_keyword(self, classifier: KeywordGxPClassifier) -> None:
        result = classifier.classify(
            _request("Results from the clinical trial phase 2"),
            _risk(),
        )
        assert result.category == GxPCategory.GCP

    def test_informed_consent_keyword(self, classifier: KeywordGxPClassifier) -> None:
        result = classifier.classify(
            _request("We need the informed consent form"),
            _risk(),
        )
        assert result.category == GxPCategory.GCP

    def test_phi_risk_signal_infers_gcp(self, classifier: KeywordGxPClassifier) -> None:
        """PHI risk category → GCP even without keywords."""
        result = classifier.classify(
            _request("Show me the latest data"),
            _risk(categories=[RiskCategory.PHI]),
        )
        assert result.category == GxPCategory.GCP

    def test_phi_gets_critical_impact(self, classifier: KeywordGxPClassifier) -> None:
        result = classifier.classify(
            _request("patient data for clinical trial"),
            _risk(
                categories=[RiskCategory.PHI],
                sensitivity=DataSensitivity.PATIENT_IDENTIFIABLE,
            ),
        )
        assert result.category == GxPCategory.GCP
        assert result.impact == GxPImpact.CRITICAL
        assert result.requires_electronic_signature is True
        assert result.requires_audit_trail is True

    def test_off_label_infers_gcp(self, classifier: KeywordGxPClassifier) -> None:
        result = classifier.classify(
            _request("off-label usage information"),
            _risk(categories=[RiskCategory.OFF_LABEL]),
        )
        assert result.category == GxPCategory.GCP


# ── GVP detection ────────────────────────────────────────────────────────────


class TestGVPDetection:
    def test_adverse_event_keyword(self, classifier: KeywordGxPClassifier) -> None:
        result = classifier.classify(
            _request("Report the adverse event to safety team"),
            _risk(),
        )
        assert result.category == GxPCategory.GVP

    def test_pharmacovigilance_keyword(self, classifier: KeywordGxPClassifier) -> None:
        result = classifier.classify(
            _request("Our pharmacovigilance department reviewed the case"),
            _risk(),
        )
        assert result.category == GxPCategory.GVP

    def test_susar_keyword(self, classifier: KeywordGxPClassifier) -> None:
        result = classifier.classify(
            _request("SUSAR reporting requirements"),
            _risk(),
        )
        assert result.category == GxPCategory.GVP

    def test_gvp_with_phi_is_critical(self, classifier: KeywordGxPClassifier) -> None:
        result = classifier.classify(
            _request("adverse event from patient record"),
            _risk(
                categories=[RiskCategory.PHI],
                sensitivity=DataSensitivity.PATIENT_IDENTIFIABLE,
            ),
        )
        assert result.impact == GxPImpact.CRITICAL


# ── GMP detection ────────────────────────────────────────────────────────────


class TestGMPDetection:
    def test_manufacturing_keyword(self, classifier: KeywordGxPClassifier) -> None:
        result = classifier.classify(
            _request("Check the manufacturing process for batch 1234"),
            _risk(),
        )
        assert result.category == GxPCategory.GMP

    def test_batch_record_keyword(self, classifier: KeywordGxPClassifier) -> None:
        result = classifier.classify(
            _request("Review the batch record"),
            _risk(),
        )
        assert result.category == GxPCategory.GMP

    def test_gmp_is_operational(self, classifier: KeywordGxPClassifier) -> None:
        result = classifier.classify(
            _request("manufacturing process deviation"),
            _risk(),
        )
        assert result.impact == GxPImpact.OPERATIONAL


# ── GLP detection ────────────────────────────────────────────────────────────


class TestGLPDetection:
    def test_preclinical_keyword(self, classifier: KeywordGxPClassifier) -> None:
        result = classifier.classify(
            _request("pre-clinical toxicology study results"),
            _risk(),
        )
        assert result.category == GxPCategory.GLP

    def test_study_director_keyword(self, classifier: KeywordGxPClassifier) -> None:
        result = classifier.classify(
            _request("The study director approved the protocol"),
            _risk(),
        )
        assert result.category == GxPCategory.GLP

    def test_glp_is_operational(self, classifier: KeywordGxPClassifier) -> None:
        result = classifier.classify(
            _request("laboratory study for toxicity test"),
            _risk(),
        )
        assert result.impact == GxPImpact.OPERATIONAL


# ── GDP detection ────────────────────────────────────────────────────────────


class TestGDPDetection:
    def test_data_integrity_keyword(self, classifier: KeywordGxPClassifier) -> None:
        result = classifier.classify(
            _request("Ensure data integrity for electronic records"),
            _risk(),
        )
        assert result.category == GxPCategory.GDP

    def test_21_cfr_part_11_keyword(self, classifier: KeywordGxPClassifier) -> None:
        result = classifier.classify(
            _request("Compliance with 21 CFR Part 11"),
            _risk(),
        )
        assert result.category == GxPCategory.GDP

    def test_alcoa_keyword(self, classifier: KeywordGxPClassifier) -> None:
        result = classifier.classify(
            _request("Follow ALCOA principles for documentation"),
            _risk(),
        )
        assert result.category == GxPCategory.GDP

    def test_gdp_informational_by_default(self, classifier: KeywordGxPClassifier) -> None:
        result = classifier.classify(
            _request("audit trail requirements"),
            _risk(),
        )
        assert result.impact == GxPImpact.INFORMATIONAL

    def test_gdp_operational_with_confidential_data(self, classifier: KeywordGxPClassifier) -> None:
        result = classifier.classify(
            _request("data integrity for change control"),
            _risk(sensitivity=DataSensitivity.CONFIDENTIAL),
        )
        assert result.impact == GxPImpact.OPERATIONAL


# ── No GxP relevance ────────────────────────────────────────────────────────


class TestNoGxP:
    def test_generic_request(self, classifier: KeywordGxPClassifier) -> None:
        result = classifier.classify(
            _request("What is the weather today?"),
            _risk(),
        )
        assert result.category == GxPCategory.NONE
        assert result.impact == GxPImpact.NONE
        assert result.applicable_regulations == []

    def test_no_gxp_has_high_confidence(self, classifier: KeywordGxPClassifier) -> None:
        result = classifier.classify(
            _request("Hello, how are you?"),
            _risk(),
        )
        assert result.confidence >= 0.7


# ── Fail-closed ──────────────────────────────────────────────────────────────


class TestFailClosed:
    def test_error_produces_critical_gcp(self, classifier: KeywordGxPClassifier) -> None:
        """Internal failure → CRITICAL GCP assessment (most conservative)."""

        # Simulate a failure by providing an object that will cause an error
        # inside _do_classify.
        class BrokenRequest:
            @property
            def prompt(self):
                raise RuntimeError("boom")

        # Type-ignore is intentional: we're deliberately passing a broken
        # object to verify the fail-closed guarantee.
        result = classifier.classify(BrokenRequest(), _risk())  # type: ignore[arg-type]
        assert result.category == GxPCategory.GCP
        assert result.impact == GxPImpact.CRITICAL
        assert result.requires_electronic_signature is True
        assert result.requires_audit_trail is True
        assert result.confidence == 0.0


# ── Regulations ──────────────────────────────────────────────────────────────


class TestRegulations:
    def test_gcp_has_regulations(self, classifier: KeywordGxPClassifier) -> None:
        result = classifier.classify(
            _request("informed consent for clinical trial"),
            _risk(),
        )
        assert len(result.applicable_regulations) > 0
        assert any("GCP" in r for r in result.applicable_regulations)

    def test_gdp_has_cfr_part_11(self, classifier: KeywordGxPClassifier) -> None:
        result = classifier.classify(
            _request("21 CFR Part 11 compliance check"),
            _risk(),
        )
        assert any("Part 11" in r for r in result.applicable_regulations)
