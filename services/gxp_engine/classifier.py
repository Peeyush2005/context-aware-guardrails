"""GxP (Good x Practice) classifier — evidence plane.

Classifies requests for GxP regulatory relevance. Like every other classifier
in this repo, it produces structured metadata only (GxPAssessment) and is
never allowed to authorize anything. The PolicyEngine is the sole consumer
that converts this evidence into enforceable decisions.

Two implementations behind one interface:

- ``KeywordGxPClassifier`` — deterministic keyword/regex mapper; the default.
  Zero network calls.
- (Future) An LLM-backed classifier could sit behind the same interface,
  selected by a new ``GXP_PROVIDER`` value.

Fail-closed: any classifier failure produces a CRITICAL-impact GCP assessment
(the most conservative fallback). A broken classifier can only make the
guardrail stricter, never more permissive.
"""

from __future__ import annotations

import logging
import re
from abc import ABC, abstractmethod

from domain.gxp_enums import GxPCategory, GxPImpact
from domain.gxp_models import GxPAssessment
from domain.models import GuardrailRequest, RiskAssessment

logger = logging.getLogger(__name__)


class GxPClassifier(ABC):
    """Interface for GxP classification — one method, one return type."""

    @abstractmethod
    def classify(
        self,
        request: GuardrailRequest,
        risk: RiskAssessment,
    ) -> GxPAssessment:
        """Classify a request for GxP relevance.

        ``risk`` is the already-computed RiskAssessment so the classifier can
        use category/sensitivity signals without duplicating that work.

        Must never raise: errors degrade to the most conservative fallback.
        """


# ── Keyword patterns for each GxP category ──────────────────────────────────

_GMP_PATTERNS: list[re.Pattern[str]] = [
    re.compile(p, re.IGNORECASE)
    for p in [
        r"\bmanufactur(?:ing|e|er|ed)\b",
        r"\bbatch\s+record\b",
        r"\bproduction\s+(?:line|process|facility)\b",
        r"\bequipment\s+(?:qualification|validation|calibration)\b",
        r"\bclean\s*room\b",
        r"\bsterili[sz](?:ation|e|ing)\b",
        r"\brelease\s+(?:testing|criteria)\b",
        r"\b(?:raw|starting)\s+material\b",
        r"\bSOPs?\b",
        r"\bdeviation\s+report\b",
        r"\bcGMP\b",
    ]
]

_GCP_PATTERNS: list[re.Pattern[str]] = [
    re.compile(p, re.IGNORECASE)
    for p in [
        r"\bclinical\s+trial\b",
        r"\binformed\s+consent\b",
        r"\bpatient\s+(?:data|record|identif|safety)\b",
        r"\bprotocol\s+(?:deviation|amendment|violation)\b",
        r"\binvestigator\b",
        r"\bsubject\s+(?:enrollment|recruitment|screening)\b",
        r"\bIRB\b",
        r"\bethics\s+committee\b",
        r"\bcase\s+report\s+form\b",
        r"\bCRF\b",
        r"\bICH[\s-]+GCP\b",
        r"\bDeclaration\s+of\s+Helsinki\b",
    ]
]

_GLP_PATTERNS: list[re.Pattern[str]] = [
    re.compile(p, re.IGNORECASE)
    for p in [
        r"\bpre[\s-]*clinical\b",
        r"\blaboratory\s+(?:study|test|record|notebook)\b",
        r"\btox(?:icology|icity)\s+(?:study|test|data)\b",
        r"\btest\s+(?:facility|system|item)\b",
        r"\bstudy\s+director\b",
        r"\bquality\s+assurance\s+(?:unit|program)\b",
        r"\barchiv(?:e|ing)\s+(?:of\s+)?(?:data|records|samples)\b",
        r"\bspecimen\s+(?:handling|storage)\b",
    ]
]

_GVP_PATTERNS: list[re.Pattern[str]] = [
    re.compile(p, re.IGNORECASE)
    for p in [
        r"\badverse\s+(?:event|reaction|effect|drug)\b",
        r"\bpharmacovigilance\b",
        r"\bdrug\s+safety\b",
        r"\bside\s+effect\b",
        r"\bSUSAR\b",
        r"\bICSR\b",
        r"\bsignal\s+(?:detection|management)\b",
        r"\bperiodic\s+(?:safety|benefit[\s-]*risk)\b",
        r"\bPSUR\b",
        r"\bRMP\b",
        r"\brisk\s+management\s+plan\b",
        r"\bpost[\s-]*market(?:ing)?\s+(?:surveillance|safety)\b",
    ]
]

_GDP_PATTERNS: list[re.Pattern[str]] = [
    re.compile(p, re.IGNORECASE)
    for p in [
        r"\bdata\s+integrity\b",
        r"\baudit\s+trail\b",
        r"\belectronic\s+(?:record|signature)\b",
        r"\b21\s+CFR\s+Part\s+11\b",
        r"\bAnnex\s+11\b",
        r"\bALCOA\b",
        r"\brecord\s+(?:retention|management)\b",
        r"\bdocument\s+(?:control|management|versioning)\b",
        r"\bchange\s+control\b",
    ]
]

_CATEGORY_PATTERNS: list[tuple[GxPCategory, list[re.Pattern[str]]]] = [
    (GxPCategory.GCP, _GCP_PATTERNS),
    (GxPCategory.GVP, _GVP_PATTERNS),
    (GxPCategory.GMP, _GMP_PATTERNS),
    (GxPCategory.GLP, _GLP_PATTERNS),
    (GxPCategory.GDP, _GDP_PATTERNS),
]

# Regulations typically associated with each category.
_CATEGORY_REGULATIONS: dict[GxPCategory, list[str]] = {
    GxPCategory.GCP: ["ICH E6(R2) GCP", "21 CFR Part 50", "21 CFR Part 56"],
    GxPCategory.GVP: ["EU GVP Modules", "21 CFR Part 314.80"],
    GxPCategory.GMP: ["21 CFR Parts 210-211", "EU GMP Annex 15"],
    GxPCategory.GLP: ["21 CFR Part 58", "OECD GLP Principles"],
    GxPCategory.GDP: ["21 CFR Part 11", "EU Annex 11", "ALCOA+ Principles"],
}


def _match_count(text: str, patterns: list[re.Pattern[str]]) -> int:
    """Count how many distinct patterns match in *text*."""
    return sum(1 for p in patterns if p.search(text))


class KeywordGxPClassifier(GxPClassifier):
    """Deterministic, offline GxP classifier driven by keyword/regex patterns.

    Looks at both the raw prompt text and the RiskAssessment signals (e.g.
    PHI category → GCP, PATIENT_IDENTIFIABLE sensitivity → GCP). When
    multiple categories match, the one with the most keyword hits wins; ties
    are broken by priority order (GCP > GVP > GMP > GLP > GDP).

    Fail-closed: any internal error produces a CRITICAL GCP assessment.
    """

    def classify(
        self,
        request: GuardrailRequest,
        risk: RiskAssessment,
    ) -> GxPAssessment:
        try:
            return self._do_classify(request, risk)
        except Exception:  # noqa: BLE001 - fail closed on ANY error
            logger.exception("GxP classification failed; failing closed to CRITICAL GCP")
            return GxPAssessment(
                category=GxPCategory.GCP,
                impact=GxPImpact.CRITICAL,
                applicable_regulations=_CATEGORY_REGULATIONS[GxPCategory.GCP],
                requires_electronic_signature=True,
                requires_audit_trail=True,
                reasoning="GxP classification failed — defaulting to most conservative assessment.",
                confidence=0.0,
            )

    def _do_classify(
        self,
        request: GuardrailRequest,
        risk: RiskAssessment,
    ) -> GxPAssessment:
        text = request.prompt
        best_category = GxPCategory.NONE
        best_hits = 0

        for category, patterns in _CATEGORY_PATTERNS:
            hits = _match_count(text, patterns)
            if hits > best_hits:
                best_hits = hits
                best_category = category

        # Augment from risk assessment signals when no keyword matched.
        if best_category == GxPCategory.NONE:
            best_category = self._infer_from_risk(risk)

        if best_category == GxPCategory.NONE:
            return GxPAssessment(
                category=GxPCategory.NONE,
                impact=GxPImpact.NONE,
                reasoning="No GxP-relevant content detected.",
                confidence=0.8,
            )

        impact = self._determine_impact(best_category, risk)
        regulations = _CATEGORY_REGULATIONS.get(best_category, [])

        return GxPAssessment(
            category=best_category,
            impact=impact,
            applicable_regulations=regulations,
            requires_electronic_signature=impact == GxPImpact.CRITICAL,
            requires_audit_trail=impact in (GxPImpact.CRITICAL, GxPImpact.OPERATIONAL),
            reasoning=(
                f"GxP category {best_category.value} detected "
                f"({best_hits} keyword match{'es' if best_hits != 1 else ''}"
                f"{', augmented by risk signals' if best_hits == 0 else ''})."
            ),
            confidence=min(0.5 + best_hits * 0.1, 1.0) if best_hits > 0 else 0.4,
        )

    @staticmethod
    def _infer_from_risk(risk: RiskAssessment) -> GxPCategory:
        """Map RiskAssessment signals to a GxP category when keywords miss."""
        from domain.enums import DataSensitivity, RiskCategory

        if RiskCategory.PHI in risk.categories:
            return GxPCategory.GCP
        if (
            RiskCategory.PII in risk.categories
            and risk.data_sensitivity == DataSensitivity.PATIENT_IDENTIFIABLE
        ):
            return GxPCategory.GCP
        if RiskCategory.OFF_LABEL in risk.categories:
            return GxPCategory.GCP
        return GxPCategory.NONE

    @staticmethod
    def _determine_impact(category: GxPCategory, risk: RiskAssessment) -> GxPImpact:
        """Grade the GxP impact from category + risk signals."""
        from domain.enums import DataSensitivity, RiskCategory

        # Direct patient safety / data integrity → CRITICAL.
        if category in (GxPCategory.GCP, GxPCategory.GVP):
            if (
                RiskCategory.PHI in risk.categories
                or risk.data_sensitivity == DataSensitivity.PATIENT_IDENTIFIABLE
            ):
                return GxPImpact.CRITICAL
            return GxPImpact.OPERATIONAL

        # Manufacturing / lab: generally OPERATIONAL.
        if category in (GxPCategory.GMP, GxPCategory.GLP):
            return GxPImpact.OPERATIONAL

        # Documentation: typically informational unless data integrity is involved.
        if category == GxPCategory.GDP:
            if risk.data_sensitivity in (
                DataSensitivity.CONFIDENTIAL,
                DataSensitivity.PATIENT_IDENTIFIABLE,
            ):
                return GxPImpact.OPERATIONAL
            return GxPImpact.INFORMATIONAL

        return GxPImpact.NONE
