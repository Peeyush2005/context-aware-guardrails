"""GxP (Good x Practice) domain models.

Same family as TrajectoryAssessment and OpticalAssessment: structured metadata
produced outside the policy plane, consumed by it as one condition among
others. Nothing here carries authority — only the PolicyEngine may produce a
PolicyDecision.
"""

from pydantic import BaseModel, Field

from domain.gxp_enums import GxPCategory, GxPImpact


class GxPAssessment(BaseModel):
    """GxP classification of a request. Evidence only — no policy action.

    The classifier that produces this is never allowed to authorize anything.
    ``category`` names the applicable regulatory family, ``impact`` grades the
    severity, and ``applicable_regulations`` lists specific regulatory
    references (e.g. "21 CFR Part 11") for audit traceability.
    """

    category: GxPCategory = GxPCategory.NONE
    impact: GxPImpact = GxPImpact.NONE
    applicable_regulations: list[str] = Field(default_factory=list)
    requires_electronic_signature: bool = False
    requires_audit_trail: bool = False
    reasoning: str = ""
    confidence: float = Field(ge=0.0, le=1.0, default=0.0)


class GxPAuditMeta(BaseModel):
    """Audit metadata for GxP classification — persisted on AuditEvent.

    Mirrors the pattern of OpticalAuditMeta, SanitizationAuditMeta, and
    ClaimVerificationMeta: minimal signals for audit reproducibility,
    no raw content or provider detail.
    """

    assessed: bool = False
    category: GxPCategory = GxPCategory.NONE
    impact: GxPImpact = GxPImpact.NONE
    applicable_regulations: list[str] = Field(default_factory=list)
    requires_electronic_signature: bool = False
    requires_audit_trail: bool = False
