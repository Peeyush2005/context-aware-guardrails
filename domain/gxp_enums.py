"""GxP (Good x Practice) domain enumerations.

Separate from enums.py to keep the existing domain contracts untouched.
These categorize pharmaceutical regulatory relevance and impact of requests
flowing through the guardrail.
"""

from enum import StrEnum


class GxPCategory(StrEnum):
    """Which GxP regulation applies to a request's context.

    NONE means the content has no GxP relevance. Every other value names
    a specific regulatory family; classifiers map content signals to these.
    """

    NONE = "NONE"
    GMP = "GMP"  # Good Manufacturing Practice
    GCP = "GCP"  # Good Clinical Practice
    GLP = "GLP"  # Good Laboratory Practice
    GDP = "GDP"  # Good Documentation Practice
    GVP = "GVP"  # Good Pharmacovigilance Practice


class GxPImpact(StrEnum):
    """Impact level of a GxP-relevant action.

    NONE means no GxP impact. INFORMATIONAL is a read-only lookup that does
    not change any regulated record. OPERATIONAL affects GxP-regulated
    processes. CRITICAL has direct patient safety or data integrity
    consequences.
    """

    NONE = "NONE"
    INFORMATIONAL = "INFORMATIONAL"
    OPERATIONAL = "OPERATIONAL"
    CRITICAL = "CRITICAL"
