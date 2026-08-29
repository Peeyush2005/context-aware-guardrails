"""GxP classifier factory.

Picks the GxP classification implementation from the ``GXP_PROVIDER``
environment variable:

- unset / empty → ``None`` (GxP stage skipped entirely, existing behaviour)
- ``keyword``   → ``KeywordGxPClassifier`` (deterministic, offline)

Unknown values fail fast at startup — never silently at request time.
"""

from __future__ import annotations

import os

from services.gxp_engine.classifier import GxPClassifier, KeywordGxPClassifier

_PROVIDERS: dict[str, type[GxPClassifier]] = {
    "keyword": KeywordGxPClassifier,
}


def get_gxp_classifier() -> GxPClassifier | None:
    """Return the configured GxP classifier, or ``None`` to skip the stage."""
    provider = os.getenv("GXP_PROVIDER", "").strip().lower()
    if not provider:
        return None
    cls = _PROVIDERS.get(provider)
    if cls is None:
        raise ValueError(
            f"Unknown GXP_PROVIDER={provider!r}. "
            f"Valid values: {', '.join(sorted(_PROVIDERS))} (or unset to skip)."
        )
    return cls()
