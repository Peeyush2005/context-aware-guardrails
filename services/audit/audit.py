"""
Audit log (services/audit).

Every request — regardless of outcome — is logged here. This is a
protected data asset in its own right (it will contain the same PII/PHI
that appears in flagged prompts), so treat access to audit.db accordingly.
Swap sqlite3 for a production database when the production/security layer
is built without touching callers — they only ever call log_event().
"""

import os
import sqlite3
from datetime import datetime
from pathlib import Path

from domain.gxp_models import GxPAuditMeta
from domain.models import (
    AuditEvent,
    ClaimVerificationMeta,
    LLMResult,
    OpticalAuditMeta,
    OutputGuardrailResult,
    PolicyDecision,
    RiskAssessment,
    SanitizationAuditMeta,
)

DB_PATH = Path(__file__).resolve().parents[2] / "audit.db"

# Columns added to audit_log after the initial schema existed. Each entry is a
# (column_name, column_type) pair; _get_conn() adds any that are missing on
# every connection open so pre-existing audit.db files keep working instead of
# crashing INSERT with "no such column". Identifiers come from this module-level
# constant only — never from user input.
_COLUMNS_TO_MIGRATE: list[tuple[str, str]] = [
    ("llm", "TEXT"),
    ("output_guardrail", "TEXT"),
    ("optical", "TEXT"),
    ("sanitization", "TEXT"),
    ("claim_verification", "TEXT"),
    ("gxp", "TEXT"),
]


def _add_missing_columns(conn: sqlite3.Connection) -> None:
    """Add any expected audit_log columns that are missing (idempotent).

    CREATE TABLE IF NOT EXISTS is a no-op against an already-existing table, so
    databases created before a column was introduced would otherwise fail on
    every insert. The PRAGMA check is cheap; ALTER TABLE runs only for columns
    that are actually absent.
    """
    existing = {row[1] for row in conn.execute("PRAGMA table_info(audit_log)")}
    for name, column_type in _COLUMNS_TO_MIGRATE:
        if name not in existing:
            conn.execute(f"ALTER TABLE audit_log ADD COLUMN {name} {column_type}")


def _get_conn() -> sqlite3.Connection:
    # AUDIT_DB_PATH is read per connection so the location is configurable
    # (e.g. a volume path in Docker) without code changes.
    db_path = Path(os.getenv("AUDIT_DB_PATH", str(DB_PATH)))
    conn = sqlite3.connect(db_path)
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            conversation_id TEXT NOT NULL,
            prompt TEXT NOT NULL,
            user_role TEXT NOT NULL,
            risk_assessment TEXT NOT NULL,
            policy_decision TEXT NOT NULL,
            llm TEXT,
            output_guardrail TEXT,
            optical TEXT,
            sanitization TEXT,
            claim_verification TEXT,
            gxp TEXT,
            timestamp TEXT NOT NULL
        )
        """
    )
    _add_missing_columns(conn)
    return conn


def log_event(event: AuditEvent) -> None:
    conn = _get_conn()
    try:
        conn.execute(
            """INSERT INTO audit_log
               (conversation_id, prompt, user_role, risk_assessment,
                policy_decision, llm, output_guardrail, optical, sanitization,
                claim_verification, gxp, timestamp)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                event.conversation_id,
                event.prompt,
                event.user_role,
                event.risk_assessment.model_dump_json(),
                event.policy_decision.model_dump_json(),
                event.llm.model_dump_json() if event.llm else None,
                event.output_guardrail.model_dump_json() if event.output_guardrail else None,
                event.optical.model_dump_json() if event.optical else None,
                event.sanitization.model_dump_json() if event.sanitization else None,
                event.claim_verification.model_dump_json() if event.claim_verification else None,
                event.gxp.model_dump_json() if event.gxp else None,
                event.timestamp.isoformat(),
            ),
        )
        conn.commit()
    finally:
        conn.close()


def _row_to_audit_event(row: tuple) -> AuditEvent:
    """Deserialize one audit_log row into an AuditEvent (restoring domain types)."""
    (
        conversation_id,
        prompt,
        user_role,
        risk_assessment_json,
        policy_decision_json,
        llm_json,
        output_guardrail_json,
        optical_json,
        sanitization_json,
        claim_verification_json,
        gxp_json,
        timestamp,
    ) = row
    return AuditEvent(
        conversation_id=conversation_id,
        prompt=prompt,
        user_role=user_role,
        risk_assessment=RiskAssessment.model_validate_json(risk_assessment_json),
        policy_decision=PolicyDecision.model_validate_json(policy_decision_json),
        llm=LLMResult.model_validate_json(llm_json) if llm_json else None,
        output_guardrail=OutputGuardrailResult.model_validate_json(output_guardrail_json)
        if output_guardrail_json
        else None,
        optical=OpticalAuditMeta.model_validate_json(optical_json) if optical_json else None,
        sanitization=SanitizationAuditMeta.model_validate_json(sanitization_json)
        if sanitization_json
        else None,
        claim_verification=ClaimVerificationMeta.model_validate_json(claim_verification_json)
        if claim_verification_json
        else None,
        gxp=GxPAuditMeta.model_validate_json(gxp_json) if gxp_json else None,
        timestamp=datetime.fromisoformat(timestamp),
    )


def get_recent_events(conversation_id: str, limit: int = 10) -> list[AuditEvent]:
    """Return the MOST RECENT ``limit`` prior audit events, oldest first.

    Used by the trajectory engine: a long conversation must be scored on its
    latest turns, so the query selects the newest ``limit`` rows (descending)
    and they are returned in chronological order (oldest -> newest) so trend
    calculation sees time-ordered turns. Only prior turns are returned: for a
    live request the current turn's event is written by log_event() AFTER the
    policy decision is made, so at the point trajectory evaluation runs the
    current turn has not been persisted and this query structurally cannot
    include it.
    """
    conn = _get_conn()
    try:
        rows = conn.execute(
            """SELECT conversation_id, prompt, user_role, risk_assessment,
               policy_decision, llm, output_guardrail, optical, sanitization,
               claim_verification, gxp, timestamp
               FROM audit_log
               WHERE conversation_id = ?
               ORDER BY id DESC
               LIMIT ?""",
            (conversation_id, limit),
        ).fetchall()
    finally:
        conn.close()
    # SQL returns newest-first; hand callers chronological order.
    return [_row_to_audit_event(row) for row in reversed(rows)]
