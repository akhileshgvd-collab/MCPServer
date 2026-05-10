"""
Agent 2 – Reads pending incidents from SQLite, calls the Anthropic API for
root-cause analysis, and writes structured triage results back.

Run standalone:
    python -m agents.triager

Or call programmatically:
    from agents.triager import run_triage
    result = run_triage()
"""

import json
import os
import sqlite3
from contextlib import contextmanager
from typing import Any, Optional

import anthropic
from pydantic import BaseModel, Field, field_validator

DB_PATH = os.getenv("DB_PATH", "db/incidents.db")
MODEL = os.getenv("ANTHROPIC_MODEL", "claude-haiku-4-5-20251001")
BATCH_SIZE = int(os.getenv("TRIAGE_BATCH_SIZE", "50"))

SYSTEM_PROMPT = (
    "You are a network triage agent. Analyze the provided syslog lines and identify "
    "the root cause of the incident. You must respond with valid JSON only — no prose, "
    "no markdown fences. Schema: "
    '{ "affected_interface": "string — the specific interface name, e.g. ge-0/0/1", '
    '"affected_peer": "string — BGP peer IP if applicable, else null", '
    '"confidence": "number between 0 and 1", '
    '"severity": "low | medium | high | critical", '
    '"root_cause": "string — one sentence, plain English", '
    '"recommended_action": "string — one sentence, plain English", '
    '"raw_evidence": ["array of the 3-5 most relevant log lines"] }'
)


# ---------------------------------------------------------------------------
# Pydantic schema for validated triage output
# ---------------------------------------------------------------------------

class TriageResult(BaseModel):
    affected_interface: str
    affected_peer: Optional[str] = None
    confidence: float = Field(ge=0.0, le=1.0)
    severity: str
    root_cause: str
    recommended_action: str
    raw_evidence: list[str]

    @field_validator("severity")
    @classmethod
    def _check_severity(cls, v: str) -> str:
        allowed = {"low", "medium", "high", "critical"}
        if v.lower() not in allowed:
            raise ValueError(f"severity must be one of {allowed}, got {v!r}")
        return v.lower()

    @field_validator("confidence", mode="before")
    @classmethod
    def _coerce_confidence(cls, v: Any) -> float:
        # API sometimes returns confidence as a quoted string
        return float(v)


# ---------------------------------------------------------------------------
# DB helpers
# ---------------------------------------------------------------------------

@contextmanager
def _get_conn(db_path: str = DB_PATH):
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Core triage logic
# ---------------------------------------------------------------------------

def _fetch_pending(conn: sqlite3.Connection, batch_size: int) -> list[dict]:
    rows = conn.execute(
        "SELECT id, raw_log FROM incidents WHERE status = 'pending' ORDER BY ts LIMIT ?",
        (batch_size,),
    ).fetchall()
    return [dict(r) for r in rows]


def _call_anthropic(log_text: str) -> str:
    client = anthropic.Anthropic(api_key=os.environ["ANTHROPIC_API_KEY"])
    response = client.messages.create(
        model=MODEL,
        max_tokens=1024,
        system=SYSTEM_PROMPT,
        messages=[
            {
                "role": "user",
                "content": (
                    "Analyze these syslog entries and return your assessment "
                    "as the JSON schema described in your instructions.\n\n"
                    f"```\n{log_text}\n```"
                ),
            }
        ],
    )
    return response.content[0].text.strip()


def _parse_and_validate(raw: str) -> TriageResult:
    # Strip accidental markdown fences if the model adds them
    text = raw
    if text.startswith("```"):
        parts = text.split("```")
        text = parts[1] if len(parts) > 1 else parts[0]
        if text.startswith("json"):
            text = text[4:]
    return TriageResult(**json.loads(text.strip()))


def _save_results(
    conn: sqlite3.Connection,
    result: TriageResult,
    incident_ids: list[int],
    raw_response: str,
) -> None:
    details = json.dumps(
        {
            "incident_ids": incident_ids,
            "affected_interface": result.affected_interface,
            "affected_peer": result.affected_peer,
            "confidence": result.confidence,
            "severity": result.severity,
            "root_cause": result.root_cause,
            "recommended_action": result.recommended_action,
            "raw_evidence": result.raw_evidence,
            "raw_response": raw_response,
        }
    )
    # One audit entry covers the whole batch (incident_id=None at batch level)
    conn.execute(
        "INSERT INTO audit_log (agent, action, details, incident_id) VALUES (?, ?, ?, NULL)",
        ("triager", "triage", details),
    )
    # Update each incident to triaged
    conn.executemany(
        "UPDATE incidents SET status = 'triaged' WHERE id = ?",
        [(iid,) for iid in incident_ids],
    )


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------

def run_triage(
    db_path: str = DB_PATH,
    batch_size: int = BATCH_SIZE,
) -> dict[str, Any]:
    with _get_conn(db_path) as conn:
        incidents = _fetch_pending(conn, batch_size)

        if not incidents:
            return {"status": "no_incidents", "processed": 0}

        incident_ids = [r["id"] for r in incidents]
        log_text = "\n".join(r["raw_log"] for r in incidents)

        raw_response = _call_anthropic(log_text)
        result = _parse_and_validate(raw_response)

        _save_results(conn, result, incident_ids, raw_response)

    return {
        "status": "ok",
        "processed": len(incident_ids),
        "severity": result.severity,
        "affected_interface": result.affected_interface,
        "affected_peer": result.affected_peer,
        "root_cause": result.root_cause,
    }


if __name__ == "__main__":
    import sys
    summary = run_triage()
    print(json.dumps(summary, indent=2))
    sys.exit(0 if summary["status"] in ("ok", "no_incidents") else 1)
