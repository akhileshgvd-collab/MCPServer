"""
Agent 2 – Pulls unprocessed incidents from SQLite, sends them to the
Anthropic API for root-cause analysis, and writes structured triage
results back to the database.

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
from datetime import datetime, timezone
from typing import Any

import anthropic
from pydantic import BaseModel, Field, field_validator

DB_PATH = os.getenv("DB_PATH", "db/incidents.db")
MODEL = os.getenv("ANTHROPIC_MODEL", "claude-opus-4-7")
BATCH_SIZE = int(os.getenv("TRIAGE_BATCH_SIZE", "100"))

SYSTEM_PROMPT = """You are a senior network reliability engineer specializing in
BGP/OSPF troubleshooting at hyperscaler scale. Analyze the supplied syslog
entries and determine the root cause of any BGP session instability.

Return ONLY valid JSON that matches this exact schema — no markdown, no prose:
{
  "root_cause": "<concise one-sentence root cause>",
  "severity": "<critical|high|medium|low>",
  "affected_devices": ["<hostname>"],
  "affected_neighbors": ["<IP>"],
  "recommendation": "<actionable remediation steps>",
  "confidence": <0.0-1.0>,
  "technical_details": "<detailed technical analysis>"
}"""


# ---------------------------------------------------------------------------
# Pydantic schema for validated triage output
# ---------------------------------------------------------------------------

class TriageResult(BaseModel):
    root_cause: str
    severity: str
    affected_devices: list[str]
    affected_neighbors: list[str]
    recommendation: str
    confidence: float = Field(ge=0.0, le=1.0)
    technical_details: str

    @field_validator("severity")
    @classmethod
    def _check_severity(cls, v: str) -> str:
        allowed = {"critical", "high", "medium", "low"}
        if v.lower() not in allowed:
            raise ValueError(f"severity must be one of {allowed}, got {v!r}")
        return v.lower()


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

def _fetch_unprocessed(conn: sqlite3.Connection, batch_size: int) -> list[dict]:
    rows = conn.execute(
        "SELECT id, raw_log FROM incidents WHERE triage_id IS NULL ORDER BY received_at LIMIT ?",
        (batch_size,),
    ).fetchall()
    return [dict(r) for r in rows]


def _call_anthropic(log_text: str) -> str:
    client = anthropic.Anthropic(api_key=os.environ["ANTHROPIC_API_KEY"])
    response = client.messages.create(
        model=MODEL,
        max_tokens=2048,
        system=SYSTEM_PROMPT,
        messages=[
            {
                "role": "user",
                "content": (
                    "Analyze the following syslog entries and return your "
                    "assessment as the JSON schema described in your instructions.\n\n"
                    f"```\n{log_text}\n```"
                ),
            }
        ],
    )
    return response.content[0].text.strip()


def _parse_and_validate(raw: str) -> TriageResult:
    # Strip accidental markdown code fences if the model adds them
    if raw.startswith("```"):
        raw = raw.split("```")[1]
        if raw.startswith("json"):
            raw = raw[4:]
    data: dict[str, Any] = json.loads(raw)
    return TriageResult(**data)


def _save_triage(
    conn: sqlite3.Connection,
    result: TriageResult,
    incident_ids: list[int],
    raw_response: str,
) -> int:
    now = datetime.now(timezone.utc).isoformat()
    cur = conn.execute(
        """
        INSERT INTO triage_results
            (incident_ids, root_cause, severity, affected_devices,
             affected_neighbors, recommendation, confidence,
             technical_details, raw_response, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            json.dumps(incident_ids),
            result.root_cause,
            result.severity,
            json.dumps(result.affected_devices),
            json.dumps(result.affected_neighbors),
            result.recommendation,
            result.confidence,
            result.technical_details,
            raw_response,
            now,
        ),
    )
    triage_id = cur.lastrowid
    conn.executemany(
        "UPDATE incidents SET triage_id = ? WHERE id = ?",
        [(triage_id, iid) for iid in incident_ids],
    )
    return triage_id


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------

def run_triage(
    db_path: str = DB_PATH,
    batch_size: int = BATCH_SIZE,
) -> dict[str, Any]:
    """
    Pull up to *batch_size* unprocessed incidents, triage them, and persist
    the result.  Returns a summary dict.
    """
    with _get_conn(db_path) as conn:
        incidents = _fetch_unprocessed(conn, batch_size)

        if not incidents:
            return {"status": "no_incidents", "processed": 0}

        incident_ids = [r["id"] for r in incidents]
        log_text = "\n".join(r["raw_log"] for r in incidents)

        raw_response = _call_anthropic(log_text)
        result = _parse_and_validate(raw_response)

        triage_id = _save_triage(conn, result, incident_ids, raw_response)

    return {
        "status": "ok",
        "triage_id": triage_id,
        "processed": len(incident_ids),
        "severity": result.severity,
        "root_cause": result.root_cause,
    }


if __name__ == "__main__":
    import sys
    summary = run_triage()
    print(json.dumps(summary, indent=2))
    sys.exit(0 if summary["status"] in ("ok", "no_incidents") else 1)
