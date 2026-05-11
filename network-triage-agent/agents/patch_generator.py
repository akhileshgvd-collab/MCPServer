"""
Agent 3 – Reads triage_results rows with status 'pending_patch', calls the
Anthropic API to generate a structured config patch, writes the result to the
patches table, and advances triage_results.status → 'patch_generated'.

The patch is NEVER applied automatically — it waits for operator approval
in the Streamlit dashboard.

Run standalone:
    python -m agents.patch_generator

Or call programmatically:
    from agents.patch_generator import run_patch_generator
    result = run_patch_generator()
"""

import json
import logging
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

import anthropic
from pydantic import BaseModel, ValidationError, field_validator

log = logging.getLogger(__name__)

DB_PATH = os.getenv("DB_PATH", "db/incidents.db")
STAGING_DIR = os.getenv("STAGING_DIR", "staging")
MODEL = os.getenv("ANTHROPIC_MODEL", "claude-haiku-4-5-20251001")

SYSTEM_PROMPT = (
    "You are a network configuration patch generator. Given a triage result, generate "
    "a minimal, safe remediation config. Output JSON only:\n"
    "{\n"
    '  "patch_type": "bgp_dampening | interface_reset | route_policy | manual_review",\n'
    '  "vendor_ios": "string — Cisco IOS config commands, one per line",\n'
    '  "vendor_junos": "string — Junos config, one per line",\n'
    '  "risk_level": "low | medium | high",\n'
    '  "rollback_commands": "string — commands to undo this patch",\n'
    '  "human_notes": "string — what the operator should verify before applying"\n'
    "}"
)


# ---------------------------------------------------------------------------
# Pydantic schema for validated patch output
# ---------------------------------------------------------------------------

class PatchResult(BaseModel):
    patch_type: str
    vendor_ios: str
    vendor_junos: str
    risk_level: str
    rollback_commands: str
    human_notes: str

    @field_validator("patch_type")
    @classmethod
    def _check_patch_type(cls, v: str) -> str:
        allowed = {"bgp_dampening", "interface_reset", "route_policy", "manual_review"}
        if v.lower() not in allowed:
            raise ValueError(f"patch_type must be one of {allowed}, got {v!r}")
        return v.lower()

    @field_validator("risk_level")
    @classmethod
    def _check_risk_level(cls, v: str) -> str:
        allowed = {"low", "medium", "high"}
        if v.lower() not in allowed:
            raise ValueError(f"risk_level must be one of {allowed}, got {v!r}")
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
# Anthropic call + validation with one retry
# ---------------------------------------------------------------------------

def _call_anthropic(prompt: str) -> str:
    client = anthropic.Anthropic(api_key=os.environ["ANTHROPIC_API_KEY"])
    response = client.messages.create(
        model=MODEL,
        max_tokens=2048,
        system=SYSTEM_PROMPT,
        messages=[{"role": "user", "content": prompt}],
    )
    return response.content[0].text.strip()


def _parse_and_validate(raw: str) -> PatchResult:
    text = raw
    if text.startswith("```"):
        parts = text.split("```")
        text = parts[1] if len(parts) > 1 else parts[0]
        if text.startswith("json"):
            text = text[4:]
    return PatchResult(**json.loads(text.strip()))


def _call_with_retry(prompt: str) -> tuple[PatchResult | None, str, bool]:
    raw = _call_anthropic(prompt)
    try:
        return _parse_and_validate(raw), raw, False
    except (ValidationError, Exception) as first_err:
        log.warning("Patch validation failed on first attempt: %s — retrying", first_err)
        retry_raw = _call_anthropic(prompt)
        try:
            return _parse_and_validate(retry_raw), retry_raw, True
        except (ValidationError, Exception) as second_err:
            log.error("Patch validation failed on retry: %s — logging failure", second_err)
            return None, retry_raw, True


# ---------------------------------------------------------------------------
# Core patch generation logic
# ---------------------------------------------------------------------------

def _fetch_pending_triage(conn: sqlite3.Connection) -> list[dict]:
    rows = conn.execute(
        "SELECT * FROM triage_results WHERE status = 'pending_patch' ORDER BY ts"
    ).fetchall()
    return [dict(r) for r in rows]


def _build_prompt(triage: dict) -> str:
    evidence = json.loads(triage.get("raw_evidence") or "[]")
    return (
        "Triage Report\n"
        "=============\n"
        f"Affected Interface : {triage.get('affected_interface', 'unknown')}\n"
        f"Affected BGP Peer  : {triage.get('affected_peer') or 'N/A'}\n"
        f"Severity           : {triage.get('severity', 'unknown')}\n"
        f"Confidence         : {triage.get('confidence', 0):.0%}\n"
        f"Root Cause         : {triage.get('root_cause', '')}\n"
        f"Recommended Action : {triage.get('recommended_action', '')}\n"
        "Key Evidence:\n"
        + "\n".join(f"  {line}" for line in evidence)
        + "\n\nGenerate the JSON remediation patch."
    )


def _write_patch_file(result: PatchResult, triage_id: int, staging_dir: str) -> str:
    Path(staging_dir).mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    filename = f"patch_triage{triage_id}_{ts}.json"
    filepath = os.path.join(staging_dir, filename)
    with open(filepath, "w") as f:
        json.dump(result.model_dump(), f, indent=2)
    return filepath


def _save_patch(
    conn: sqlite3.Connection,
    triage_id: int,
    result: PatchResult,
    raw_response: str,
    patch_file: str,
) -> int:
    cur = conn.execute(
        """
        INSERT INTO patches (
            triage_id, patch_type, vendor_ios, vendor_junos,
            risk_level, rollback_commands, human_notes, raw_response, patch_file, status
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending')
        """,
        (
            triage_id,
            result.patch_type,
            result.vendor_ios,
            result.vendor_junos,
            result.risk_level,
            result.rollback_commands,
            result.human_notes,
            raw_response,
            patch_file,
        ),
    )
    return cur.lastrowid


def _record_audit(conn: sqlite3.Connection, action: str, details: dict) -> None:
    conn.execute(
        "INSERT INTO audit_log (agent, action, details, incident_id) VALUES (?, ?, ?, NULL)",
        ("patch_generator", action, json.dumps(details)),
    )


# ---------------------------------------------------------------------------
# Approval helpers (called from Streamlit dashboard)
# ---------------------------------------------------------------------------

def approve_patch(patch_id: int, approver: str, db_path: str = DB_PATH) -> dict:
    with _get_conn(db_path) as conn:
        row = conn.execute(
            "SELECT triage_id FROM patches WHERE id = ?", (patch_id,)
        ).fetchone()
        if row is None:
            raise ValueError(f"Patch {patch_id} not found")

        triage = conn.execute(
            "SELECT incident_batch_start, incident_batch_end FROM triage_results WHERE id = ?",
            (row["triage_id"],),
        ).fetchone()

        conn.execute(
            "UPDATE patches SET status = 'approved' WHERE id = ?", (patch_id,)
        )
        if triage:
            conn.execute(
                """
                UPDATE incidents SET status = 'approved'
                WHERE id BETWEEN ? AND ? AND status = 'patched'
                """,
                (triage["incident_batch_start"], triage["incident_batch_end"]),
            )
        conn.execute(
            "INSERT INTO audit_log (agent, action, details, incident_id) VALUES (?, ?, ?, NULL)",
            (
                "operator",
                "approve",
                json.dumps({"patch_id": patch_id, "approved_by": approver}),
            ),
        )
    return {"patch_id": patch_id, "status": "approved", "approved_by": approver}


def reject_patch(patch_id: int, approver: str, db_path: str = DB_PATH) -> dict:
    with _get_conn(db_path) as conn:
        row = conn.execute(
            "SELECT triage_id FROM patches WHERE id = ?", (patch_id,)
        ).fetchone()
        if row is None:
            raise ValueError(f"Patch {patch_id} not found")

        triage = conn.execute(
            "SELECT incident_batch_start, incident_batch_end FROM triage_results WHERE id = ?",
            (row["triage_id"],),
        ).fetchone()

        conn.execute(
            "UPDATE patches SET status = 'rejected' WHERE id = ?", (patch_id,)
        )
        if triage:
            conn.execute(
                """
                UPDATE incidents SET status = 'rejected'
                WHERE id BETWEEN ? AND ? AND status = 'patched'
                """,
                (triage["incident_batch_start"], triage["incident_batch_end"]),
            )
        conn.execute(
            "INSERT INTO audit_log (agent, action, details, incident_id) VALUES (?, ?, ?, NULL)",
            (
                "operator",
                "reject",
                json.dumps({"patch_id": patch_id, "rejected_by": approver}),
            ),
        )
    return {"patch_id": patch_id, "status": "rejected", "rejected_by": approver}


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------

def run_patch_generator(
    db_path: str = DB_PATH,
    staging_dir: str = STAGING_DIR,
) -> dict[str, Any]:
    """
    For each triage_results row with status 'pending_patch', generate a patch,
    write it to staging/, save to the patches table, and advance statuses.
    Returns a summary dict.
    """
    with _get_conn(db_path) as conn:
        pending = _fetch_pending_triage(conn)
        if not pending:
            return {"status": "no_pending_triage", "generated": 0}

        generated = []
        for triage in pending:
            triage_id = triage["id"]
            prompt = _build_prompt(triage)
            result, raw_response, used_retry = _call_with_retry(prompt)

            if result is None:
                _record_audit(conn, "patch_failed", {
                    "triage_id": triage_id,
                    "used_retry": True,
                    "raw_response": raw_response[:500],
                })
                log.error("Patch generation failed for triage_id=%d", triage_id)
                continue

            patch_file = _write_patch_file(result, triage_id, staging_dir)
            patch_id = _save_patch(conn, triage_id, result, raw_response, patch_file)

            # Advance triage row and incident statuses
            conn.execute(
                "UPDATE triage_results SET status = 'patch_generated' WHERE id = ?",
                (triage_id,),
            )
            conn.execute(
                """
                UPDATE incidents SET status = 'patched'
                WHERE id BETWEEN ? AND ? AND status = 'triaged'
                """,
                (triage["incident_batch_start"], triage["incident_batch_end"]),
            )

            _record_audit(conn, "generate", {
                "patch_id": patch_id,
                "triage_id": triage_id,
                "patch_type": result.patch_type,
                "risk_level": result.risk_level,
                "patch_file": patch_file,
                "used_retry": used_retry,
            })

            generated.append({
                "patch_id": patch_id,
                "triage_id": triage_id,
                "patch_file": patch_file,
                "patch_type": result.patch_type,
                "risk_level": result.risk_level,
            })

    return {"status": "ok", "generated": len(generated), "patches": generated}


if __name__ == "__main__":
    import sys
    logging.basicConfig(level=logging.INFO)
    summary = run_patch_generator()
    print(json.dumps(summary, indent=2))
    sys.exit(0 if summary["status"] in ("ok", "no_pending_triage") else 1)
