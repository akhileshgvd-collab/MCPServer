"""
Agent 3 – Reads the latest triage result from audit_log, generates a
vendor-neutral config patch, writes it to staging/, and records everything
back in audit_log.  Incident status advances from 'triaged' → 'patched'.

Patches are NEVER applied automatically — they wait for operator approval
in the Streamlit dashboard.

Run standalone:
    python -m agents.patch_generator

Or call programmatically:
    from agents.patch_generator import run_patch_generator
    result = run_patch_generator()
"""

import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import anthropic

DB_PATH = os.getenv("DB_PATH", "db/incidents.db")
STAGING_DIR = os.getenv("STAGING_DIR", "staging")
MODEL = os.getenv("ANTHROPIC_MODEL", "claude-haiku-4-5-20251001")

PATCH_SYSTEM_PROMPT = """You are a senior network engineer writing vendor-neutral
router configuration patches. Produce a configuration patch that addresses the
identified root cause.

Requirements:
- Use unified diff / patch format with clear section headers.
- Include commented variants for Cisco IOS, Juniper JunOS, and Arista EOS.
- Every changed line must have a comment explaining why.
- Add a RISK section at the top listing potential side-effects.
- Never include passwords or secrets.
- Return ONLY the patch text — no introductory prose."""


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
# Core patch generation logic
# ---------------------------------------------------------------------------

def _fetch_latest_triage(conn: sqlite3.Connection) -> dict | None:
    """Return the most recent triage audit entry that has un-patched incidents."""
    row = conn.execute(
        """
        SELECT details FROM audit_log
        WHERE agent = 'triager' AND action = 'triage'
        ORDER BY ts DESC LIMIT 1
        """
    ).fetchone()
    if row is None:
        return None
    return json.loads(row["details"])


def _has_triaged_incidents(conn: sqlite3.Connection, incident_ids: list[int]) -> bool:
    placeholders = ",".join("?" * len(incident_ids))
    row = conn.execute(
        f"SELECT COUNT(*) FROM incidents WHERE id IN ({placeholders}) AND status = 'triaged'",
        incident_ids,
    ).fetchone()
    return (row[0] if row else 0) > 0


def _build_prompt(triage: dict) -> str:
    return (
        "Triage Report\n"
        "=============\n"
        f"Affected Interface : {triage.get('affected_interface', 'unknown')}\n"
        f"Affected BGP Peer  : {triage.get('affected_peer', 'N/A')}\n"
        f"Severity           : {triage.get('severity', 'unknown')}\n"
        f"Root Cause         : {triage.get('root_cause', '')}\n"
        f"Recommended Action : {triage.get('recommended_action', '')}\n"
        f"Key Evidence:\n"
        + "\n".join(f"  - {line}" for line in triage.get("raw_evidence", []))
        + "\n\nGenerate a vendor-neutral configuration patch to remediate this incident."
    )


def _call_anthropic(prompt: str) -> str:
    client = anthropic.Anthropic(api_key=os.environ["ANTHROPIC_API_KEY"])
    response = client.messages.create(
        model=MODEL,
        max_tokens=4096,
        system=PATCH_SYSTEM_PROMPT,
        messages=[{"role": "user", "content": prompt}],
    )
    return response.content[0].text.strip()


def _write_patch_file(patch_content: str, staging_dir: str) -> str:
    Path(staging_dir).mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    filename = f"patch_{ts}.patch"
    filepath = os.path.join(staging_dir, filename)
    with open(filepath, "w") as f:
        f.write(patch_content)
    return filepath


# ---------------------------------------------------------------------------
# Approval helpers (called from the Streamlit dashboard)
# ---------------------------------------------------------------------------

def approve_patch(incident_ids: list[int], approver: str, db_path: str = DB_PATH) -> dict:
    with _get_conn(db_path) as conn:
        conn.executemany(
            "UPDATE incidents SET status = 'approved' WHERE id = ?",
            [(iid,) for iid in incident_ids],
        )
        conn.execute(
            "INSERT INTO audit_log (agent, action, details, incident_id) VALUES (?, ?, ?, NULL)",
            (
                "operator",
                "approve",
                json.dumps({"incident_ids": incident_ids, "approved_by": approver}),
            ),
        )
    return {"status": "approved", "incident_ids": incident_ids, "approved_by": approver}


def reject_patch(incident_ids: list[int], approver: str, db_path: str = DB_PATH) -> dict:
    with _get_conn(db_path) as conn:
        conn.executemany(
            "UPDATE incidents SET status = 'rejected' WHERE id = ?",
            [(iid,) for iid in incident_ids],
        )
        conn.execute(
            "INSERT INTO audit_log (agent, action, details, incident_id) VALUES (?, ?, ?, NULL)",
            (
                "operator",
                "reject",
                json.dumps({"incident_ids": incident_ids, "rejected_by": approver}),
            ),
        )
    return {"status": "rejected", "incident_ids": incident_ids, "rejected_by": approver}


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------

def run_patch_generator(
    db_path: str = DB_PATH,
    staging_dir: str = STAGING_DIR,
) -> dict[str, Any]:
    with _get_conn(db_path) as conn:
        triage = _fetch_latest_triage(conn)
        if triage is None:
            return {"status": "no_triage_results", "generated": 0}

        incident_ids = triage.get("incident_ids", [])
        if not _has_triaged_incidents(conn, incident_ids):
            return {"status": "no_triaged_incidents", "generated": 0}

        prompt = _build_prompt(triage)
        patch_content = _call_anthropic(prompt)
        patch_file = _write_patch_file(patch_content, staging_dir)

        details = json.dumps(
            {
                "incident_ids": incident_ids,
                "patch_file": patch_file,
                "patch_content": patch_content,
                "affected_interface": triage.get("affected_interface"),
                "affected_peer": triage.get("affected_peer"),
            }
        )
        conn.execute(
            "INSERT INTO audit_log (agent, action, details, incident_id) VALUES (?, ?, ?, NULL)",
            ("patch_generator", "generate", details),
        )
        conn.executemany(
            "UPDATE incidents SET status = 'patched' WHERE id = ?",
            [(iid,) for iid in incident_ids],
        )

    return {
        "status": "ok",
        "generated": 1,
        "patch_file": patch_file,
        "incident_ids": incident_ids,
    }


if __name__ == "__main__":
    import sys
    summary = run_patch_generator()
    print(json.dumps(summary, indent=2))
    sys.exit(0 if summary["status"] in ("ok", "no_triage_results", "no_triaged_incidents") else 1)
