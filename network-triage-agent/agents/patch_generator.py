"""
Agent 3 – Reads triage results that have no associated patch yet, generates a
vendor-neutral config patch, writes it to staging/, and records the patch in
the database.

The patch is never applied automatically — it waits for human approval in the
Streamlit dashboard.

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
MODEL = os.getenv("ANTHROPIC_MODEL", "claude-opus-4-7")

PATCH_SYSTEM_PROMPT = """You are a senior network engineer writing vendor-neutral
router configuration patches.  You will receive a triage report and must produce
a configuration patch that addresses the identified root cause.

Requirements:
- Use a unified diff / patch format with clear section headers.
- Include commented variants for Cisco IOS, Juniper JunOS, and Arista EOS.
- Never include passwords or secrets.
- Every changed line must have a comment explaining why.
- Add a RISK section at the top listing potential side-effects.
- The patch must be self-contained and safe to review offline.

Return ONLY the patch text — no introductory prose."""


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
# Core generation logic
# ---------------------------------------------------------------------------

def _fetch_untriaged_triage(conn: sqlite3.Connection) -> list[dict]:
    rows = conn.execute(
        "SELECT * FROM triage_results WHERE patch_id IS NULL ORDER BY created_at"
    ).fetchall()
    return [dict(r) for r in rows]


def _build_prompt(triage: dict) -> str:
    return (
        "Triage Report\n"
        "=============\n"
        f"Root Cause    : {triage['root_cause']}\n"
        f"Severity      : {triage['severity']}\n"
        f"Affected Devices: {triage['affected_devices']}\n"
        f"Affected Neighbors: {triage['affected_neighbors']}\n"
        f"Recommendation: {triage['recommendation']}\n"
        f"Technical Details:\n{triage['technical_details']}\n\n"
        "Generate a vendor-neutral configuration patch to remediate this incident."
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


def _write_patch_file(patch_content: str, triage_id: int, staging_dir: str) -> str:
    Path(staging_dir).mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    filename = f"patch_triage{triage_id}_{ts}.patch"
    filepath = os.path.join(staging_dir, filename)
    with open(filepath, "w") as f:
        f.write(patch_content)
    return filepath


def _save_patch(
    conn: sqlite3.Connection,
    triage_id: int,
    patch_content: str,
    patch_file: str,
) -> int:
    now = datetime.now(timezone.utc).isoformat()
    cur = conn.execute(
        """
        INSERT INTO patches (triage_id, patch_content, patch_file, status, created_at)
        VALUES (?, ?, ?, 'pending', ?)
        """,
        (triage_id, patch_content, patch_file, now),
    )
    patch_id = cur.lastrowid
    conn.execute(
        "UPDATE triage_results SET patch_id = ? WHERE id = ?",
        (patch_id, triage_id),
    )
    return patch_id


# ---------------------------------------------------------------------------
# Approval helpers (called from Streamlit dashboard)
# ---------------------------------------------------------------------------

def approve_patch(patch_id: int, approved_by: str, db_path: str = DB_PATH) -> dict:
    now = datetime.now(timezone.utc).isoformat()
    with _get_conn(db_path) as conn:
        conn.execute(
            "UPDATE patches SET status='approved', approved_by=?, approved_at=? WHERE id=?",
            (approved_by, now, patch_id),
        )
    return {"patch_id": patch_id, "status": "approved", "approved_by": approved_by}


def reject_patch(patch_id: int, approved_by: str, db_path: str = DB_PATH) -> dict:
    now = datetime.now(timezone.utc).isoformat()
    with _get_conn(db_path) as conn:
        conn.execute(
            "UPDATE patches SET status='rejected', approved_by=?, approved_at=? WHERE id=?",
            (approved_by, now, patch_id),
        )
    return {"patch_id": patch_id, "status": "rejected", "approved_by": approved_by}


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------

def run_patch_generator(
    db_path: str = DB_PATH,
    staging_dir: str = STAGING_DIR,
) -> dict[str, Any]:
    """
    For each triage result without a patch, generate and stage a config patch.
    Returns a summary dict.
    """
    with _get_conn(db_path) as conn:
        pending = _fetch_untriaged_triage(conn)

        if not pending:
            return {"status": "no_triage_results", "generated": 0}

        generated = []
        for triage in pending:
            prompt = _build_prompt(triage)
            patch_content = _call_anthropic(prompt)
            patch_file = _write_patch_file(patch_content, triage["id"], staging_dir)
            patch_id = _save_patch(conn, triage["id"], patch_content, patch_file)
            generated.append({"patch_id": patch_id, "file": patch_file})

    return {"status": "ok", "generated": len(generated), "patches": generated}


if __name__ == "__main__":
    import sys
    summary = run_patch_generator()
    print(json.dumps(summary, indent=2))
    sys.exit(0 if summary["status"] in ("ok", "no_triage_results") else 1)
