"""
Streamlit dashboard for the Network Incident Triage System.

Run:
    streamlit run app.py

Features
--------
* Incidents tab  – live view of raw syslog lines ingested via the webhook
* Triage tab     – AI root-cause analysis cards with severity badges
* Patches tab    – generated config patches with human approval gate
* Pipeline tab   – one-click buttons to run each agent stage
"""

import json
import os
import sqlite3
import subprocess
import sys
from contextlib import contextmanager
from datetime import datetime

import streamlit as st

DB_PATH = os.getenv("DB_PATH", "db/incidents.db")
COLLECTOR_URL = os.getenv("COLLECTOR_URL", "http://localhost:8000")

# ---------------------------------------------------------------------------
# Page config
# ---------------------------------------------------------------------------

st.set_page_config(
    page_title="Network Incident Triage",
    page_icon="🛰",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ---------------------------------------------------------------------------
# DB helpers
# ---------------------------------------------------------------------------

@contextmanager
def _db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def _ensure_db():
    if not os.path.exists(DB_PATH):
        return
    with _db() as conn:
        conn.executescript(open("db/schema.sql").read())


_ensure_db()


def load_incidents(unprocessed_only: bool = False) -> list[dict]:
    if not os.path.exists(DB_PATH):
        return []
    sql = "SELECT * FROM incidents"
    if unprocessed_only:
        sql += " WHERE triage_id IS NULL"
    sql += " ORDER BY received_at DESC LIMIT 500"
    with _db() as conn:
        return [dict(r) for r in conn.execute(sql).fetchall()]


def load_triage_results() -> list[dict]:
    if not os.path.exists(DB_PATH):
        return []
    with _db() as conn:
        return [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM triage_results ORDER BY created_at DESC"
            ).fetchall()
        ]


def load_patches() -> list[dict]:
    if not os.path.exists(DB_PATH):
        return []
    with _db() as conn:
        return [
            dict(r)
            for r in conn.execute(
                """
                SELECT p.*, t.root_cause, t.severity
                FROM patches p
                JOIN triage_results t ON p.triage_id = t.id
                ORDER BY p.created_at DESC
                """
            ).fetchall()
        ]


def update_patch_status(patch_id: int, status: str, approver: str) -> None:
    now = datetime.utcnow().isoformat()
    with _db() as conn:
        conn.execute(
            "UPDATE patches SET status=?, approved_by=?, approved_at=? WHERE id=?",
            (status, approver, now, patch_id),
        )


# ---------------------------------------------------------------------------
# Severity helpers
# ---------------------------------------------------------------------------

SEVERITY_COLOR = {
    "critical": "#FF4B4B",
    "high":     "#FF8C00",
    "medium":   "#FFD700",
    "low":      "#00C851",
}

STATUS_COLOR = {
    "pending":  "#888888",
    "approved": "#00C851",
    "rejected": "#FF4B4B",
}


def _badge(label: str, color: str) -> str:
    return (
        f'<span style="background:{color};color:white;padding:2px 10px;'
        f'border-radius:12px;font-size:0.8em;font-weight:bold">{label.upper()}</span>'
    )


# ---------------------------------------------------------------------------
# Sidebar
# ---------------------------------------------------------------------------

with st.sidebar:
    st.title("🛰 Network Triage")
    st.markdown("---")
    st.subheader("Live Stats")

    incidents = load_incidents()
    triages = load_triage_results()
    patches = load_patches()

    col1, col2 = st.columns(2)
    col1.metric("Incidents", len(incidents))
    col2.metric("Triages", len(triages))
    col3, col4 = st.columns(2)
    col3.metric("Patches", len(patches))
    pending_patches = [p for p in patches if p["status"] == "pending"]
    col4.metric("Pending ✋", len(pending_patches))

    st.markdown("---")
    st.subheader("Run Pipeline")

    approver_name = st.text_input("Your name (for approvals)", value="noc-engineer")

    if st.button("▶ Replay Log → Collector", use_container_width=True):
        with st.spinner("Replaying mock_incident.log..."):
            result = subprocess.run(
                [sys.executable, "replay.py", "--delay", "0"],
                capture_output=True,
                text=True,
            )
        if result.returncode == 0:
            st.success("Replay complete")
        else:
            st.error(f"Replay failed:\n{result.stderr}")
        st.rerun()

    if st.button("🔍 Run Triager", use_container_width=True):
        with st.spinner("Calling Anthropic API..."):
            result = subprocess.run(
                [sys.executable, "-m", "agents.triager"],
                capture_output=True,
                text=True,
            )
        if result.returncode == 0:
            st.success(result.stdout.strip() or "Triager complete")
        else:
            st.error(f"Triager failed:\n{result.stderr}")
        st.rerun()

    if st.button("🩹 Generate Patches", use_container_width=True):
        with st.spinner("Generating config patches..."):
            result = subprocess.run(
                [sys.executable, "-m", "agents.patch_generator"],
                capture_output=True,
                text=True,
            )
        if result.returncode == 0:
            st.success(result.stdout.strip() or "Patches generated")
        else:
            st.error(f"Patch generator failed:\n{result.stderr}")
        st.rerun()

    st.markdown("---")
    if st.button("🔄 Refresh Dashboard", use_container_width=True):
        st.rerun()

# ---------------------------------------------------------------------------
# Main tabs
# ---------------------------------------------------------------------------

tab_incidents, tab_triage, tab_patches, tab_pipeline = st.tabs(
    ["📋 Incidents", "🔍 Triage", "🩹 Patches", "⚙ Pipeline"]
)

# ── Incidents ───────────────────────────────────────────────────────────────
with tab_incidents:
    st.header("Ingested Syslog Lines")

    show_unprocessed = st.checkbox("Show unprocessed only")
    incidents = load_incidents(unprocessed_only=show_unprocessed)

    if not incidents:
        st.info("No incidents yet. Click **Replay Log → Collector** in the sidebar.")
    else:
        st.caption(f"{len(incidents)} incident(s) shown")
        # Render as a table
        table_data = [
            {
                "ID": r["id"],
                "Received At": r["received_at"][:19].replace("T", " "),
                "Source": r["source"],
                "Triaged": "✅" if r["triage_id"] else "⏳",
                "Log Line": r["raw_log"][:120] + ("…" if len(r["raw_log"]) > 120 else ""),
            }
            for r in incidents
        ]
        st.dataframe(table_data, use_container_width=True, height=500)

# ── Triage ──────────────────────────────────────────────────────────────────
with tab_triage:
    st.header("AI Root-Cause Analysis")

    triages = load_triage_results()
    if not triages:
        st.info("No triage results yet. Click **Run Triager** in the sidebar.")
    else:
        for t in triages:
            sev = t["severity"]
            color = SEVERITY_COLOR.get(sev, "#888")
            badge_html = _badge(sev, color)
            with st.expander(
                f"Triage #{t['id']} — {t['root_cause'][:80]}",
                expanded=(t == triages[0]),
            ):
                st.markdown(badge_html, unsafe_allow_html=True)
                st.markdown(f"**Created:** {t['created_at'][:19].replace('T', ' ')} UTC")

                c1, c2 = st.columns(2)
                with c1:
                    st.subheader("Root Cause")
                    st.write(t["root_cause"])
                    st.subheader("Recommendation")
                    st.write(t["recommendation"])
                with c2:
                    st.subheader("Affected Devices")
                    devices = json.loads(t["affected_devices"])
                    for d in devices:
                        st.code(d)
                    st.subheader("Affected Neighbors")
                    neighbors = json.loads(t["affected_neighbors"])
                    for n in neighbors:
                        st.code(n)

                st.subheader("Technical Details")
                st.write(t["technical_details"])

                st.subheader("Confidence")
                st.progress(float(t["confidence"]))
                st.caption(f"{float(t['confidence']):.0%}")

                st.subheader("Incident IDs included")
                st.json(json.loads(t["incident_ids"]))

# ── Patches ─────────────────────────────────────────────────────────────────
with tab_patches:
    st.header("Config Patches — Human Approval Gate")
    st.warning(
        "⚠️ Patches are **never applied automatically**. "
        "Review carefully before approving."
    )

    patches = load_patches()
    if not patches:
        st.info("No patches yet. Click **Generate Patches** in the sidebar.")
    else:
        for p in patches:
            status = p["status"]
            sev_color = SEVERITY_COLOR.get(p.get("severity", ""), "#888")
            sta_color = STATUS_COLOR.get(status, "#888")

            header = (
                f"Patch #{p['id']} — {p['root_cause'][:60] if p.get('root_cause') else 'N/A'}"
            )
            with st.expander(header, expanded=(status == "pending")):
                col_sev, col_sta = st.columns([1, 1])
                with col_sev:
                    st.markdown(
                        _badge(p.get("severity", "?"), sev_color),
                        unsafe_allow_html=True,
                    )
                with col_sta:
                    st.markdown(_badge(status, sta_color), unsafe_allow_html=True)

                st.markdown(f"**Created:** {p['created_at'][:19].replace('T', ' ')} UTC")
                if p.get("patch_file"):
                    st.markdown(f"**File:** `{p['patch_file']}`")

                st.subheader("Patch Content")
                st.code(p["patch_content"], language="diff")

                if status == "pending":
                    st.subheader("✋ Human Approval Required")
                    col_approve, col_reject, _ = st.columns([1, 1, 3])
                    with col_approve:
                        if st.button(
                            "✅ Approve",
                            key=f"approve_{p['id']}",
                            use_container_width=True,
                        ):
                            update_patch_status(p["id"], "approved", approver_name)
                            st.success(f"Approved by {approver_name}")
                            st.rerun()
                    with col_reject:
                        if st.button(
                            "❌ Reject",
                            key=f"reject_{p['id']}",
                            use_container_width=True,
                        ):
                            update_patch_status(p["id"], "rejected", approver_name)
                            st.error(f"Rejected by {approver_name}")
                            st.rerun()
                elif status == "approved":
                    st.success(
                        f"✅ Approved by **{p.get('approved_by', '?')}** "
                        f"at {(p.get('approved_at') or '')[:19].replace('T', ' ')} UTC"
                    )
                    st.info(
                        "This patch is ready to apply via your change-management process. "
                        "The system will never push it automatically."
                    )
                elif status == "rejected":
                    st.error(
                        f"❌ Rejected by **{p.get('approved_by', '?')}** "
                        f"at {(p.get('approved_at') or '')[:19].replace('T', ' ')} UTC"
                    )

# ── Pipeline ─────────────────────────────────────────────────────────────────
with tab_pipeline:
    st.header("Pipeline Architecture")

    st.markdown(
        """
        ```
        data/mock_incident.log
               │
               ▼  (replay.py)
        ┌─────────────────────┐
        │  Agent 1: Collector  │  FastAPI webhook + SQLite writer
        │  POST /webhook       │  → db/incidents.db
        └─────────────────────┘
               │
               ▼  (agents/triager.py)
        ┌─────────────────────┐
        │  Agent 2: Triager   │  Anthropic claude-opus-4-7
        │  Root-cause analysis │  → triage_results table
        └─────────────────────┘
               │
               ▼  (agents/patch_generator.py)
        ┌─────────────────────┐
        │  Agent 3: Patcher   │  Config patch generation
        │  Vendor-neutral diff │  → staging/*.patch  (never auto-applied)
        └─────────────────────┘
               │
               ▼  (this dashboard)
        ┌─────────────────────┐
        │  Human Approval Gate │  Approve / Reject in Streamlit
        └─────────────────────┘
               │
               ▼  (mcp_server/server.py)
        ┌─────────────────────┐
        │  MCP Server          │  read_config (open)
        │  HMAC-signed writes  │  write_config (token required)
        └─────────────────────┘
        ```
        """
    )

    st.subheader("MCP Server Token Management")
    if st.button("Generate Write Token"):
        result = subprocess.run(
            [sys.executable, "mcp_server/server.py", "gen-token"],
            capture_output=True,
            text=True,
        )
        if result.returncode == 0:
            st.code(result.stdout.strip())
        else:
            st.error(result.stderr)

    st.subheader("Environment")
    st.json(
        {
            "DB_PATH": DB_PATH,
            "COLLECTOR_URL": COLLECTOR_URL,
            "STAGING_DIR": os.getenv("STAGING_DIR", "staging"),
            "ANTHROPIC_MODEL": os.getenv("ANTHROPIC_MODEL", "claude-opus-4-7"),
            "ANTHROPIC_API_KEY": "***" if os.getenv("ANTHROPIC_API_KEY") else "NOT SET",
        }
    )
