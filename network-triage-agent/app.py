"""
Streamlit dashboard for the Network Incident Triage System.

Run:
    streamlit run app.py

Tabs
----
  📋 Incidents    – raw syslog lines and their lifecycle status
  🔍 Triage       – rows from triage_results with AI analysis
  🩹 Patches      – rows from patches table with human approval gate
  📜 Audit Log    – full audit_log for traceability
  ⚙  Pipeline     – architecture diagram and one-click controls
"""

import json
import os
import sqlite3
import subprocess
import sys
from contextlib import contextmanager

import streamlit as st

DB_PATH = os.getenv("DB_PATH", "db/incidents.db")
COLLECTOR_URL = os.getenv("COLLECTOR_URL", "http://localhost:8001")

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


def _db_exists() -> bool:
    return os.path.exists(DB_PATH)


def _ensure_schema():
    if not _db_exists():
        return
    with _db() as conn:
        conn.executescript(open("db/schema.sql").read())


_ensure_schema()


# ---------------------------------------------------------------------------
# Data loaders
# ---------------------------------------------------------------------------

def load_status_counts() -> dict:
    if not _db_exists():
        return {}
    with _db() as conn:
        rows = conn.execute(
            "SELECT status, COUNT(*) AS n FROM incidents GROUP BY status"
        ).fetchall()
    return {r["status"]: r["n"] for r in rows}


def load_incidents(status_filter: str | None = None, limit: int = 500) -> list[dict]:
    if not _db_exists():
        return []
    sql = "SELECT * FROM incidents"
    params: list = []
    if status_filter:
        sql += " WHERE status = ?"
        params.append(status_filter)
    sql += " ORDER BY ts DESC LIMIT ?"
    params.append(limit)
    with _db() as conn:
        return [dict(r) for r in conn.execute(sql, params).fetchall()]


def load_triage_results() -> list[dict]:
    if not _db_exists():
        return []
    with _db() as conn:
        return [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM triage_results ORDER BY ts DESC LIMIT 100"
            ).fetchall()
        ]


def load_patches() -> list[dict]:
    if not _db_exists():
        return []
    with _db() as conn:
        return [
            dict(r)
            for r in conn.execute(
                """
                SELECT p.*, t.affected_interface, t.affected_peer,
                       t.severity, t.root_cause,
                       t.incident_batch_start, t.incident_batch_end
                FROM patches p
                JOIN triage_results t ON p.triage_id = t.id
                ORDER BY p.ts DESC LIMIT 100
                """
            ).fetchall()
        ]


def load_audit_log(agent: str | None = None, limit: int = 200) -> list[dict]:
    if not _db_exists():
        return []
    sql = "SELECT * FROM audit_log"
    params: list = []
    if agent:
        sql += " WHERE agent = ?"
        params.append(agent)
    sql += " ORDER BY ts DESC LIMIT ?"
    params.append(limit)
    with _db() as conn:
        return [dict(r) for r in conn.execute(sql, params).fetchall()]


def set_patch_status(patch_id: int, new_status: str, approver: str) -> None:
    from agents.patch_generator import approve_patch, reject_patch
    if new_status == "approved":
        approve_patch(patch_id, approver, db_path=DB_PATH)
    else:
        reject_patch(patch_id, approver, db_path=DB_PATH)


# ---------------------------------------------------------------------------
# UI helpers
# ---------------------------------------------------------------------------

SEVERITY_COLOR = {
    "critical": "#FF4B4B",
    "high":     "#FF8C00",
    "medium":   "#FFD700",
    "low":      "#00C851",
}

RISK_COLOR = {
    "high":   "#FF4B4B",
    "medium": "#FF8C00",
    "low":    "#00C851",
}

STATUS_COLOR = {
    "pending":         "#888888",
    "triaged":         "#1E90FF",
    "patched":         "#FF8C00",
    "approved":        "#00C851",
    "rejected":        "#FF4B4B",
    "pending_patch":   "#1E90FF",
    "patch_generated": "#FF8C00",
}


def _badge(label: str, color: str) -> str:
    return (
        f'<span style="background:{color};color:white;padding:2px 10px;'
        f'border-radius:12px;font-size:0.8em;font-weight:bold">{label.upper()}</span>'
    )


def _run(cmd: list[str], spinner_msg: str) -> None:
    with st.spinner(spinner_msg):
        result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode == 0:
        st.success(result.stdout.strip() or "Done")
    else:
        st.error(result.stderr.strip() or "Command failed (check ANTHROPIC_API_KEY)")
    st.rerun()


# ---------------------------------------------------------------------------
# Sidebar
# ---------------------------------------------------------------------------

with st.sidebar:
    st.title("🛰 Network Triage")
    st.markdown("---")

    counts = load_status_counts()
    total = sum(counts.values())
    triages = load_triage_results()
    patches = load_patches()

    st.subheader("Incident Status")
    c1, c2 = st.columns(2)
    c1.metric("Total", total)
    c2.metric("Pending ⏳", counts.get("pending", 0))
    c3, c4 = st.columns(2)
    c3.metric("Triaged 🔍", counts.get("triaged", 0))
    c4.metric("Patched 🩹", counts.get("patched", 0))
    c5, c6 = st.columns(2)
    c5.metric("Approved ✅", counts.get("approved", 0))
    c6.metric("Rejected ❌", counts.get("rejected", 0))

    st.subheader("Pipeline State")
    c7, c8 = st.columns(2)
    c7.metric("Triages", len(triages))
    c8.metric("Patches", len(patches))
    pending_patches = [p for p in patches if p["status"] == "pending"]
    st.info(f"**{len(pending_patches)}** patch(es) awaiting approval")

    st.markdown("---")
    st.subheader("Run Pipeline")
    approver = st.text_input("Operator name", value="noc-engineer")

    if st.button("▶ Replay Log → Collector", use_container_width=True):
        _run(
            [sys.executable, "replay.py", "--delay", "0", "--url", COLLECTOR_URL],
            "Replaying mock_incident.log...",
        )

    if st.button("🔍 Run Triager", use_container_width=True):
        _run([sys.executable, "-m", "agents.triager"], "Calling Anthropic API (triager)...")

    if st.button("🩹 Generate Patches", use_container_width=True):
        _run(
            [sys.executable, "-m", "agents.patch_generator"],
            "Calling Anthropic API (patch generator)...",
        )

    st.markdown("---")
    if st.button("🔄 Refresh Dashboard", use_container_width=True):
        st.rerun()


# ---------------------------------------------------------------------------
# Main tabs
# ---------------------------------------------------------------------------

tab_inc, tab_tri, tab_pat, tab_aud, tab_pip = st.tabs(
    ["📋 Incidents", "🔍 Triage", "🩹 Patches", "📜 Audit Log", "⚙ Pipeline"]
)

# ── Incidents ───────────────────────────────────────────────────────────────
with tab_inc:
    st.header("Ingested Syslog Lines")

    filter_options = ["all", "pending", "triaged", "patched", "approved", "rejected"]
    selected = st.selectbox("Filter by status", filter_options)
    incidents = load_incidents(None if selected == "all" else selected)

    if not incidents:
        st.info("No incidents yet. Click **▶ Replay Log → Collector** in the sidebar.")
    else:
        st.caption(f"{len(incidents)} incident(s) shown")
        st.dataframe(
            [
                {
                    "ID":       r["id"],
                    "Time":     (r["ts"] or "")[:19].replace("T", " "),
                    "Status":   r["status"],
                    "Log":      r["raw_log"][:130] + ("…" if len(r["raw_log"]) > 130 else ""),
                }
                for r in incidents
            ],
            use_container_width=True,
            height=500,
        )

# ── Triage ──────────────────────────────────────────────────────────────────
with tab_tri:
    st.header("AI Root-Cause Analysis")
    st.caption("Results are stored in the `triage_results` table.")

    triages = load_triage_results()
    if not triages:
        st.info("No triage results yet. Click **🔍 Run Triager** in the sidebar.")
    else:
        for t in triages:
            sev = t.get("severity") or "unknown"
            color = SEVERITY_COLOR.get(sev, "#888")
            header = f"Triage #{t['id']} — {(t.get('root_cause') or 'N/A')[:80]}"

            with st.expander(header, expanded=(t is triages[0])):
                col_sev, col_sta = st.columns([2, 1])
                col_sev.markdown(_badge(sev, color), unsafe_allow_html=True)
                col_sta.markdown(
                    _badge(t.get("status", "?"), STATUS_COLOR.get(t.get("status", ""), "#888")),
                    unsafe_allow_html=True,
                )
                st.caption(f"Time: {(t['ts'] or '')[:19]} UTC  |  Incidents: #{t['incident_batch_start']}–#{t['incident_batch_end']}")

                c1, c2 = st.columns(2)
                with c1:
                    st.subheader("Root Cause")
                    st.write(t.get("root_cause") or "N/A")
                    st.subheader("Recommended Action")
                    st.write(t.get("recommended_action") or "N/A")
                with c2:
                    st.subheader("Affected Interface")
                    st.code(t.get("affected_interface") or "unknown")
                    st.subheader("Affected BGP Peer")
                    st.code(t.get("affected_peer") or "N/A")

                conf = float(t.get("confidence") or 0)
                st.subheader(f"Confidence — {conf:.0%}")
                st.progress(conf)

                evidence = json.loads(t.get("raw_evidence") or "[]")
                if evidence:
                    st.subheader("Key Evidence Lines")
                    for line in evidence:
                        st.code(line, language="text")

# ── Patches ─────────────────────────────────────────────────────────────────
with tab_pat:
    st.header("Config Patches — Human Approval Gate")
    st.warning(
        "⚠️ Patches are **never applied automatically**. "
        "Review each vendor section carefully before approving."
    )

    patches = load_patches()
    if not patches:
        st.info("No patches yet. Click **🩹 Generate Patches** in the sidebar.")
    else:
        for p in patches:
            status = p.get("status", "pending")
            sev = p.get("severity") or "unknown"
            risk = p.get("risk_level") or "unknown"
            sev_color = SEVERITY_COLOR.get(sev, "#888")
            risk_color = RISK_COLOR.get(risk, "#888")
            sta_color = STATUS_COLOR.get(status, "#888")
            header = (
                f"Patch #{p['id']} — {p.get('patch_type', '?')} "
                f"on {p.get('affected_interface', '?')}"
            )

            with st.expander(header, expanded=(status == "pending")):
                cols = st.columns(3)
                cols[0].markdown(_badge(sev, sev_color), unsafe_allow_html=True)
                cols[1].markdown(_badge(f"risk: {risk}", risk_color), unsafe_allow_html=True)
                cols[2].markdown(_badge(status, sta_color), unsafe_allow_html=True)

                st.caption(
                    f"Generated: {(p['ts'] or '')[:19]} UTC  |  "
                    f"Incidents: #{p['incident_batch_start']}–#{p['incident_batch_end']}  |  "
                    f"File: `{p.get('patch_file', 'N/A')}`"
                )

                st.subheader("Root Cause")
                st.write(p.get("root_cause") or "N/A")

                st.subheader("Cisco IOS")
                st.code(p.get("vendor_ios") or "(none)", language="text")

                st.subheader("Juniper JunOS")
                st.code(p.get("vendor_junos") or "(none)", language="text")

                st.subheader("Rollback Commands")
                st.code(p.get("rollback_commands") or "(none)", language="text")

                st.subheader("Operator Notes")
                st.info(p.get("human_notes") or "N/A")

                if status == "pending":
                    st.subheader("✋ Human Approval Required")
                    col_a, col_r, _ = st.columns([1, 1, 3])
                    with col_a:
                        if st.button("✅ Approve", key=f"approve_{p['id']}", use_container_width=True):
                            set_patch_status(p["id"], "approved", approver)
                            st.success(f"Approved by {approver}")
                            st.rerun()
                    with col_r:
                        if st.button("❌ Reject", key=f"reject_{p['id']}", use_container_width=True):
                            set_patch_status(p["id"], "rejected", approver)
                            st.error(f"Rejected by {approver}")
                            st.rerun()

                elif status == "approved":
                    st.success(
                        "✅ **Approved** — hand this patch to your change-management workflow. "
                        "It will never be applied automatically."
                    )
                elif status == "rejected":
                    st.error("❌ **Rejected** — no configuration changes were made.")

# ── Audit Log ───────────────────────────────────────────────────────────────
with tab_aud:
    st.header("Full Audit Log")
    st.caption("Every agent action is recorded here for traceability.")

    agent_filter = st.selectbox(
        "Filter by agent",
        ["all", "collector", "triager", "patch_generator", "operator"],
    )
    audit = load_audit_log(None if agent_filter == "all" else agent_filter)

    if not audit:
        st.info("Audit log is empty.")
    else:
        st.caption(f"{len(audit)} entries shown (latest first)")
        st.dataframe(
            [
                {
                    "ID":          r["id"],
                    "Time":        (r["ts"] or "")[:19].replace("T", " "),
                    "Agent":       r["agent"],
                    "Action":      r["action"],
                    "incident_id": r["incident_id"],
                    "Details":     (r["details"] or "")[:100] + ("…" if len(r["details"] or "") > 100 else ""),
                }
                for r in audit
            ],
            use_container_width=True,
            height=500,
        )

        # Show full detail for selected row
        if audit:
            selected_id = st.number_input(
                "Show full details for audit entry #", min_value=1, step=1, value=audit[0]["id"]
            )
            for entry in audit:
                if entry["id"] == selected_id:
                    try:
                        st.json(json.loads(entry["details"] or "{}"))
                    except Exception:
                        st.code(entry["details"])

# ── Pipeline ─────────────────────────────────────────────────────────────────
with tab_pip:
    st.header("Pipeline Architecture")

    st.markdown(
        """
        ```
        data/mock_incident.log
               │
               ▼  replay.py  --url http://localhost:8001
        ┌────────────────────────────┐
        │ Agent 1: Collector          │  POST /ingest
        │ FastAPI · port 8001         │  → incidents(status=pending)
        │                             │  → audit_log(collector/ingest)
        └────────────────────────────┘
               │
               ▼  agents/triager.py
        ┌────────────────────────────┐
        │ Agent 2: Triager            │  claude-haiku-4-5-20251001
        │ batch ≤ 50 · retry once     │  → triage_results(status=pending_patch)
        │                             │  → audit_log(triager/triage or triage_failed)
        │                             │  → incidents(status=triaged)
        └────────────────────────────┘
               │
               ▼  agents/patch_generator.py
        ┌────────────────────────────┐
        │ Agent 3: Patch Generator    │  claude-haiku-4-5-20251001
        │ retry once · staging/       │  → patches(status=pending)
        │                             │  → triage_results(status=patch_generated)
        │                             │  → audit_log(patch_generator/generate)
        │                             │  → incidents(status=patched)
        └────────────────────────────┘
               │
               ▼  app.py  (this dashboard)
        ┌────────────────────────────┐
        │ Human Approval Gate         │  Approve → patches(approved)
        │ Streamlit · Patches tab     │           → incidents(approved)
        │                             │  Reject  → patches(rejected)
        │                             │           → incidents(rejected)
        │                             │  Both    → audit_log(operator/approve|reject)
        └────────────────────────────┘
               │
               ▼  mcp_server/server.py  (stdio MCP)
        ┌────────────────────────────┐
        │ MCP Server                  │  read_config  — no auth
        │ read_config / write_config  │  write_config — HMAC-SHA256 signed token
        └────────────────────────────┘
        ```
        """
    )

    st.subheader("Generate MCP Write Token")
    if st.button("🔑 Generate Token"):
        r = subprocess.run(
            [sys.executable, "mcp_server/server.py", "gen-token"],
            capture_output=True, text=True,
        )
        st.code(r.stdout.strip() if r.returncode == 0 else r.stderr)

    st.subheader("Environment")
    st.json(
        {
            "DB_PATH":          DB_PATH,
            "COLLECTOR_URL":    COLLECTOR_URL,
            "STAGING_DIR":      os.getenv("STAGING_DIR", "staging"),
            "ANTHROPIC_MODEL":  os.getenv("ANTHROPIC_MODEL", "claude-haiku-4-5-20251001"),
            "TRIAGE_BATCH_SIZE": os.getenv("TRIAGE_BATCH_SIZE", "50"),
            "ANTHROPIC_API_KEY": "***" if os.getenv("ANTHROPIC_API_KEY") else "NOT SET ⚠️",
        }
    )
