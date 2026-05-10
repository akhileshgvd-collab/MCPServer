"""
Streamlit dashboard for the Network Incident Triage System.

Run:
    streamlit run app.py

Tabs
----
  📋 Incidents    – raw syslog lines and their lifecycle status
  🔍 Triage       – AI root-cause analysis from audit_log
  🩹 Patches      – generated config patches with human approval gate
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


def load_incidents(status_filter: str | None = None) -> list[dict]:
    if not _db_exists():
        return []
    sql = "SELECT * FROM incidents"
    params: list = []
    if status_filter:
        sql += " WHERE status = ?"
        params.append(status_filter)
    sql += " ORDER BY ts DESC LIMIT 500"
    with _db() as conn:
        return [dict(r) for r in conn.execute(sql, params).fetchall()]


def load_audit_log(agent: str | None = None) -> list[dict]:
    if not _db_exists():
        return []
    sql = "SELECT * FROM audit_log"
    params: list = []
    if agent:
        sql += " WHERE agent = ?"
        params.append(agent)
    sql += " ORDER BY ts DESC LIMIT 200"
    with _db() as conn:
        return [dict(r) for r in conn.execute(sql, params).fetchall()]


def update_incident_status(incident_ids: list[int], new_status: str, approver: str) -> None:
    with _db() as conn:
        conn.executemany(
            "UPDATE incidents SET status = ? WHERE id = ?",
            [(new_status, iid) for iid in incident_ids],
        )
        conn.execute(
            "INSERT INTO audit_log (agent, action, details, incident_id) VALUES (?, ?, ?, NULL)",
            (
                "operator",
                new_status,  # 'approved' or 'rejected'
                json.dumps({"incident_ids": incident_ids, "operator": approver}),
            ),
        )


# ---------------------------------------------------------------------------
# UI helpers
# ---------------------------------------------------------------------------

SEVERITY_COLOR = {
    "critical": "#FF4B4B",
    "high":     "#FF8C00",
    "medium":   "#FFD700",
    "low":      "#00C851",
}

STATUS_COLOR = {
    "pending":  "#888888",
    "triaged":  "#1E90FF",
    "patched":  "#FF8C00",
    "approved": "#00C851",
    "rejected": "#FF4B4B",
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
        st.error(result.stderr.strip() or "Command failed")
    st.rerun()


# ---------------------------------------------------------------------------
# Sidebar
# ---------------------------------------------------------------------------

with st.sidebar:
    st.title("🛰 Network Triage")
    st.markdown("---")

    counts = load_status_counts()
    total = sum(counts.values())

    st.subheader("Incident Status")
    cols = st.columns(2)
    cols[0].metric("Total", total)
    cols[1].metric("Pending ⏳", counts.get("pending", 0))
    cols2 = st.columns(2)
    cols2[0].metric("Triaged 🔍", counts.get("triaged", 0))
    cols2[1].metric("Patched 🩹", counts.get("patched", 0))
    cols3 = st.columns(2)
    cols3[0].metric("Approved ✅", counts.get("approved", 0))
    cols3[1].metric("Rejected ❌", counts.get("rejected", 0))

    st.markdown("---")
    st.subheader("Run Pipeline")
    approver = st.text_input("Operator name", value="noc-engineer")

    if st.button("▶ Replay Log → Collector", use_container_width=True):
        _run([sys.executable, "replay.py", "--delay", "0", "--url", COLLECTOR_URL], "Replaying...")

    if st.button("🔍 Run Triager", use_container_width=True):
        _run([sys.executable, "-m", "agents.triager"], "Calling Anthropic API...")

    if st.button("🩹 Generate Patches", use_container_width=True):
        _run([sys.executable, "-m", "agents.patch_generator"], "Generating patches...")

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

    filter_options = ["all", "pending", "triaged", "patched", "approved", "rejected"]
    selected = st.selectbox("Filter by status", filter_options)
    incidents = load_incidents(None if selected == "all" else selected)

    if not incidents:
        st.info("No incidents yet. Click **▶ Replay Log → Collector** in the sidebar.")
    else:
        st.caption(f"{len(incidents)} incident(s) shown")
        table = [
            {
                "ID":       r["id"],
                "Time":     (r["ts"] or "")[:19].replace("T", " "),
                "Status":   r["status"],
                "Log Line": r["raw_log"][:130] + ("…" if len(r["raw_log"]) > 130 else ""),
            }
            for r in incidents
        ]
        st.dataframe(table, use_container_width=True, height=500)

# ── Triage ──────────────────────────────────────────────────────────────────
with tab_triage:
    st.header("AI Root-Cause Analysis")

    entries = load_audit_log(agent="triager")
    if not entries:
        st.info("No triage results yet. Click **🔍 Run Triager** in the sidebar.")
    else:
        for entry in entries:
            try:
                d = json.loads(entry["details"] or "{}")
            except Exception:
                d = {}

            sev = d.get("severity", "unknown")
            color = SEVERITY_COLOR.get(sev, "#888")
            header = f"Triage — {d.get('root_cause', 'N/A')[:80]}"

            with st.expander(header, expanded=(entry == entries[0])):
                st.markdown(_badge(sev, color), unsafe_allow_html=True)
                st.markdown(f"**Time:** {(entry['ts'] or '')[:19]} UTC")

                c1, c2 = st.columns(2)
                with c1:
                    st.subheader("Root Cause")
                    st.write(d.get("root_cause", "N/A"))
                    st.subheader("Recommended Action")
                    st.write(d.get("recommended_action", "N/A"))
                with c2:
                    st.subheader("Affected Interface")
                    st.code(d.get("affected_interface", "unknown"))
                    st.subheader("Affected BGP Peer")
                    st.code(d.get("affected_peer") or "N/A")

                st.subheader("Confidence")
                conf = float(d.get("confidence", 0))
                st.progress(conf)
                st.caption(f"{conf:.0%}")

                st.subheader("Key Evidence Lines")
                for line in d.get("raw_evidence", []):
                    st.code(line, language="text")

                st.subheader("Incident IDs in this batch")
                st.json(d.get("incident_ids", []))

# ── Patches ─────────────────────────────────────────────────────────────────
with tab_patches:
    st.header("Config Patches — Human Approval Gate")
    st.warning(
        "⚠️ Patches are **never applied automatically**. "
        "Review the diff carefully before approving."
    )

    patch_entries = load_audit_log(agent="patch_generator")
    if not patch_entries:
        st.info("No patches yet. Click **🩹 Generate Patches** in the sidebar.")
    else:
        for entry in patch_entries:
            try:
                d = json.loads(entry["details"] or "{}")
            except Exception:
                d = {}

            incident_ids: list[int] = d.get("incident_ids", [])

            # Derive current patch status from the incidents it covers
            patch_status = "patched"
            if incident_ids and _db_exists():
                with _db() as conn:
                    placeholders = ",".join("?" * len(incident_ids))
                    statuses = [
                        r[0]
                        for r in conn.execute(
                            f"SELECT DISTINCT status FROM incidents WHERE id IN ({placeholders})",
                            incident_ids,
                        ).fetchall()
                    ]
                if "approved" in statuses:
                    patch_status = "approved"
                elif "rejected" in statuses:
                    patch_status = "rejected"

            sta_color = STATUS_COLOR.get(patch_status, "#888")
            iface = d.get("affected_interface", "?")
            peer = d.get("affected_peer") or "?"
            header = f"Patch — {iface} / peer {peer}"

            with st.expander(header, expanded=(patch_status == "patched")):
                st.markdown(_badge(patch_status, sta_color), unsafe_allow_html=True)
                st.markdown(f"**Generated:** {(entry['ts'] or '')[:19]} UTC")
                if d.get("patch_file"):
                    st.markdown(f"**File:** `{d['patch_file']}`")

                st.subheader("Patch Content")
                st.code(d.get("patch_content", "(no content)"), language="diff")

                if patch_status == "patched":
                    st.subheader("✋ Human Approval Required")
                    col_a, col_r, _ = st.columns([1, 1, 3])
                    with col_a:
                        if st.button("✅ Approve", key=f"approve_{entry['id']}", use_container_width=True):
                            update_incident_status(incident_ids, "approved", approver)
                            st.success(f"Approved by {approver}")
                            st.rerun()
                    with col_r:
                        if st.button("❌ Reject", key=f"reject_{entry['id']}", use_container_width=True):
                            update_incident_status(incident_ids, "rejected", approver)
                            st.error(f"Rejected by {approver}")
                            st.rerun()
                elif patch_status == "approved":
                    st.success(f"✅ Approved — ready for your change-management workflow (never auto-applied)")
                elif patch_status == "rejected":
                    st.error("❌ Rejected — no action taken")

                st.caption(f"Incident IDs: {incident_ids}")

# ── Pipeline ─────────────────────────────────────────────────────────────────
with tab_pipeline:
    st.header("Pipeline Architecture")

    st.markdown(
        """
        ```
        data/mock_incident.log
               │
               ▼  replay.py  (--url http://localhost:8001)
        ┌──────────────────────┐
        │ Agent 1: Collector    │  POST /ingest → incidents(status=pending) + audit_log
        │ FastAPI  port 8001    │
        └──────────────────────┘
               │
               ▼  agents/triager.py
        ┌──────────────────────┐
        │ Agent 2: Triager      │  claude-haiku-4-5-20251001
        │ batch ≤ 50 lines      │  → audit_log(agent=triager) + status=triaged
        └──────────────────────┘
               │
               ▼  agents/patch_generator.py
        ┌──────────────────────┐
        │ Agent 3: Patcher      │  claude-haiku-4-5-20251001
        │ vendor-neutral diff   │  → staging/*.patch + audit_log + status=patched
        └──────────────────────┘
               │
               ▼  app.py  (this dashboard)
        ┌──────────────────────┐
        │ Human Approval Gate   │  Approve → status=approved
        │ Streamlit dashboard   │  Reject  → status=rejected
        └──────────────────────┘
               │
               ▼  mcp_server/server.py
        ┌──────────────────────┐
        │ MCP Server            │  read_config  (open)
        │ stdio transport       │  write_config (HMAC-SHA256 signed token)
        └──────────────────────┘
        ```
        """
    )

    st.subheader("Generate MCP Write Token")
    if st.button("Generate Token"):
        result = subprocess.run(
            [sys.executable, "mcp_server/server.py", "gen-token"],
            capture_output=True, text=True,
        )
        st.code(result.stdout.strip() if result.returncode == 0 else result.stderr)

    st.subheader("Full Audit Log")
    all_audit = load_audit_log()
    if all_audit:
        st.dataframe(
            [
                {
                    "ID":    r["id"],
                    "Time":  (r["ts"] or "")[:19],
                    "Agent": r["agent"],
                    "Action": r["action"],
                    "incident_id": r["incident_id"],
                    "Details (preview)": (r["details"] or "")[:80],
                }
                for r in all_audit
            ],
            use_container_width=True,
        )

    st.subheader("Environment")
    st.json(
        {
            "DB_PATH":          DB_PATH,
            "COLLECTOR_URL":    COLLECTOR_URL,
            "STAGING_DIR":      os.getenv("STAGING_DIR", "staging"),
            "ANTHROPIC_MODEL":  os.getenv("ANTHROPIC_MODEL", "claude-haiku-4-5-20251001"),
            "ANTHROPIC_API_KEY": "***" if os.getenv("ANTHROPIC_API_KEY") else "NOT SET ⚠️",
        }
    )
