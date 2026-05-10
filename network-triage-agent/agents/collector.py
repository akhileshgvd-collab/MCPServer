"""
Agent 1 – FastAPI webhook that ingests syslog lines into SQLite.

Endpoints
---------
  POST /ingest   {"log_line": "...", "source": "..."}  → persists to incidents + audit_log
  GET  /status   returns counts by status field
  GET  /health   liveness probe

Run:
    uvicorn agents.collector:app --port 8001 --reload
"""

import os
import sqlite3
from contextlib import contextmanager

from fastapi import FastAPI, HTTPException, Query
from pydantic import BaseModel

DB_PATH = os.getenv("DB_PATH", "db/incidents.db")
SCHEMA_PATH = os.getenv("SCHEMA_PATH", "db/schema.sql")

app = FastAPI(title="Network Incident Collector", version="2.0.0")


# ---------------------------------------------------------------------------
# DB helpers
# ---------------------------------------------------------------------------

def _init_db(db_path: str = DB_PATH) -> None:
    os.makedirs(os.path.dirname(db_path) or ".", exist_ok=True)
    with open(SCHEMA_PATH) as f:
        schema = f.read()
    conn = sqlite3.connect(db_path)
    conn.executescript(schema)
    conn.commit()
    conn.close()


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
# Startup
# ---------------------------------------------------------------------------

@app.on_event("startup")
async def startup():
    _init_db()


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------

class IngestRequest(BaseModel):
    log_line: str
    source: str = "webhook"


class IngestResponse(BaseModel):
    id: int
    status: str


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------

@app.post("/ingest", response_model=IngestResponse, status_code=201)
def ingest(body: IngestRequest):
    if not body.log_line.strip():
        raise HTTPException(status_code=422, detail="Empty log_line rejected")

    with _get_conn() as conn:
        cur = conn.execute(
            "INSERT INTO incidents (raw_log, status) VALUES (?, 'pending')",
            (body.log_line.strip(),),
        )
        incident_id = cur.lastrowid

        conn.execute(
            "INSERT INTO audit_log (agent, action, details, incident_id) VALUES (?, ?, ?, ?)",
            (
                "collector",
                "ingest",
                f'{{"source": "{body.source}"}}',
                incident_id,
            ),
        )

    return IngestResponse(id=incident_id, status="pending")


@app.get("/status")
def status():
    with _get_conn() as conn:
        rows = conn.execute(
            "SELECT status, COUNT(*) AS count FROM incidents GROUP BY status"
        ).fetchall()
    counts = {r["status"]: r["count"] for r in rows}
    return {
        "pending":  counts.get("pending", 0),
        "triaged":  counts.get("triaged", 0),
        "patched":  counts.get("patched", 0),
        "approved": counts.get("approved", 0),
        "rejected": counts.get("rejected", 0),
        "total":    sum(counts.values()),
    }


@app.get("/incidents")
def list_incidents(
    status_filter: str = Query(default=None, alias="status"),
    limit: int = Query(default=200, ge=1, le=1000),
):
    sql = "SELECT * FROM incidents"
    params: list = []
    if status_filter:
        sql += " WHERE status = ?"
        params.append(status_filter)
    sql += " ORDER BY ts DESC LIMIT ?"
    params.append(limit)
    with _get_conn() as conn:
        rows = conn.execute(sql, params).fetchall()
    return [dict(r) for r in rows]


@app.get("/incidents/{incident_id}")
def get_incident(incident_id: int):
    with _get_conn() as conn:
        row = conn.execute(
            "SELECT * FROM incidents WHERE id = ?", (incident_id,)
        ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    return dict(row)


@app.get("/health")
def health():
    return {"status": "ok"}


# ---------------------------------------------------------------------------
# Internal helper for direct inserts (used by tests / replay without HTTP)
# ---------------------------------------------------------------------------

def insert_log(log_line: str, source: str = "direct", db_path: str = DB_PATH) -> int:
    _init_db(db_path)
    with _get_conn(db_path) as conn:
        cur = conn.execute(
            "INSERT INTO incidents (raw_log, status) VALUES (?, 'pending')",
            (log_line.strip(),),
        )
        incident_id = cur.lastrowid
        conn.execute(
            "INSERT INTO audit_log (agent, action, details, incident_id) VALUES (?, ?, ?, ?)",
            ("collector", "ingest", f'{{"source": "{source}"}}', incident_id),
        )
    return incident_id
