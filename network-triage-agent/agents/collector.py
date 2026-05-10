"""
Agent 1 – FastAPI webhook that ingests syslog lines and persists them to SQLite.

Run:
    uvicorn agents.collector:app --port 8000 --reload
"""

import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone

from fastapi import FastAPI, HTTPException, Query
from pydantic import BaseModel

DB_PATH = os.getenv("DB_PATH", "db/incidents.db")
SCHEMA_PATH = os.getenv("SCHEMA_PATH", "db/schema.sql")

app = FastAPI(title="Network Incident Collector", version="1.0.0")


# ---------------------------------------------------------------------------
# DB helpers
# ---------------------------------------------------------------------------

def _init_db(db_path: str = DB_PATH) -> None:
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
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    _init_db()


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------

class LogEntry(BaseModel):
    raw: str
    source: str = "webhook"


class IngestResponse(BaseModel):
    id: int
    status: str


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------

@app.post("/webhook", response_model=IngestResponse, status_code=201)
def ingest_log(entry: LogEntry):
    if not entry.raw.strip():
        raise HTTPException(status_code=422, detail="Empty log line rejected")
    now = datetime.now(timezone.utc).isoformat()
    with _get_conn() as conn:
        cur = conn.execute(
            "INSERT INTO incidents (raw_log, source, received_at) VALUES (?, ?, ?)",
            (entry.raw.strip(), entry.source, now),
        )
        return IngestResponse(id=cur.lastrowid, status="received")


@app.get("/incidents")
def list_incidents(
    limit: int = Query(default=200, ge=1, le=1000),
    unprocessed_only: bool = Query(default=False),
):
    sql = "SELECT * FROM incidents"
    if unprocessed_only:
        sql += " WHERE triage_id IS NULL"
    sql += " ORDER BY received_at DESC LIMIT ?"
    with _get_conn() as conn:
        rows = conn.execute(sql, (limit,)).fetchall()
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
# Internal helper used by tests and other agents
# ---------------------------------------------------------------------------

def insert_log(raw: str, source: str = "direct", db_path: str = DB_PATH) -> int:
    """Insert a raw log line and return the new incident id."""
    os.makedirs(os.path.dirname(db_path), exist_ok=True)
    _init_db(db_path)
    now = datetime.now(timezone.utc).isoformat()
    with _get_conn(db_path) as conn:
        cur = conn.execute(
            "INSERT INTO incidents (raw_log, source, received_at) VALUES (?, ?, ?)",
            (raw.strip(), source, now),
        )
        return cur.lastrowid
