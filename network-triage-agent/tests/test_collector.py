"""
Unit tests: POST /ingest writes to SQLite correctly, GET /status returns
correct counts, and edge cases are handled properly.
"""

import json
import os
import sqlite3

import pytest
from fastapi.testclient import TestClient


@pytest.fixture(autouse=True)
def isolated_db(tmp_path, monkeypatch):
    db_file = str(tmp_path / "test.db")
    schema_path = os.path.join(os.path.dirname(__file__), "..", "db", "schema.sql")
    monkeypatch.setenv("DB_PATH", db_file)
    monkeypatch.setenv("SCHEMA_PATH", schema_path)

    import importlib
    import agents.collector as col
    importlib.reload(col)
    monkeypatch.setattr("agents.collector.DB_PATH", db_file)
    monkeypatch.setattr("agents.collector.SCHEMA_PATH", schema_path)
    col._init_db(db_file)
    yield db_file


@pytest.fixture()
def client(isolated_db):
    import agents.collector as col
    with TestClient(col.app) as c:
        yield c, isolated_db


# ---------------------------------------------------------------------------
# POST /ingest
# ---------------------------------------------------------------------------

class TestIngest:
    def test_returns_201(self, client):
        c, _ = client
        resp = c.post("/ingest", json={"log_line": "May 10 14:21:15 router01 kernel: ge-0/0/1 down"})
        assert resp.status_code == 201

    def test_returns_id_and_status(self, client):
        c, _ = client
        resp = c.post("/ingest", json={"log_line": "test log line"})
        body = resp.json()
        assert "id" in body
        assert body["status"] == "pending"

    def test_writes_raw_log_to_incidents(self, client):
        c, db = client
        raw = "May 10 14:21:15 router01 kernel: ge-0/0/1 down"
        c.post("/ingest", json={"log_line": raw})
        conn = sqlite3.connect(db)
        row = conn.execute("SELECT raw_log, status FROM incidents WHERE id=1").fetchone()
        conn.close()
        assert row[0] == raw
        assert row[1] == "pending"

    def test_writes_audit_log_entry(self, client):
        c, db = client
        c.post("/ingest", json={"log_line": "test", "source": "replay"})
        conn = sqlite3.connect(db)
        row = conn.execute("SELECT agent, action, details FROM audit_log WHERE id=1").fetchone()
        conn.close()
        assert row[0] == "collector"
        assert row[1] == "ingest"
        details = json.loads(row[2])
        assert details["source"] == "replay"

    def test_audit_log_references_incident(self, client):
        c, db = client
        resp = c.post("/ingest", json={"log_line": "test"})
        incident_id = resp.json()["id"]
        conn = sqlite3.connect(db)
        row = conn.execute(
            "SELECT incident_id FROM audit_log WHERE agent='collector'"
        ).fetchone()
        conn.close()
        assert row[0] == incident_id

    def test_empty_log_line_returns_422(self, client):
        c, _ = client
        assert c.post("/ingest", json={"log_line": "   "}).status_code == 422

    def test_missing_log_line_returns_422(self, client):
        c, _ = client
        assert c.post("/ingest", json={"source": "test"}).status_code == 422

    def test_ids_increment(self, client):
        c, _ = client
        r1 = c.post("/ingest", json={"log_line": "line one"})
        r2 = c.post("/ingest", json={"log_line": "line two"})
        assert r2.json()["id"] == r1.json()["id"] + 1

    def test_default_source_is_webhook(self, client):
        c, db = client
        c.post("/ingest", json={"log_line": "test"})
        conn = sqlite3.connect(db)
        row = conn.execute("SELECT details FROM audit_log WHERE id=1").fetchone()
        conn.close()
        assert "webhook" in row[0]


# ---------------------------------------------------------------------------
# GET /status
# ---------------------------------------------------------------------------

class TestStatus:
    def test_empty_db_all_zeros(self, client):
        c, _ = client
        resp = c.get("/status")
        assert resp.status_code == 200
        body = resp.json()
        assert body["pending"] == 0
        assert body["total"] == 0

    def test_counts_pending_correctly(self, client):
        c, _ = client
        c.post("/ingest", json={"log_line": "line A"})
        c.post("/ingest", json={"log_line": "line B"})
        body = c.get("/status").json()
        assert body["pending"] == 2
        assert body["total"] == 2

    def test_counts_reflect_status_changes(self, client):
        c, db = client
        c.post("/ingest", json={"log_line": "line A"})
        conn = sqlite3.connect(db)
        conn.execute("UPDATE incidents SET status='triaged' WHERE id=1")
        conn.commit()
        conn.close()
        body = c.get("/status").json()
        assert body["triaged"] == 1
        assert body["pending"] == 0


# ---------------------------------------------------------------------------
# GET /incidents
# ---------------------------------------------------------------------------

class TestListIncidents:
    def test_empty_returns_empty_list(self, client):
        c, _ = client
        assert c.get("/incidents").json() == []

    def test_returns_ingested_rows(self, client):
        c, _ = client
        c.post("/ingest", json={"log_line": "A"})
        c.post("/ingest", json={"log_line": "B"})
        assert len(c.get("/incidents").json()) == 2

    def test_status_filter(self, client):
        c, db = client
        c.post("/ingest", json={"log_line": "A"})
        c.post("/ingest", json={"log_line": "B"})
        conn = sqlite3.connect(db)
        conn.execute("UPDATE incidents SET status='triaged' WHERE id=1")
        conn.commit()
        conn.close()
        data = c.get("/incidents?status=triaged").json()
        assert len(data) == 1
        assert data[0]["status"] == "triaged"


# ---------------------------------------------------------------------------
# GET /incidents/{id}
# ---------------------------------------------------------------------------

class TestGetIncident:
    def test_404_for_missing(self, client):
        c, _ = client
        assert c.get("/incidents/999").status_code == 404

    def test_returns_correct_row(self, client):
        c, _ = client
        c.post("/ingest", json={"log_line": "unique-xyz-line"})
        resp = c.get("/incidents/1")
        assert resp.status_code == 200
        assert resp.json()["raw_log"] == "unique-xyz-line"


# ---------------------------------------------------------------------------
# GET /health
# ---------------------------------------------------------------------------

def test_health(client):
    c, _ = client
    resp = c.get("/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"
