"""
Unit tests: webhook writes to SQLite correctly and returns expected responses.
"""

import os
import sqlite3
import tempfile

import pytest
from fastapi.testclient import TestClient

# Point agents at a temp DB before importing the app
@pytest.fixture(autouse=True)
def isolated_db(tmp_path, monkeypatch):
    db_file = str(tmp_path / "test_incidents.db")
    schema_path = os.path.join(os.path.dirname(__file__), "..", "db", "schema.sql")
    monkeypatch.setenv("DB_PATH", db_file)
    monkeypatch.setenv("SCHEMA_PATH", schema_path)
    # Re-import so the module picks up the new env vars
    import importlib
    import agents.collector as col_mod
    importlib.reload(col_mod)
    monkeypatch.setattr("agents.collector.DB_PATH", db_file)
    monkeypatch.setattr("agents.collector.SCHEMA_PATH", schema_path)
    col_mod._init_db(db_file)
    yield db_file


@pytest.fixture()
def client(isolated_db, monkeypatch):
    import agents.collector as col_mod
    with TestClient(col_mod.app) as c:
        yield c, isolated_db


# ---------------------------------------------------------------------------
# POST /webhook
# ---------------------------------------------------------------------------

class TestWebhook:
    def test_ingest_returns_201(self, client):
        c, _ = client
        resp = c.post("/webhook", json={"raw": "2024-01-15T10:00:01Z router-core-01 BGP: neighbor Up"})
        assert resp.status_code == 201

    def test_ingest_returns_id_and_status(self, client):
        c, _ = client
        resp = c.post("/webhook", json={"raw": "test log line"})
        body = resp.json()
        assert "id" in body
        assert body["status"] == "received"

    def test_ingest_writes_to_sqlite(self, client):
        c, db_file = client
        raw = "2024-01-15T10:00:01Z router-core-01 BGP: test line"
        c.post("/webhook", json={"raw": raw})
        conn = sqlite3.connect(db_file)
        row = conn.execute("SELECT raw_log FROM incidents WHERE id=1").fetchone()
        conn.close()
        assert row is not None
        assert row[0] == raw

    def test_ingest_persists_custom_source(self, client):
        c, db_file = client
        c.post("/webhook", json={"raw": "log line", "source": "replay"})
        conn = sqlite3.connect(db_file)
        row = conn.execute("SELECT source FROM incidents WHERE id=1").fetchone()
        conn.close()
        assert row[0] == "replay"

    def test_ingest_sets_received_at(self, client):
        c, db_file = client
        c.post("/webhook", json={"raw": "log line"})
        conn = sqlite3.connect(db_file)
        row = conn.execute("SELECT received_at FROM incidents WHERE id=1").fetchone()
        conn.close()
        assert row[0]  # non-empty timestamp

    def test_empty_raw_returns_422(self, client):
        c, _ = client
        resp = c.post("/webhook", json={"raw": "   "})
        assert resp.status_code == 422

    def test_missing_raw_returns_422(self, client):
        c, _ = client
        resp = c.post("/webhook", json={"source": "test"})
        assert resp.status_code == 422

    def test_multiple_ingests_increment_id(self, client):
        c, _ = client
        r1 = c.post("/webhook", json={"raw": "line one"})
        r2 = c.post("/webhook", json={"raw": "line two"})
        assert r2.json()["id"] == r1.json()["id"] + 1


# ---------------------------------------------------------------------------
# GET /incidents
# ---------------------------------------------------------------------------

class TestListIncidents:
    def test_empty_db_returns_empty_list(self, client):
        c, _ = client
        resp = c.get("/incidents")
        assert resp.status_code == 200
        assert resp.json() == []

    def test_returns_ingested_incidents(self, client):
        c, _ = client
        c.post("/webhook", json={"raw": "log line A"})
        c.post("/webhook", json={"raw": "log line B"})
        resp = c.get("/incidents")
        assert len(resp.json()) == 2

    def test_unprocessed_only_filter(self, client):
        c, db_file = client
        c.post("/webhook", json={"raw": "line A"})
        c.post("/webhook", json={"raw": "line B"})
        # Manually mark first incident as processed
        conn = sqlite3.connect(db_file)
        conn.execute(
            "INSERT INTO triage_results "
            "(incident_ids, root_cause, severity, affected_devices, "
            " affected_neighbors, recommendation, confidence, "
            " technical_details, raw_response, created_at) "
            "VALUES ('[1]','cause','high','[]','[]','fix',0.9,'details','raw','now')"
        )
        conn.execute("UPDATE incidents SET triage_id=1 WHERE id=1")
        conn.commit()
        conn.close()
        resp = c.get("/incidents?unprocessed_only=true")
        data = resp.json()
        assert len(data) == 1
        assert data[0]["triage_id"] is None


# ---------------------------------------------------------------------------
# GET /incidents/{id}
# ---------------------------------------------------------------------------

class TestGetIncident:
    def test_returns_404_for_missing(self, client):
        c, _ = client
        resp = c.get("/incidents/999")
        assert resp.status_code == 404

    def test_returns_correct_incident(self, client):
        c, _ = client
        c.post("/webhook", json={"raw": "unique log line xyz"})
        resp = c.get("/incidents/1")
        assert resp.status_code == 200
        assert resp.json()["raw_log"] == "unique log line xyz"


# ---------------------------------------------------------------------------
# GET /health
# ---------------------------------------------------------------------------

def test_health(client):
    c, _ = client
    resp = c.get("/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"
