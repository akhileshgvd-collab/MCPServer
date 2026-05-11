CREATE TABLE IF NOT EXISTS incidents (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    ts       DATETIME DEFAULT CURRENT_TIMESTAMP,
    raw_log  TEXT     NOT NULL,
    status   TEXT     DEFAULT 'pending'
    -- status lifecycle: pending → triaged → patched → approved | rejected
);

CREATE TABLE IF NOT EXISTS audit_log (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          DATETIME DEFAULT CURRENT_TIMESTAMP,
    agent       TEXT     NOT NULL,  -- collector | triager | patch_generator | operator
    action      TEXT     NOT NULL,
    details     TEXT,               -- JSON payload; schema varies by agent
    incident_id INTEGER REFERENCES incidents(id)
);

CREATE TABLE IF NOT EXISTS triage_results (
    id                   INTEGER PRIMARY KEY AUTOINCREMENT,
    ts                   DATETIME DEFAULT CURRENT_TIMESTAMP,
    incident_batch_start INTEGER,
    incident_batch_end   INTEGER,
    affected_interface   TEXT,
    affected_peer        TEXT,
    confidence           REAL,
    severity             TEXT,
    root_cause           TEXT,
    recommended_action   TEXT,
    raw_evidence         TEXT,   -- JSON array stored as string
    status               TEXT    DEFAULT 'pending_patch'
    -- status lifecycle: pending_patch → patch_generated
);

CREATE TABLE IF NOT EXISTS patches (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    ts               DATETIME DEFAULT CURRENT_TIMESTAMP,
    triage_id        INTEGER REFERENCES triage_results(id),
    patch_type       TEXT,    -- bgp_dampening | interface_reset | route_policy | manual_review
    vendor_ios       TEXT,
    vendor_junos     TEXT,
    risk_level       TEXT,    -- low | medium | high
    rollback_commands TEXT,
    human_notes      TEXT,
    raw_response     TEXT,
    patch_file       TEXT,
    status           TEXT     DEFAULT 'pending'
    -- status lifecycle: pending → approved | rejected
);

CREATE INDEX IF NOT EXISTS idx_incidents_status        ON incidents(status);
CREATE INDEX IF NOT EXISTS idx_incidents_ts            ON incidents(ts);
CREATE INDEX IF NOT EXISTS idx_audit_log_agent         ON audit_log(agent);
CREATE INDEX IF NOT EXISTS idx_audit_log_incident      ON audit_log(incident_id);
CREATE INDEX IF NOT EXISTS idx_triage_results_status   ON triage_results(status);
CREATE INDEX IF NOT EXISTS idx_patches_triage_id       ON patches(triage_id);
CREATE INDEX IF NOT EXISTS idx_patches_status          ON patches(status);
