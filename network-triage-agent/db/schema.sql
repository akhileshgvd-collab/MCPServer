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

CREATE INDEX IF NOT EXISTS idx_incidents_status     ON incidents(status);
CREATE INDEX IF NOT EXISTS idx_incidents_ts         ON incidents(ts);
CREATE INDEX IF NOT EXISTS idx_audit_log_agent      ON audit_log(agent);
CREATE INDEX IF NOT EXISTS idx_audit_log_incident   ON audit_log(incident_id);
