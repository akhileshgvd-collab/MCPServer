CREATE TABLE IF NOT EXISTS incidents (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    raw_log     TEXT    NOT NULL,
    source      TEXT    NOT NULL DEFAULT 'webhook',
    received_at TEXT    NOT NULL,
    triage_id   INTEGER,
    FOREIGN KEY (triage_id) REFERENCES triage_results(id)
);

CREATE TABLE IF NOT EXISTS triage_results (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_ids      TEXT    NOT NULL,  -- JSON array of incident IDs
    root_cause        TEXT    NOT NULL,
    severity          TEXT    NOT NULL,  -- critical / high / medium / low
    affected_devices  TEXT    NOT NULL,  -- JSON array
    affected_neighbors TEXT   NOT NULL,  -- JSON array
    recommendation    TEXT    NOT NULL,
    confidence        REAL    NOT NULL,
    technical_details TEXT    NOT NULL,
    raw_response      TEXT    NOT NULL,
    created_at        TEXT    NOT NULL,
    patch_id          INTEGER,
    FOREIGN KEY (patch_id) REFERENCES patches(id)
);

CREATE TABLE IF NOT EXISTS patches (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    triage_id   INTEGER NOT NULL,
    patch_content TEXT  NOT NULL,
    patch_file  TEXT,               -- relative path inside staging/
    status      TEXT    NOT NULL DEFAULT 'pending',  -- pending / approved / rejected
    approved_by TEXT,
    approved_at TEXT,
    created_at  TEXT    NOT NULL,
    FOREIGN KEY (triage_id) REFERENCES triage_results(id)
);

CREATE INDEX IF NOT EXISTS idx_incidents_triage_id  ON incidents(triage_id);
CREATE INDEX IF NOT EXISTS idx_incidents_received_at ON incidents(received_at);
CREATE INDEX IF NOT EXISTS idx_patches_status        ON patches(status);
