CREATE TABLE IF NOT EXISTS cves (
    cve_id TEXT PRIMARY KEY NOT NULL,
    date_published TEXT,
    date_updated TEXT,
    title TEXT NOT NULL,
    score REAL,
    severity TEXT NOT NULL,
    attack_vector TEXT,
    vector_string TEXT NOT NULL,
    kev INTEGER NOT NULL DEFAULT 0 CHECK (kev IN (0, 1)),
    vendor TEXT NOT NULL,
    product TEXT NOT NULL,
    bug_class TEXT NOT NULL,
    state TEXT CHECK (state IN ('PUBLISHED', 'RESERVED', 'REJECTED'))
);

CREATE INDEX IF NOT EXISTS cves_updated ON cves(date_updated DESC);

CREATE TABLE IF NOT EXISTS sync_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    cvelistv5_commit TEXT NOT NULL,
    kev_commit TEXT NOT NULL,
    synced_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

PRAGMA user_version = 1;
