"""Trabasist database: schema and connection helper."""
import os
import sqlite3
from pathlib import Path

DEFAULT_DB = Path(__file__).resolve().parent.parent / "trabasist.db"


def db_path() -> Path:
    return Path(os.environ.get("TRABASIST_DB", str(DEFAULT_DB)))


def get_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(db_path())
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


SCHEMA = """
CREATE TABLE IF NOT EXISTS devices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    address TEXT,
    platform TEXT,
    connection_type TEXT,
    tags TEXT
);

CREATE TABLE IF NOT EXISTS cases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    opened_at TEXT NOT NULL DEFAULT (datetime('now')),
    closed_at TEXT,
    symptom TEXT NOT NULL,
    error_code TEXT,
    device TEXT,
    environment TEXT,
    status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'closed')),
    root_cause TEXT,
    resolution TEXT
);

CREATE TABLE IF NOT EXISTS steps (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL REFERENCES cases(id),
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    action TEXT NOT NULL,
    command TEXT,
    result TEXT,
    outcome TEXT NOT NULL DEFAULT 'inconclusive'
        CHECK (outcome IN ('cause', 'ruled_out', 'inconclusive'))
);

CREATE TABLE IF NOT EXISTS configs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device TEXT,
    case_id INTEGER REFERENCES cases(id),
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    content_redacted TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS error_codes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    code TEXT NOT NULL,
    platform TEXT,
    meaning TEXT,
    likely_causes TEXT,
    notes TEXT
);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    tool TEXT NOT NULL,
    device TEXT,
    command TEXT,
    result_summary TEXT
);

CREATE TABLE IF NOT EXISTS approval_keys (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    public_key TEXT NOT NULL,
    salt TEXT NOT NULL,
    scrypt_n INTEGER NOT NULL,
    scrypt_r INTEGER NOT NULL,
    scrypt_p INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS approval_lockout (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    failed_count INTEGER NOT NULL DEFAULT 0,
    locked_until TEXT
);

CREATE TABLE IF NOT EXISTS approval_requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    expires_at TEXT NOT NULL,
    device TEXT NOT NULL,
    tier INTEGER NOT NULL CHECK (tier IN (2, 3)),
    command TEXT NOT NULL,
    command_sha256 TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'approved', 'used', 'expired', 'denied')),
    audit_id INTEGER
);

CREATE TABLE IF NOT EXISTS approvals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id INTEGER NOT NULL UNIQUE REFERENCES approval_requests(id),
    approved_at TEXT NOT NULL DEFAULT (datetime('now')),
    payload TEXT NOT NULL,
    signature TEXT NOT NULL,
    used_at TEXT
);

CREATE TABLE IF NOT EXISTS plans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    device TEXT NOT NULL,
    request_id INTEGER NOT NULL UNIQUE REFERENCES approval_requests(id),
    plan_sha256 TEXT NOT NULL,
    tier INTEGER NOT NULL CHECK (tier IN (2, 3)),
    steps TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'new'
        CHECK (status IN ('new', 'running', 'paused', 'done')),
    next_step INTEGER NOT NULL DEFAULT 0,
    inflight INTEGER NOT NULL DEFAULT 0 CHECK (inflight IN (0, 1)),
    results TEXT NOT NULL DEFAULT '[]',
    case_id INTEGER,
    parent_plan_id INTEGER REFERENCES plans(id)
);

CREATE TRIGGER IF NOT EXISTS plans_bound_fields
BEFORE UPDATE OF device, request_id, plan_sha256, tier, steps, parent_plan_id ON plans
BEGIN
    SELECT RAISE(ABORT, 'plan fields are immutable');
END;

CREATE TRIGGER IF NOT EXISTS plans_no_delete
BEFORE DELETE ON plans
BEGIN
    SELECT RAISE(ABORT, 'plans cannot be deleted');
END;

CREATE TRIGGER IF NOT EXISTS approval_requests_bound_fields
BEFORE UPDATE OF device, tier, command, command_sha256, expires_at ON approval_requests
BEGIN
    SELECT RAISE(ABORT, 'approval request fields are immutable');
END;

CREATE TRIGGER IF NOT EXISTS approvals_bound_fields
BEFORE UPDATE OF request_id, approved_at, payload, signature ON approvals
BEGIN
    SELECT RAISE(ABORT, 'approval fields are immutable');
END;

CREATE TRIGGER IF NOT EXISTS approvals_no_delete
BEFORE DELETE ON approvals
BEGIN
    SELECT RAISE(ABORT, 'approvals cannot be deleted');
END;

CREATE INDEX IF NOT EXISTS idx_steps_case ON steps(case_id);
CREATE INDEX IF NOT EXISTS idx_cases_status ON cases(status);

CREATE VIRTUAL TABLE IF NOT EXISTS cases_fts USING fts5(
    symptom, error_code, device, root_cause, resolution,
    content='cases', content_rowid='id'
);

CREATE TRIGGER IF NOT EXISTS cases_ai AFTER INSERT ON cases BEGIN
    INSERT INTO cases_fts(rowid, symptom, error_code, device, root_cause, resolution)
    VALUES (new.id, new.symptom, new.error_code, new.device, new.root_cause, new.resolution);
END;

CREATE TRIGGER IF NOT EXISTS cases_ad AFTER DELETE ON cases BEGIN
    INSERT INTO cases_fts(cases_fts, rowid, symptom, error_code, device, root_cause, resolution)
    VALUES ('delete', old.id, old.symptom, old.error_code, old.device, old.root_cause, old.resolution);
END;

CREATE TRIGGER IF NOT EXISTS cases_au AFTER UPDATE ON cases BEGIN
    INSERT INTO cases_fts(cases_fts, rowid, symptom, error_code, device, root_cause, resolution)
    VALUES ('delete', old.id, old.symptom, old.error_code, old.device, old.root_cause, old.resolution);
    INSERT INTO cases_fts(rowid, symptom, error_code, device, root_cause, resolution)
    VALUES (new.id, new.symptom, new.error_code, new.device, new.root_cause, new.resolution);
END;
"""


_AUDIT_COLUMNS = {
    "tier": "ALTER TABLE audit_log ADD COLUMN tier INTEGER",
    "decision": "ALTER TABLE audit_log ADD COLUMN decision TEXT",
    "rule": "ALTER TABLE audit_log ADD COLUMN rule TEXT",
    "tag": "ALTER TABLE audit_log ADD COLUMN tag TEXT",
    "change_mode": "ALTER TABLE audit_log ADD COLUMN change_mode INTEGER",
}


def _migrate(conn) -> None:
    """Add the Phase 1 audit columns to an older database. Safe to run any number of times."""
    have = {row["name"] for row in conn.execute("PRAGMA table_info(audit_log)")}
    for name, statement in _AUDIT_COLUMNS.items():
        if name not in have:
            try:
                conn.execute(statement)
            except sqlite3.OperationalError as exc:
                if "duplicate column" not in str(exc).lower():
                    raise


def init_db() -> None:
    conn = get_connection()
    try:
        conn.executescript(SCHEMA)
        _migrate(conn)
        conn.commit()
    finally:
        conn.close()


if __name__ == "__main__":
    init_db()
    conn = get_connection()
    tables = [r["name"] for r in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'cases_fts_%' ORDER BY name")]
    print("DB file:", db_path())
    print("Tables:", ", ".join(tables))
    # Search smoke test, rolled back so nothing is kept
    conn.execute("INSERT INTO cases (symptom, error_code, device) VALUES (?, ?, ?)",
                 ("Installer fails on Windows server", "2735", "srv01"))
    hits = conn.execute(
        "SELECT c.id FROM cases_fts f JOIN cases c ON c.id = f.rowid WHERE cases_fts MATCH ?",
        ("2735",)).fetchall()
    conn.rollback()
    print("FTS test:", "PASS" if len(hits) == 1 else "FAIL")
    conn.close()
