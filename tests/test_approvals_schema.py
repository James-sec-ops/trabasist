"""Phase 2 step 1: approval tables, migration of an old database, immutability triggers."""
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from trabasist_server import db  # noqa: E402

passed = failed = 0


def check(name, ok):
    global passed, failed
    if ok:
        passed += 1
        print("PASS", name)
    else:
        failed += 1
        print("FAIL", name)


def raises(fn):
    try:
        fn()
    except sqlite3.DatabaseError:
        return True
    return False


tmp = tempfile.mkdtemp()

# 1. Fresh database has the new tables
os.environ["TRABASIST_DB"] = os.path.join(tmp, "fresh.db")
db.init_db()
c = db.get_connection()
tables = {r["name"] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
for t in ("approval_keys", "approval_lockout", "approval_requests", "approvals"):
    check("fresh db has " + t, t in tables)

# 2. init_db twice is safe
db.init_db()
check("init_db is repeatable", True)

# 3. Constraints
check("tier 1 request refused", raises(lambda: c.execute(
    "INSERT INTO approval_requests (expires_at, device, tier, command, command_sha256) "
    "VALUES ('2099-01-01', 'd', 1, 'x', 'h')")))
check("bad status refused", raises(lambda: c.execute(
    "INSERT INTO approval_requests (expires_at, device, tier, command, command_sha256, status) "
    "VALUES ('2099-01-01', 'd', 3, 'x', 'h', 'bogus')")))
c.execute("INSERT INTO approval_requests (expires_at, device, tier, command, command_sha256) "
          "VALUES ('2099-01-01', 'd', 3, 'reboot', 'h')")
rid = c.execute("SELECT id FROM approval_requests").fetchone()["id"]
c.execute("INSERT INTO approval_keys (id, public_key, salt, scrypt_n, scrypt_r, scrypt_p) "
          "VALUES (1, 'pk', 's', 16384, 8, 1)")
check("second key row refused", raises(lambda: c.execute(
    "INSERT INTO approval_keys (id, public_key, salt, scrypt_n, scrypt_r, scrypt_p) "
    "VALUES (2, 'pk', 's', 16384, 8, 1)")))

# 4. Immutability of bound fields, but status can move forward
check("command cannot be changed", raises(lambda: c.execute(
    "UPDATE approval_requests SET command='ls' WHERE id=?", (rid,))))
check("device cannot be changed", raises(lambda: c.execute(
    "UPDATE approval_requests SET device='other' WHERE id=?", (rid,))))
check("tier cannot be changed", raises(lambda: c.execute(
    "UPDATE approval_requests SET tier=2 WHERE id=?", (rid,))))
check("expiry cannot be extended", raises(lambda: c.execute(
    "UPDATE approval_requests SET expires_at='2100-01-01' WHERE id=?", (rid,))))
c.execute("UPDATE approval_requests SET status='approved' WHERE id=?", (rid,))
check("status can change", c.execute(
    "SELECT status FROM approval_requests WHERE id=?", (rid,)).fetchone()["status"] == "approved")

# 5. Approvals: one per request, immutable, undeletable, used_at settable
c.execute("INSERT INTO approvals (request_id, payload, signature) VALUES (?, 'p', 'sig')", (rid,))
check("second approval for same request refused", raises(lambda: c.execute(
    "INSERT INTO approvals (request_id, payload, signature) VALUES (?, 'p2', 'sig2')", (rid,))))
check("signature cannot be changed", raises(lambda: c.execute(
    "UPDATE approvals SET signature='x' WHERE request_id=?", (rid,))))
check("approval cannot be deleted", raises(lambda: c.execute(
    "DELETE FROM approvals WHERE request_id=?", (rid,))))
c.execute("UPDATE approvals SET used_at=datetime('now') WHERE request_id=?", (rid,))
check("used_at can be set", c.execute(
    "SELECT used_at FROM approvals WHERE request_id=?", (rid,)).fetchone()["used_at"] is not None)
c.commit()
c.close()

# 6. Migration of an old Phase 0 style database
old_path = os.path.join(tmp, "old.db")
old = sqlite3.connect(old_path)
old.execute("CREATE TABLE audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT, "
            "created_at TEXT NOT NULL DEFAULT (datetime('now')), tool TEXT NOT NULL, "
            "device TEXT, command TEXT, result_summary TEXT)")
old.execute("INSERT INTO audit_log (tool, device, command, result_summary) VALUES ('t','d','c','s')")
old.commit()
old.close()
os.environ["TRABASIST_DB"] = old_path
db.init_db()
c = db.get_connection()
tables = {r["name"] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
check("old db gets approval tables", "approval_requests" in tables and "approvals" in tables)
check("old audit row kept", c.execute("SELECT COUNT(*) AS n FROM audit_log").fetchone()["n"] == 1)
c.close()

print(f"\n{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
