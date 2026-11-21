"""Phase 2 step 2: signing, verification, lockout, and the server never importing the signer."""
import ast
import os
import sys
import tempfile
from datetime import datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from nacl.signing import SigningKey  # noqa: E402
from trabasist_server import approval_signer as signer  # noqa: E402
from trabasist_server import approval_verify as verify  # noqa: E402
from trabasist_server import db  # noqa: E402

N = 2 ** 10          # test-only cost; production uses 2**18
PASS = "correct horse battery staple"
NEW_PASS = "another long passphrase here"
NOW = datetime(2026, 11, 20, 12, 0, 0)
passed = failed = 0


def check(name, ok):
    global passed, failed
    if ok:
        passed += 1
        print("PASS", name)
    else:
        failed += 1
        print("FAIL", name)


def fresh():
    d = tempfile.mkdtemp()
    os.environ["TRABASIST_DB"] = os.path.join(d, "t.db")
    os.environ["TRABASIST_APPROVAL_PIN"] = os.path.join(d, "pin", "approval_key.sha256")
    db.init_db()
    return db.get_connection()


def new_request(c, device="kali-lab", tier=3, command="reboot", now=NOW, ttl=300):
    cur = c.execute("INSERT INTO approval_requests (expires_at, device, tier, command, command_sha256) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (verify.fmt_time(now + timedelta(seconds=ttl)), device, tier, command,
                     verify.command_sha256(command)))
    c.commit()
    return cur.lastrowid


def signed(c, **kw):
    rid = new_request(c, **kw)
    signer.sign_request(rid, PASS, conn=c, now=NOW)
    return rid


def code_of(fn):
    try:
        fn()
    except signer.ApprovalError as exc:
        return exc.code
    return None


def v(c, rid, device="kali-lab", tier=3, command="reboot", now=NOW + timedelta(minutes=1), **kw):
    return verify.verify_approval(rid, device, tier, command, conn=c, now=now, **kw)


# ---- A. key setup
c = fresh()
check("weak passphrase refused",
      code_of(lambda: signer.setup_key("short", conn=c, n=N)) == "approval:weak-passphrase")
check("verify with no key refused", v(c, 1).code == "approval:no-key")
fp = signer.setup_key(PASS, conn=c, n=N, now=NOW)
row = c.execute("SELECT * FROM approval_keys WHERE id = 1").fetchone()
check("key row stored", row is not None and row["scrypt_n"] == N)
check("pin file matches key", Path(verify.pin_path()).read_text().strip() == fp)
dump = "\n".join(c.iterdump())
sk = signer.derive_signing_key(PASS, bytes.fromhex(row["salt"]), N, 8, 1)
check("passphrase not stored", PASS not in dump)
check("private key not stored", sk.encode().hex() not in dump)
pending = new_request(c)
check("replace needs old passphrase",
      code_of(lambda: signer.setup_key(NEW_PASS, conn=c, n=N, now=NOW))
      == "approval:old-passphrase-required")
check("replace with wrong old passphrase refused",
      code_of(lambda: signer.setup_key(NEW_PASS, conn=c, old_passphrase="not the right one at all",
                                       n=N, now=NOW)) == "approval:bad-passphrase")
signer.setup_key(NEW_PASS, conn=c, old_passphrase=PASS, n=N, now=NOW)
check("replace cancels outstanding requests",
      c.execute("SELECT status FROM approval_requests WHERE id = ?", (pending,)).fetchone()[0] == "denied")
signer.setup_key(PASS, conn=c, old_passphrase=NEW_PASS, n=N, now=NOW)
c.close()

# ---- B. sign and verify
c = fresh()
signer.setup_key(PASS, conn=c, n=N, now=NOW)
rid = signed(c)
check("good approval verifies", v(c, rid).ok)
check("reused approval refused", v(c, rid).code == "approval:used")

rid = signed(c)
check("wrong device refused", v(c, rid, device="other").code == "approval:device-mismatch")
check("wrong tier refused", v(c, rid, tier=2).code == "approval:tier-mismatch")
check("altered command refused", v(c, rid, command="reboot now").code == "approval:command-mismatch")
check("refusals did not consume the approval", v(c, rid).ok)

rid = signed(c)
check("expired approval refused", v(c, rid, now=NOW + timedelta(seconds=301)).code == "approval:expired")
old = new_request(c, now=NOW - timedelta(seconds=400))
check("signing an expired request refused",
      code_of(lambda: signer.sign_request(old, PASS, conn=c, now=NOW)) == "approval:expired")
check("unsigned request refused", v(c, new_request(c)).code == "approval:no-approval")

rid = new_request(c)
c.execute("UPDATE approval_requests SET status = 'approved' WHERE id = ?", (rid,))
c.commit()
check("approved status without a signature refused", v(c, rid).code == "approval:no-approval")

rid = new_request(c)
req = c.execute("SELECT * FROM approval_requests WHERE id = ?", (rid,)).fetchone()
payload = verify.build_payload(rid, req["device"], req["tier"], req["command_sha256"], req["expires_at"])
attacker = SigningKey.generate()
c.execute("INSERT INTO approvals (request_id, payload, signature) VALUES (?, ?, ?)",
          (rid, payload, attacker.sign(payload.encode()).signature.hex()))
c.execute("UPDATE approval_requests SET status = 'approved' WHERE id = ?", (rid,))
c.commit()
check("forged signature refused", v(c, rid).code == "approval:bad-signature")

rid = new_request(c)
other_sha = verify.command_sha256("rm -rf /")
payload = verify.build_payload(rid, "kali-lab", 3, other_sha, req["expires_at"])
c.execute("INSERT INTO approvals (request_id, payload, signature) VALUES (?, ?, ?)",
          (rid, payload, attacker.sign(payload.encode()).signature.hex()))
c.execute("UPDATE approval_requests SET status = 'approved' WHERE id = ?", (rid,))
c.commit()
check("payload for a different command refused", v(c, rid).code == "approval:tampered")

check("bad input refused, not raised",
      all(not r.ok for r in (verify.verify_approval(True, "d", 3, "x", conn=c),
                             verify.verify_approval(1, "d", True, "x", conn=c),
                             verify.verify_approval(1, "d", 3, None, conn=c),
                             verify.verify_approval("1", "d", 3, "x", conn=c))))
c.close()

# ---- C. key swap and pin
c = fresh()
signer.setup_key(PASS, conn=c, n=N, now=NOW)
rid = new_request(c)
req = c.execute("SELECT * FROM approval_requests WHERE id = ?", (rid,)).fetchone()
payload = verify.build_payload(rid, req["device"], req["tier"], req["command_sha256"], req["expires_at"])
c.execute("UPDATE approval_keys SET public_key = ? WHERE id = 1",
          (attacker.verify_key.encode().hex(),))
c.execute("INSERT INTO approvals (request_id, payload, signature) VALUES (?, ?, ?)",
          (rid, payload, attacker.sign(payload.encode()).signature.hex()))
c.execute("UPDATE approval_requests SET status = 'approved' WHERE id = ?", (rid,))
c.commit()
check("swapped public key refused by pin", v(c, rid).code == "approval:pin-mismatch")
os.remove(verify.pin_path())
check("missing pin file refused", v(c, rid).code == "approval:pin-missing")
c.close()

# ---- D. lockout
c = fresh()
signer.setup_key(PASS, conn=c, n=N, now=NOW)
rid = new_request(c)
left = []
for i in range(4):
    try:
        signer.sign_request(rid, "wrong wrong wrong wrong", conn=c, now=NOW)
    except signer.BadPassphraseError as exc:
        left.append((exc.attempts_left, exc.locked))
check("four wrong attempts count down", left == [(4, False), (3, False), (2, False), (1, False)])
try:
    signer.sign_request(rid, "wrong wrong wrong wrong", conn=c, now=NOW)
    fifth = None
except signer.BadPassphraseError as exc:
    fifth = exc
check("fifth wrong attempt locks", fifth is not None and fifth.locked)
check("correct passphrase refused while locked",
      code_of(lambda: signer.sign_request(rid, PASS, conn=c, now=NOW + timedelta(seconds=60)))
      == "approval:locked")
check("request still pending after failures",
      c.execute("SELECT status FROM approval_requests WHERE id = ?", (rid,)).fetchone()[0] == "pending")
check("still locked just before 3 minutes",
      code_of(lambda: signer.sign_request(rid, PASS, conn=c, now=NOW + timedelta(seconds=179)))
      == "approval:locked")
signer.sign_request(rid, PASS, conn=c, now=NOW + timedelta(seconds=181))
check("correct passphrase works after 3 minutes",
      c.execute("SELECT status FROM approval_requests WHERE id = ?", (rid,)).fetchone()[0] == "approved")
check("counter reset after success",
      c.execute("SELECT failed_count FROM approval_lockout WHERE id = 1").fetchone()[0] == 0)

rid2 = new_request(c, now=NOW + timedelta(seconds=200))
for i in range(3):
    code_of(lambda: signer.sign_request(rid2, "wrong wrong wrong wrong", conn=c,
                                        now=NOW + timedelta(seconds=200)))
signer.sign_request(rid2, PASS, conn=c, now=NOW + timedelta(seconds=200))
check("success after three failures resets the counter",
      c.execute("SELECT failed_count FROM approval_lockout WHERE id = 1").fetchone()[0] == 0)

c.execute("UPDATE approval_lockout SET failed_count = 5, locked_until = NULL WHERE id = 1")
c.commit()
rid3 = new_request(c, now=NOW + timedelta(seconds=300))
check("attempts in flight over the limit refused",
      code_of(lambda: signer.sign_request(rid3, PASS, conn=c, now=NOW + timedelta(seconds=300)))
      == "approval:busy")
audit_rows = c.execute("SELECT decision FROM audit_log WHERE tool = 'approval'").fetchall()
decisions = {r[0] for r in audit_rows}
check("audit log has signed, wrong passphrase and locked entries",
      {"approval-signed", "approval-bad-passphrase", "approval-locked"} <= decisions)
c.close()

# ---- E. the server never imports the signer
offenders = []
for path in (ROOT / "trabasist_server").rglob("*.py"):
    if path.name == "approval_signer.py":
        continue
    tree = ast.parse(path.read_text(encoding="utf-8-sig", errors="ignore"))
    for node in ast.walk(tree):
        names = []
        if isinstance(node, ast.Import):
            names = [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            names = [node.module or ""] + [a.name for a in node.names]
        if any("approval_signer" in n for n in names):
            offenders.append(str(path))
check("nothing in trabasist_server imports approval_signer", not offenders)

print("\n%d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
