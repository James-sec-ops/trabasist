"""Phase 2 step 4: the approve.py command."""
import ast
import os
import sys
import tempfile
from datetime import timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import approve  # noqa: E402
from trabasist_server import approval_request as ar  # noqa: E402
from trabasist_server import approval_verify as verify  # noqa: E402
from trabasist_server import db  # noqa: E402

N = 2 ** 10
PASS = "correct horse battery staple"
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


def run(argv, answers=None, ask=None):
    lines = []
    if ask is None:
        seq = iter(answers or [])
        ask = lambda prompt: next(seq)  # noqa: E731
    rc = approve.main(argv, ask=ask, out=lines.append, scrypt_n=N)
    return rc, "\n".join(lines)


def status(c, rid):
    return c.execute("SELECT status FROM approval_requests WHERE id = ?", (rid,)).fetchone()[0]


def request(device="kali-lab", tier=3, command="reboot", **kw):
    return ar.create_request(device, tier, command, **kw)["approval_request_id"]


# ---- set passphrase
c = fresh()
rc, text = run(["--set-passphrase"], ["short", "short"])
check("short passphrase refused", rc == 1 and c.execute(
    "SELECT COUNT(*) FROM approval_keys").fetchone()[0] == 0)
rc, text = run(["--set-passphrase"], [PASS, PASS + "x"])
check("mismatched entries refused", rc == 1 and "do not match" in text and c.execute(
    "SELECT COUNT(*) FROM approval_keys").fetchone()[0] == 0)
rc, text = run(["--set-passphrase"], [PASS, PASS])
check("passphrase set", rc == 0 and c.execute("SELECT COUNT(*) FROM approval_keys").fetchone()[0] == 1)
check("passphrase not printed", PASS not in text)

# ---- approving
rid = request()
rc, text = run(["--list"])
check("list shows the pending request", rc == 0 and "kali-lab" in text and "reboot" in text)
rc, text = run([str(rid)], ask=lambda p: PASS)
check("approve with the right passphrase", rc == 0 and status(c, rid) == "approved")
check("review showed device, tier and command",
      "kali-lab" in text and "Tier   : 3" in text and "Command: reboot" in text)
check("approval verifies once", verify.verify_approval(rid, "kali-lab", 3, "reboot").ok
      and verify.verify_approval(rid, "kali-lab", 3, "reboot").code == "approval:used")

rid = request(command="shutdown now")
rc, text = run([str(rid)], ask=lambda p: "wrong wrong wrong wrong")
check("wrong passphrase refused", rc == 1 and status(c, rid) == "pending" and "attempts left" in text)
rc, text = run([str(rid)], ask=lambda p: "")
check("empty passphrase cancels", rc == 1 and "Cancelled" in text and status(c, rid) == "pending")
check("no approval row after failures", c.execute(
    "SELECT COUNT(*) FROM approvals WHERE request_id = ?", (rid,)).fetchone()[0] == 0)

called = []
rc, text = run([str(rid + 99)], ask=lambda p: called.append(p) or PASS)
check("unknown request refused without a prompt", rc == 1 and "No such request" in text and not called)
rc, text = run([str(1)], ask=lambda p: called.append(p) or PASS)
check("already approved request refused without a prompt",
      rc == 1 and "not pending" in text and not called)

old = request(command="old command", now=verify.utcnow() - timedelta(hours=1))
rc, text = run([str(old)], ask=lambda p: called.append(p) or PASS)
check("expired request refused without a prompt", rc == 1 and "expired" in text and not called)

# ---- deny
rid = request(command="erase flash:")
rc, text = run(["--deny", str(rid)])
check("deny works", rc == 0 and status(c, rid) == "denied")
check("denied request cannot be used", not verify.verify_approval(rid, "kali-lab", 3, "erase flash:").ok)
rc, text = run(["--deny", str(rid)])
check("deny twice refused", rc == 1)

# ---- unsafe display
rid = request(command="echo hi\x1b[31m red\nreboot")
rc, text = run([str(rid)], ask=lambda p: "")
check("control characters are escaped and flagged",
      "\x1b" not in text and "WARNING" in text and "\\x1b" in text and "\\n" in text)

# ---- lockout through the command
rid0 = request(command="reset counter")
run([str(rid0)], ask=lambda p: PASS)
rid = request(command="lockout test")
for i in range(5):
    rc, text = run([str(rid)], ask=lambda p: "wrong wrong wrong wrong")
check("fifth wrong attempt reports the lock", "Locked for 180 seconds" in text)
rc, text = run([str(rid)], ask=lambda p: PASS)
check("right passphrase refused while locked", rc == 1 and "Locked" in text and status(c, rid) == "pending")
c.close()

# ---- no key yet
c = fresh()
rid = request()
rc, text = run([str(rid)], ask=lambda p: PASS)
check("approving with no key set refused", rc == 1 and "No passphrase is set" in text)
rc, text = run([])
check("no action prints help", rc == 1 and "usage" in text.lower())
c.close()

# ---- the server never reaches approve.py
offenders = []
for path in (ROOT / "trabasist_server").rglob("*.py"):
    tree = ast.parse(path.read_text(encoding="utf-8-sig", errors="ignore"))
    for node in ast.walk(tree):
        names = []
        if isinstance(node, ast.Import):
            names = [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            names = [node.module or ""] + [a.name for a in node.names]
        if any(n == "approve" or n.startswith("approve.") or "approval_signer" in n for n in names):
            if path.name != "approval_signer.py":
                offenders.append(str(path))
check("nothing in trabasist_server imports approve or the signer", not offenders)
server_src = (ROOT / "trabasist_server" / "server.py").read_text(encoding="utf-8-sig")
check("server.py defines no approve tool", "def approve" not in server_src)

print("\n%d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
