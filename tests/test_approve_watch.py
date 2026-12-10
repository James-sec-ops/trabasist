"""Phase 7: approve.py --watch."""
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
WRONG = "wrong wrong wrong wrong"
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
    conn = db.get_connection()
    lines = []
    seq = iter([PASS, PASS])
    approve.main(["--set-passphrase"], ask=lambda p: next(seq), out=lines.append, scrypt_n=N)
    return conn


def request(device="kali-lab", tier=3, command="reboot", **kw):
    return ar.create_request(device, tier, command, **kw)["approval_request_id"]


def status(c, rid):
    return c.execute("SELECT status FROM approval_requests WHERE id = ?", (rid,)).fetchone()[0]


def watch(choices, passes, max_polls=1, sleep=None, argv=None):
    lines, prompts = [], []
    cs, ps = iter(choices), iter(passes)

    def choose(prompt):
        prompts.append(prompt)
        return next(cs)

    try:
        rc = approve.main(argv or ["--watch"], ask=lambda p: next(ps), out=lines.append,
                          scrypt_n=N, choose=choose, sleep=sleep or (lambda s: None),
                          max_polls=max_polls)
    except StopIteration:
        rc = "UNEXPECTED prompt"
    return rc, "\n".join(lines), prompts


c = fresh()

rid = request()
rc, text, prompts = watch(["a"], [PASS])
check("approve in watch mode", rc == 0 and status(c, rid) == "approved")
check("review shown before the choice", "kali-lab" in text and "Command: reboot" in text)
check("passphrase never printed", PASS not in text)
check("approval verifies once", verify.verify_approval(rid, "kali-lab", 3, "reboot").ok)

rid = request(command="skip me")
rc, text, prompts = watch([""], [])
check("Enter skips and leaves it pending", rc == 0 and status(c, rid) == "pending" and "Skipped" in text)
rc, text, prompts = watch(["s"], [])
check("skip with s also leaves it pending", status(c, rid) == "pending")

rid2 = request(command="deny me")
rc, text, prompts = watch(["s", "d"], [])
check("deny in watch mode", status(c, rid2) == "denied" and status(c, rid) == "pending")

rc, text, prompts = watch(["a", "a"], [WRONG, PASS])
check("wrong passphrase then right one", rc == 0 and status(c, rid) == "approved" and "Not approved" in text)

rid = request(command="back out")
rc, text, prompts = watch(["a", "s"], [""])
check("empty passphrase goes back to the choice", status(c, rid) == "pending" and len(prompts) == 2)
rc, text, prompts = watch(["x", "s"], [])
check("unknown answer asks again", "Type a, d or s" in text and len(prompts) == 2)
rc, text, prompts = watch(["s"], [], max_polls=3)
check("a shown request is not shown again", len(prompts) == 1)

for r in c.execute("SELECT id FROM approval_requests WHERE status = 'pending'").fetchall():
    c.execute("UPDATE approval_requests SET status = 'denied' WHERE id = ?", (r[0],))
c.commit()

created = []
def sleeper(sec):
    if not created:
        created.append(request(command="arrives later"))
rc, text, prompts = watch(["a"], [PASS], max_polls=2, sleep=sleeper)
check("a request that arrives while watching is offered", created and status(c, created[0]) == "approved")

request(command="too old", now=verify.utcnow() - timedelta(hours=1))
rc, text, prompts = watch([], [])
check("an expired request is not offered", rc == 0 and prompts == [])

a = request(command="first one")
b = request(command="second one")
rc, text, prompts = watch(["s", "s"], [])
check("oldest request first", len(prompts) == 2 and text.index("first one") < text.index("second one"))

c.execute("UPDATE approval_requests SET status = 'denied' WHERE status = 'pending'")
c.commit()
rc, text, prompts = watch([], [], max_polls=1)
check("nothing pending offers nothing", prompts == [] and "Watching" in text)

request(command="ctrl c test")

def boom(prompt):
    raise KeyboardInterrupt

lines = []
rc = approve.main(["--watch"], ask=lambda p: PASS, out=lines.append, scrypt_n=N, choose=boom,
                  sleep=lambda s: None, max_polls=1)
check("Ctrl+C stops watching cleanly", rc == 0 and "Stopped watching" in "\n".join(lines))

rc, text, prompts = watch([], [], argv=["--watch", "--list"])
check("--watch with another action refused", rc == 1 and "usage" in text.lower())
c.close()

c = fresh()
rid = request(command="lockout test")
rc, text, prompts = watch(["a"] * 5 + ["s"], [WRONG] * 5)
check("lockout still applies in watch mode", "Locked for 180 seconds" in text and status(c, rid) == "pending")
c.close()

print("\n%d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
