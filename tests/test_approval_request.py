"""Phase 2 step 3: pending approval requests, and check_device_command filing them."""
import os
import sys
import tempfile
import types
from datetime import datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from trabasist_server import approval_request as ar  # noqa: E402
from trabasist_server import approval_verify as verify  # noqa: E402
from trabasist_server import db  # noqa: E402
from trabasist_server.tools import run_device_command as rd  # noqa: E402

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
    db.init_db()
    return db.get_connection()


def count(c, where="1=1"):
    return c.execute("SELECT COUNT(*) FROM approval_requests WHERE " + where).fetchone()[0]


# ---- create_request directly
c = fresh()
r = ar.create_request("kali-lab", 3, "reboot", conn=c, now=NOW)
check("request filed", isinstance(r["approval_request_id"], int))
row = c.execute("SELECT * FROM approval_requests WHERE id = ?", (r["approval_request_id"],)).fetchone()
check("row holds device, tier, exact command and hash",
      (row["device"], row["tier"], row["command"], row["command_sha256"], row["status"])
      == ("kali-lab", 3, "reboot", verify.command_sha256("reboot"), "pending"))
check("expiry is 5 minutes",
      row["expires_at"] == verify.fmt_time(NOW + timedelta(seconds=verify.APPROVAL_TTL_SECONDS)))
check("note says Claude cannot approve", "Claude cannot approve" in r["approval_note"])
r2 = ar.create_request("kali-lab", 3, "reboot", conn=c, now=NOW + timedelta(seconds=30))
check("same request is reused", r2["approval_request_id"] == r["approval_request_id"]
      and count(c) == 1)
r3 = ar.create_request("kali-lab", 3, "reboot -f", conn=c, now=NOW)
check("different command gets its own request", r3["approval_request_id"] != r["approval_request_id"])
r4 = ar.create_request("other", 3, "reboot", conn=c, now=NOW)
check("different device gets its own request", r4["approval_request_id"] not in
      (r["approval_request_id"], r3["approval_request_id"]))
r5 = ar.create_request("kali-lab", 2, "reboot", conn=c, now=NOW)
check("different tier gets its own request", r5["approval_request_id"] is not None
      and count(c) == 4)

before = count(c)
bad = [ar.create_request("", 3, "x", conn=c, now=NOW),
       ar.create_request("d", 1, "x", conn=c, now=NOW),
       ar.create_request("d", True, "x", conn=c, now=NOW),
       ar.create_request("d", 3, None, conn=c, now=NOW),
       ar.create_request("d", 3, "   ", conn=c, now=NOW),
       ar.create_request("d", 3, "x" * (ar.MAX_COMMAND_CHARS + 1), conn=c, now=NOW)]
check("bad input files nothing", all(b["approval_request_id"] is None for b in bad)
      and count(c) == before)

late = NOW + timedelta(seconds=400)
r6 = ar.create_request("kali-lab", 3, "reboot", conn=c, now=late)
check("expired request replaced by a new one", r6["approval_request_id"] != r["approval_request_id"])
check("old request marked expired",
      c.execute("SELECT status FROM approval_requests WHERE id = ?",
                (r["approval_request_id"],)).fetchone()[0] == "expired")
c.close()

c = fresh()
ids = [ar.create_request("d", 3, "cmd %d" % i, conn=c, now=NOW)["approval_request_id"]
       for i in range(ar.MAX_PENDING)]
over = ar.create_request("d", 3, "one too many", conn=c, now=NOW)
check("pending requests capped", all(ids) and over["approval_request_id"] is None
      and count(c, "status = 'pending'") == ar.MAX_PENDING)
check("existing request still reusable at the cap",
      ar.create_request("d", 3, "cmd 0", conn=c, now=NOW)["approval_request_id"] == ids[0])
check("audit row written for new requests",
      c.execute("SELECT COUNT(*) FROM audit_log WHERE tool = 'approval' "
                "AND decision = 'approval-requested'").fetchone()[0] == ar.MAX_PENDING)
c.close()

# ---- through check_device_command
c = fresh()


def device(tag, change_mode, platform="linux"):
    return types.SimpleNamespace(name="kali-lab", platform=platform, tag=tag, change_mode=change_mode)


def run(dev, command):
    rd._find_device = lambda name: dev
    return rd.check_device_command("kali-lab", command)


res = run(device("lab", True), "reboot")
check("tier 3 on lab files a request", res["decision"] == "needs_approval"
      and isinstance(res.get("approval_request_id"), int) and res["executed"] is False)
check("response carries expiry and note", bool(res.get("approval_expires_at"))
      and "approve.py" in res.get("approval_note", ""))
stored = c.execute("SELECT command, tier FROM approval_requests WHERE id = ?",
                   (res["approval_request_id"],)).fetchone()
check("stored command is exactly what was asked", stored["command"] == "reboot" and stored["tier"] == 3)

n = count(c)
res = run(device("lab", True), "systemctl restart nginx")
check("tier 2 on lab is allowed with no request",
      res["decision"] == "allow" and "approval_request_id" not in res and count(c) == n)

res = run(device("production", True), "systemctl restart nginx")
check("tier 2 on production files a tier 2 request", res["decision"] == "needs_approval"
      and c.execute("SELECT tier FROM approval_requests WHERE id = ?",
                    (res["approval_request_id"],)).fetchone()[0] == 2)

n = count(c)
res = run(device("production", False), "reboot")
check("change mode off is refused with no request",
      res["decision"] == "refused" and "approval_request_id" not in res and count(c) == n)

res = run(device("lab", True), "ls; reboot")
check("chained command files a tier 3 request", res["decision"] == "needs_approval"
      and res["tier"] == 3)
again = run(device("lab", True), "ls; reboot")
check("asking again reuses the request",
      again["approval_request_id"] == res["approval_request_id"])
c.close()

print("\n%d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
