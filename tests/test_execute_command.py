"""Phase 3 step 2: execute_device_command, with a fake SSH layer and the real gates."""
import os
import sys
import tempfile
import types
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import approve  # noqa: E402
from trabasist_server.tools import backup as _backup  # noqa: E402
_backup.ensure_backup = lambda dev, **kw: _backup.BackupResult(True, "stubbed in this test", None)  # noqa: E402
from trabasist_server import approval_signer as signer  # noqa: E402
from trabasist_server import db  # noqa: E402
from trabasist_server.tools import classifier  # noqa: E402
from trabasist_server.tools import execute_command as ex  # noqa: E402
from trabasist_server.tools import run_device_command as rd  # noqa: E402
from trabasist_server.tools import ssh_conn  # noqa: E402
from trabasist_server.tools.inventory import InventoryError  # noqa: E402

N = 2 ** 10
PASS = "correct horse battery staple"
passed = failed = 0
calls = []
fail_with = [None]


def check(name, ok):
    global passed, failed
    if ok:
        passed += 1
        print("PASS", name)
    else:
        failed += 1
        print("FAIL", name)


d = tempfile.mkdtemp()
os.environ["TRABASIST_DB"] = os.path.join(d, "t.db")
os.environ["TRABASIST_APPROVAL_PIN"] = os.path.join(d, "pin", "approval_key.sha256")
db.init_db()
c = db.get_connection()
signer.setup_key(PASS, conn=c, n=N)


def fake_run_exec(device, creds, command_text, known_hosts=None, timeout=30, sudo=False):
    calls.append((command_text, sudo))
    if fail_with[0] is not None:
        raise fail_with[0]
    return "done"


ssh_conn.run_exec = fake_run_exec
ex.get_credentials = lambda name: types.SimpleNamespace(username="u", password="p")


def set_dev(tag="lab", change_mode=True, platform="linux"):
    dev = types.SimpleNamespace(name="kali-lab", platform=platform, tag=tag,
                                change_mode=change_mode, credentials="KALI")
    rd._find_device = lambda name: dev


def run(command, **kw):
    return ex.execute_device_command("kali-lab", command, **kw)


def approve_it(rid):
    lines = []
    return approve.main([str(rid)], ask=lambda p: PASS, out=lines.append, scrypt_n=N)


def nreq():
    return c.execute("SELECT COUNT(*) FROM approval_requests").fetchone()[0]


# A. lab device, change mode on
set_dev()
t1 = next(iter(classifier._tier1_texts("linux")))
r = run(t1)
check("Tier 1 allowlist text runs with no request", r["status"] == "ok" and calls[-1] == (t1, False))
n0 = nreq()
r = run("systemctl restart nginx")
check("Tier 2 on lab runs, no request, no sudo by default",
      r["status"] == "ok" and r["tier"] == 2 and calls[-1] == ("systemctl restart nginx", False)
      and nreq() == n0 and r["approval_used"] is False)
r = run("systemctl restart nginx", sudo=True)
check("sudo is a flag, the command text is unchanged",
      r["status"] == "ok" and calls[-1] == ("systemctl restart nginx", True)
      and "sudo" not in calls[-1][0])

# B. Tier 3 flow on lab
n = len(calls)
r = run("reboot", sudo=True)
rid = r.get("approval_request_id")
check("Tier 3 without approval_request_id files a request and runs nothing",
      r["status"] == "needs_approval" and rid and r["executed"] is False and len(calls) == n)
r = run("reboot", approval_request_id=rid, sudo=True)
check("unapproved request refused, nothing sent", r["status"] == "refused" and len(calls) == n)
check("owner approves", approve_it(rid) == 0)
r = run("reboot", approval_request_id=rid, sudo=True)
check("approved Tier 3 runs once with sudo",
      r["status"] == "ok" and r["approval_used"] is True and calls[-1] == ("reboot", True)
      and len(calls) == n + 1)
r = run("reboot", approval_request_id=rid, sudo=True)
check("reused approval refused", r["status"] == "refused" and len(calls) == n + 1)

# C. approval bound to the command
rid2 = run("shutdown -h now")["approval_request_id"]
approve_it(rid2)
n = len(calls)
r = run("reboot", approval_request_id=rid2)
check("approval for another command refused", r["status"] == "refused" and len(calls) == n)

# D. chained command is Tier 3
r = run("systemctl restart nginx; reboot")
check("chained command needs approval, not run",
      r["status"] == "needs_approval" and r["tier"] == 3 and len(calls) == n)

# E. newline refused before any request is filed
n0 = nreq()
r = run("systemctl restart nginx\nreboot")
check("newline refused, no request filed", r["status"] == "refused" and nreq() == n0 and len(calls) == n)

# F. change mode off
set_dev("lab", False)
n0 = nreq()
r = run("systemctl restart nginx")
check("change mode off refuses Tier 2, no request", r["status"] == "refused" and nreq() == n0 and len(calls) == n)
r = run(t1)
check("Tier 1 still runs with change mode off", r["status"] == "ok")
n = len(calls)

# G. production device needs approval for Tier 2
set_dev("production", True)
r = run("systemctl restart nginx")
rid3 = r.get("approval_request_id")
check("Tier 2 on production waits for approval",
      r["status"] == "needs_approval" and rid3 and len(calls) == n)
approve_it(rid3)
r = run("systemctl restart nginx", approval_request_id=rid3)
check("approved production change runs once", r["status"] == "ok" and len(calls) == n + 1)
r = run("systemctl restart nginx", approval_request_id=rid3)
check("production approval cannot be reused", r["status"] == "refused" and len(calls) == n + 1)
n = len(calls)

# H. other platforms
set_dev("lab", True, "cisco")
n0 = nreq()
r = run("show version")
check("unsupported platform refused, nothing filed or sent", r["status"] == "refused" and nreq() == n0 and len(calls) == n)

# I. bad inputs
set_dev()
for label, kw in (("sudo as text", dict(command="uptime", sudo="yes")),
                  ("approval_request_id as text", dict(command="uptime", approval_request_id="5")),
                  ("approval_request_id as bool", dict(command="uptime", approval_request_id=True)),
                  ("command not text", dict(command=None)),
                  ("empty command", dict(command=""))):
    r = run(**kw)
    check(f"{label} refused", r["status"] == "refused" and len(calls) == n)

# J. unknown device
def _missing(name):
    raise InventoryError("device not in inventory: 'x'")


rd._find_device = _missing
r = run("uptime")
check("unknown device refused", r["status"] == "refused" and len(calls) == n)

# K. connection failure after approval consumes the approval
set_dev()
rid4 = run("reboot")["approval_request_id"]
approve_it(rid4)
fail_with[0] = ssh_conn.DeviceConnectionError("connection timed out or host unreachable")
r = run("reboot", approval_request_id=rid4)
check("connection failure reported, approval consumed",
      r["status"] == "failed" and r["approval_used"] is True and "new request" in r["reason"])
fail_with[0] = None
n = len(calls)
r = run("reboot", approval_request_id=rid4)
check("retry with the spent approval refused", r["status"] == "refused" and len(calls) == n)

# M. sudo is part of what is approved
set_dev()
ridp = run("touch /tmp/a")["approval_request_id"]
approve_it(ridp)
n = len(calls)
r = run("touch /tmp/a", approval_request_id=ridp, sudo=True)
check("approval for a plain command cannot be used with sudo", r["status"] == "refused" and len(calls) == n)
ridq = run("touch /tmp/b", sudo=True)["approval_request_id"]
approve_it(ridq)
r = run("touch /tmp/b", approval_request_id=ridq)
check("approval for a sudo command cannot be used without sudo", r["status"] == "refused" and len(calls) == n)
r = run("touch /tmp/b", approval_request_id=ridq, sudo=True)
check("sudo approval runs with sudo", r["status"] == "ok" and calls[-1] == ("touch /tmp/b", True))
r = run("touch /tmp/b", approval_request_id=ridq, sudo=True)
check("sudo approval cannot be reused", r["status"] == "refused")

# W. Windows devices
set_dev("lab", True, "windows")
n = len(calls)
n0 = nreq()
r = run("ipconfig /all")
check("Windows Tier 1 runs with no request",
      r["status"] == "ok" and r["tier"] == 1 and calls[-1] == ("ipconfig /all", False) and nreq() == n0)
r = run("Restart-Service -Name Spooler")
check("Windows Tier 2 on lab runs, no request, no sudo",
      r["status"] == "ok" and r["tier"] == 2 and calls[-1] == ("Restart-Service -Name Spooler", False)
      and nreq() == n0 and r["approval_used"] is False)
n = len(calls)
r = run("Restart-Service -Name Spooler", sudo=True)
check("sudo refused on Windows, nothing filed or sent",
      r["status"] == "refused" and nreq() == n0 and len(calls) == n)
for label, text in (("double quote", 'Write-Output "x"'), ("percent sign", "Write-Output %PATH%"),
                    ("trailing backslash", "Get-ChildItem C:\\")):
    r = run(text)
    check(f"Windows {label} refused before any request is filed",
          r["status"] == "refused" and nreq() == n0 and len(calls) == n)
r = run("Restart-Computer")
ridw = r.get("approval_request_id")
check("Windows Tier 3 waits for approval", r["status"] == "needs_approval" and ridw and len(calls) == n)
approve_it(ridw)
r = run("Restart-Computer", approval_request_id=ridw)
check("approved Windows Tier 3 runs once, no sudo",
      r["status"] == "ok" and r["approval_used"] is True and calls[-1] == ("Restart-Computer", False)
      and len(calls) == n + 1)
r = run("Restart-Computer", approval_request_id=ridw)
check("Windows approval cannot be reused", r["status"] == "refused" and len(calls) == n + 1)
n = len(calls)
set_dev("production", True, "windows")
r = run("Stop-Service -Name Spooler")
check("Windows Tier 2 on production waits for approval",
      r["status"] == "needs_approval" and len(calls) == n)
set_dev("lab", False, "windows")
n0 = nreq()
r = run("Stop-Service -Name Spooler")
check("Windows change mode off refuses Tier 2, no request",
      r["status"] == "refused" and nreq() == n0 and len(calls) == n)
r = run("ipconfig /all")
check("Windows Tier 1 still runs with change mode off", r["status"] == "ok")

# N. an approved run is labelled approved in the audit
dec = [x[0] for x in c.execute(
    "SELECT decision FROM audit_log WHERE tool = 'execute_device_command' "
    "AND result_summary LIKE ?", ("RUNNING%approval request " + str(rid),))]
check("approved run is labelled approved in the audit", dec == ["approved"])

# L. audit trail
rows = [x[0] for x in c.execute(
    "SELECT result_summary FROM audit_log WHERE tool = 'execute_device_command'")]
check("intent rows written before sending", any(s.startswith("RUNNING") for s in rows))
check("approval id recorded in the audit", any(f"approval request {rid}" in s for s in rows))
check("refusals audited", any(s.startswith("REFUSED") for s in rows))

print(f"{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
