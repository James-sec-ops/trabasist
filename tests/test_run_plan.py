"""Phase 4 plan approval, Stage B: propose_plan and run_plan_step, with a fake SSH layer."""
import ast
import inspect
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
from trabasist_server import db, plans  # noqa: E402
from trabasist_server.tools import run_device_command as rd  # noqa: E402
from trabasist_server.tools import run_plan as rp  # noqa: E402
from trabasist_server.tools import ssh_conn  # noqa: E402
from trabasist_server.tools.classifier import Classification  # noqa: E402
from trabasist_server.tools.inventory import InventoryError  # noqa: E402

N = 2 ** 10
PASS = "correct horse battery staple"
passed = failed = 0
calls = []
script = {}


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
import trabasist_server.server as server  # noqa: E402


def fake_run_exec(device, creds, command_text, known_hosts=None, timeout=30, sudo=False):
    calls.append((command_text, sudo))
    r = script.get(command_text, "ok")
    if isinstance(r, Exception):
        raise r
    return r


ssh_conn.run_exec = fake_run_exec
rp.get_credentials = lambda name: types.SimpleNamespace(username="u", password="p")


def set_dev(platform="windows", tag="lab", change_mode=True, name="plan-dev"):
    dev = types.SimpleNamespace(name=name, platform=platform, tag=tag,
                                change_mode=change_mode, credentials="PLANDEV")
    rd._find_device = lambda n: dev
    return dev


def approve_it(rid):
    return approve.main([str(rid)], ask=lambda p: PASS, out=lambda line: None, scrypt_n=N)


def nreq():
    return c.execute("SELECT COUNT(*) FROM approval_requests").fetchone()[0]


def propose(steps, **kw):
    return rp.propose_plan("plan-dev", steps, **kw)


def step(pid, **kw):
    return rp.run_plan_step(pid, **kw)


def pstatus(pid):
    return plans.plan_status(pid)["plan_status"]


set_dev()
READ = {"command": "ipconfig /all"}
CHG = {"command": "Restart-Service -Name Spooler"}
CHK = {"command": "netstat -an", "expect": "LISTENING"}
script["netstat -an"] = "TCP 0.0.0.0:22 LISTENING"

# ---- a plan that runs to the end ----
r = propose([READ, CHG, CHK])
pid, rid = r["plan_id"], r["approval_request_id"]
check("propose_plan files the plan and runs nothing",
      r["status"] == "filed" and r["executed"] is False and not calls)
check("the note tells the person how to approve",
      ("approve.py %d" % rid) in r["note"] and "cannot approve" in r["note"])
r = step(pid)
check("an unapproved plan waits for the owner",
      r["status"] == "needs_approval" and r["approval_request_id"] == rid and not calls)
check("the owner approves the plan", approve_it(rid) == 0)
r = step(pid)
check("step 1 runs",
      r["status"] == "ok" and r["passed"] is True and r["step_number"] == 1
      and r["total_steps"] == 3 and calls == [("ipconfig /all", False)])
check("the plan is running", pstatus(pid) == "running")
r = step(pid)
check("step 2 (Tier 2 on a lab device) runs",
      r["status"] == "ok" and r["tier"] == 2 and calls[-1] == ("Restart-Service -Name Spooler", False))
r = step(pid)
check("step 3 passes on its expected text and finishes the plan",
      r["status"] == "ok" and r["passed"] is True and pstatus(pid) == "done" and "finished" in r["note"])
n = len(calls)
r = step(pid)
check("a finished plan runs nothing more", r["status"] == "done" and len(calls) == n)

# ---- a failing step pauses the plan; resume needs a new approval ----
FAIL = {"command": "Stop-Service -Name Spooler"}
script[FAIL["command"]] = "x\n[exit code 1: boom]"
r = propose([READ, FAIL, {"command": "route print"}])
pid2, rid2 = r["plan_id"], r["approval_request_id"]
approve_it(rid2)
step(pid2)
n = len(calls)
r = step(pid2)
check("a failing step reports step_failed and pauses the plan",
      r["status"] == "step_failed" and r["passed"] is False and "exit code" in r["why"]
      and "boom" in r["output"] and pstatus(pid2) == "paused")
check("nothing after the failing step is sent", len(calls) == n + 1)
r = step(pid2)
check("a paused plan files a resume request and runs nothing",
      r["status"] == "paused" and r["resume_plan_id"] and r["approval_request_id"] != rid2
      and len(calls) == n + 1)
rpid, rrid = r["resume_plan_id"], r["approval_request_id"]
check("the resume plan starts at the failed step",
      [s["command"] for s in r["resume_steps"]] == [FAIL["command"], "route print"])
r = step(pid2)
check("asking again does not file a second resume plan", r["resume_plan_id"] == rpid)
r = step(rpid)
check("an unapproved resume waits for the owner",
      r["status"] == "needs_approval" and r["approval_request_id"] == rrid)
approve_it(rrid)
script[FAIL["command"]] = "stopped"
r = step(rpid)
check("an approved resume retries the failed step",
      r["status"] == "ok" and calls[-1] == (FAIL["command"], False))
r = step(rpid)
check("the resume plan finishes", r["status"] == "ok" and pstatus(rpid) == "done")

# ---- audit labels for approved steps ----
r = propose([READ, {"command": "Restart-Computer"}])
pidt, ridt = r["plan_id"], r["approval_request_id"]
approve_it(ridt)
step(pidt)
r = step(pidt)
dec = [x[0] for x in c.execute(
    "SELECT decision FROM audit_log WHERE tool = 'run_plan_step' AND command = 'Restart-Computer' "
    "AND result_summary LIKE 'RUNNING%'")]
check("a Tier 3 plan step is labelled approved in the audit", r["status"] == "ok" and dec == ["approved"])
lab = [x[0] for x in c.execute(
    "SELECT decision FROM audit_log WHERE tool = 'run_plan_step' "
    "AND command = 'Restart-Service -Name Spooler' AND result_summary LIKE 'RUNNING%'")]
check("a Tier 2 step the policy allows keeps the allow label", bool(lab) and set(lab) == {"allow"})

# ---- other ways a step can fail ----
script["route print"] = "no table here"
r = propose([CHG, {"command": "route print", "expect": "Active Routes"}])
pid3, rid3 = r["plan_id"], r["approval_request_id"]
approve_it(rid3)
step(pid3)
r = step(pid3)
check("missing expected text fails the step", r["status"] == "step_failed"
      and "expected text" in r["why"] and pstatus(pid3) == "paused")

script["Start-Service -Name Spooler"] = ssh_conn.DeviceConnectionError(
    "connection timed out or host unreachable")
r = propose([{"command": "Start-Service -Name Spooler"}, READ])
pid4, rid4 = r["plan_id"], r["approval_request_id"]
approve_it(rid4)
r = step(pid4)
check("a connection failure pauses the plan and warns it may have partly run",
      r["status"] == "step_failed" and r["executed"] is False and "timed out" in r["why"]
      and "partly run" in r["note"] and pstatus(pid4) == "paused")
del script["Start-Service -Name Spooler"]

r = propose([READ, {"command": "Restart-Service -Name Print"}])
pid5, rid5 = r["plan_id"], r["approval_request_id"]
approve_it(rid5)
step(pid5)
set_dev(change_mode=False)
n = len(calls)
r = step(pid5)
check("a step the policy now refuses is not sent and pauses the plan",
      r["status"] == "step_failed" and r["executed"] is False and len(calls) == n
      and "refuses" in r["why"] and pstatus(pid5) == "paused")
set_dev()

r = propose([READ, {"command": "Restart-Service -Name Print2"}])
pid6, rid6 = r["plan_id"], r["approval_request_id"]
approve_it(rid6)
step(pid6)
real_classify = rp.classify
rp.classify = lambda platform, command, *args: Classification(3, "tier3:test", "forced")
n = len(calls)
r = step(pid6)
rp.classify = real_classify
check("a step classified above the approved tier is not sent",
      r["status"] == "step_failed" and len(calls) == n and "above the approved tier" in r["why"])

# ---- Linux sudo ----
set_dev("linux", name="plan-lin")
r = rp.propose_plan("plan-lin", [{"command": "uptime"},
                                 {"command": "systemctl restart cron", "sudo": True}])
pidl, ridl = r["plan_id"], r["approval_request_id"]
approve_it(ridl)
step(pidl)
step(pidl)
check("a Linux step runs with its sudo flag", calls[-1] == ("systemctl restart cron", True))
set_dev()

# ---- refusals ----
n0 = nreq()
r = propose([READ, {"command": "netstat -an"}])
check("an all-read-only plan is refused", r["status"] == "refused" and nreq() == n0)
set_dev(change_mode=False)
r = propose([READ, CHG])
check("a plan with a step the policy refuses files nothing",
      r["status"] == "refused" and r["step"] == 2 and nreq() == n0)
set_dev()


def _missing(name):
    raise InventoryError("device not in inventory: 'x'")


rd._find_device = _missing
check("an unknown device is refused", propose([READ, CHG])["status"] == "refused")
set_dev()
check("an unknown plan is refused", step(99999)["status"] == "refused")
check("a plan id that is not a number is refused", step("x")["status"] == "refused")

# ---- revise and status ----
r = rp.revise_plan(pid2, [{"command": "Start-Service -Name Spooler"}, {"command": "route print"}])
check("a paused plan can be revised",
      r["status"] == "filed" and r["parent_plan_id"] == pid2 and r["executed"] is False
      and ("approve.py %d" % r["approval_request_id"]) in r["note"])
check("a finished plan cannot be revised", rp.revise_plan(pid, [CHG, READ])["status"] == "refused")
st = rp.get_plan_status(pid2)
check("get_plan_status shows the paused plan", st["plan_status"] == "paused" and st["total"] == 3)

# ---- audit and structure ----
rows = [x[0] for x in c.execute("SELECT result_summary FROM audit_log WHERE tool = 'run_plan_step'")]
check("steps are audited before they run", any(s.startswith("RUNNING: plan") for s in rows))
check("failures are audited", any(s.startswith("FAILED: plan") for s in rows))
check("waits for approval are audited", any(s.startswith("NEEDS_APPROVAL") for s in rows))
names = [x.name for x in ast.walk(ast.parse(Path(rp.__file__).read_text(encoding="utf-8-sig")))
         if isinstance(x, ast.FunctionDef)]
check("no plan tool can approve or sign",
      not [x for x in names if "approve" in x.lower() or "sign" in x.lower()])
check("the plan tools never import the signer",
      "approval_signer" not in Path(rp.__file__).read_text(encoding="utf-8-sig"))

# ---- server registration ----
for name, params in (("propose_plan", ["device", "steps", "case_id"]),
                     ("run_plan_step", ["plan_id", "case_id"]),
                     ("revise_plan", ["plan_id", "steps"]),
                     ("get_plan_status", ["plan_id"])):
    fn = getattr(server, name, None)
    check("server exposes " + name, callable(fn) and list(inspect.signature(fn).parameters) == params)
for phrase in ("propose_plan", "run_plan_step", "revise_plan", "get_plan_status", "plan_id"):
    check("instructions mention " + phrase, phrase in server.INSTRUCTIONS)
real = server._run_plan_step
server._run_plan_step = lambda *a: ("called", a)
try:
    check("run_plan_step delegates with its arguments", server.run_plan_step(5, None) == ("called", (5, None)))
finally:
    server._run_plan_step = real

print(f"{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
