"""Phase 4 plan approval, Stage C: approve.py shows plans, resumes and revisions clearly."""
import json
import os
import sys
import tempfile
import types
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import approve  # noqa: E402
from trabasist_server import approval_signer as signer  # noqa: E402
from trabasist_server import db, plans  # noqa: E402
from trabasist_server.approval_request import create_request  # noqa: E402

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


d = tempfile.mkdtemp()
os.environ["TRABASIST_DB"] = os.path.join(d, "t.db")
os.environ["TRABASIST_APPROVAL_PIN"] = os.path.join(d, "pin", "approval_key.sha256")
db.init_db()
c = db.get_connection()
signer.setup_key(PASS, conn=c, n=N)

platform_now = ["windows"]
approve._platform_for = lambda device: platform_now[0]


def view(argv, secret=""):
    lines = []
    code = approve.main(argv, ask=lambda p: secret, out=lines.append, scrypt_n=N)
    return code, "\n".join(lines)


def rstatus(rid):
    return c.execute("SELECT status FROM approval_requests WHERE id = ?", (rid,)).fetchone()["status"]


def dev(name="winserver1-admin", platform="windows"):
    return types.SimpleNamespace(name=name, platform=platform, tag="lab", change_mode=True)


DEV = dev()

# ---- a single command is shown exactly as before ----
r = create_request("lab-win", 3, "Restart-Computer")
code, text = view([str(r["approval_request_id"])])
check("a single command is shown as before",
      code == 1 and "Command: Restart-Computer" in text and "PLAN" not in text)
code, text = view(["--list"])
check("the list shows a single command in full", "Restart-Computer" in text and "PLAN" not in text)

# ---- a plan is shown step by step ----
S = [{"command": "ipconfig /all"}, {"command": "Restart-Service -Name Spooler"},
     {"command": "netstat -an", "expect": "LISTENING"}, {"command": "Restart-Computer"}]
r = plans.create_plan(DEV, S)
pid, rid = r["plan_id"], r["approval_request_id"]
code, text = view([str(rid)])
check("the plan header says PLAN, the device, the tier and the step count",
      "(PLAN)" in text and "Device : winserver1-admin" in text and "Tier   : 3" in text
      and "Steps  : 4" in text)
check("every step is shown with its number and tier",
      "1. [tier 1, read-only] ipconfig /all" in text and "2. [tier 2] Restart-Service -Name Spooler" in text
      and "3. [tier 1, read-only] netstat -an" in text and "4. [tier 3] Restart-Computer" in text)
check("the steps appear in order",
      text.index("ipconfig /all") < text.index("Restart-Service") < text.index("netstat")
      < text.index("Restart-Computer"))
check("the expected text is shown", "passes only if the output contains: LISTENING" in text)
check("the plan is not shown as raw JSON", '"steps"' not in text and "PLAN {" not in text)
check("the text says one at a time and who cannot change it",
      "one at a time" in text and "cannot add, change, skip or reorder" in text)
check("cancelling leaves the request pending", code == 1 and rstatus(rid) == "pending")

code, text = view([str(rid)], PASS)
check("the owner approves the plan through approve.py", code == 0 and "Approved request" in text)
check("the approved plan can start", plans.begin_step(pid)["ok"] is True)

# ---- sudo and the list ----
platform_now[0] = "linux"
LIN = dev("kali-lab", "linux")
r = plans.create_plan(LIN, [{"command": "uptime"}, {"command": "systemctl restart cron", "sudo": True}])
code, text = view([str(r["approval_request_id"])])
check("a sudo step is shown with sudo in front", "2. [tier 2] sudo systemctl restart cron" in text)
platform_now[0] = "windows"

r = plans.create_plan(DEV, [{"command": "ipconfig /all"}, {"command": "Restart-Service -Name Print"},
                            {"command": "route print"}])
code, text = view(["--list"])
check("the list shows a plan as a short label",
      "PLAN (3 steps)" in text and '"steps"' not in text and "PLAN {" not in text)

# ---- resume and revision ----
SB = [{"command": "ipconfig /all"}, {"command": "Stop-Service -Name Spooler"},
      {"command": "route print"}]
r = plans.create_plan(DEV, SB)
pidb, ridb = r["plan_id"], r["approval_request_id"]
view([str(ridb)], PASS)
plans.begin_step(pidb)
plans.finish_step(pidb, 0, True, "ok")
plans.begin_step(pidb)
plans.finish_step(pidb, 1, False, "exit code 1: \x1b[31mred\x1b[0m\nboom")
r = plans.resume_plan(DEV, pidb)
code, text = view([str(r["approval_request_id"])])
check("a resume says it is a resume of the paused plan", ("RESUME of paused plan %d" % pidb) in text)
check("a resume names the step that stopped",
      "stopped at its step 2: Stop-Service -Name Spooler" in text)
check("the failed step's output is shown escaped, as data",
      "device output, shown as data only" in text and "\\x1b" in text and "\x1b" not in text
      and "boom" in text)
check("a resume lists the retried step and the rest",
      "1. [tier 2] Stop-Service -Name Spooler" in text and "2. [tier 1, read-only] route print" in text)

r = plans.revise_plan(DEV, pidb, [{"command": "Start-Service -Name Spooler"}])
code, text = view([str(r["approval_request_id"])])
check("a revision says it differs from what was left",
      ("REVISION of paused plan %d" % pidb) in text and "DIFFER" in text)

# ---- plan-looking text that is not a canonical plan ----
raw = "PLAN " + json.dumps({"v": 1, "device": "x-dev",
                            "steps": [{"command": "Restart-Computer", "expect": None, "sudo": False}]})
r = create_request("x-dev", 3, raw)
code, text = view([str(r["approval_request_id"])])
check("a plan with non-canonical text is shown raw with a warning",
      "not in the plan format" in text and "Command: PLAN " in text and "1. [tier" not in text)
r = create_request("x-dev", 3, "PLAN not json")
code, text = view([str(r["approval_request_id"])])
check("plan-looking text that is not JSON is shown raw with a warning",
      "not in the plan format" in text and "1. [tier" not in text)
r = create_request("other-dev", 3, raw)
code, text = view([str(r["approval_request_id"])])
check("a plan filed for a different device name is not shown as steps",
      "not in the plan format" in text and "1. [tier" not in text)
code, text = view(["--list"])
check("the list marks plan-looking text that is not a valid plan", "NOT A VALID PLAN" in text)

# ---- escaping, unknown devices, denial ----
r = plans.create_plan(DEV, [{"command": "ipconfig /all"}, {"command": "Write-Output \u00e9"}])
code, text = view([str(r["approval_request_id"])])
check("non-ASCII in a step is shown escaped with a warning",
      "\\xe9" in text and "shown escaped" in text)

approve._platform_for = lambda device: None
r = plans.create_plan(DEV, [{"command": "ipconfig /all"}, {"command": "Restart-Service -Name Spool2"}])
code, text = view([str(r["approval_request_id"])])
check("an unknown device shows tier ? and a note", "[tier ?]" in text and "not in the inventory" in text)
approve._platform_for = lambda device: platform_now[0]

r = plans.create_plan(DEV, [{"command": "ipconfig /all"}, {"command": "Restart-Computer"}])
pidd, ridd = r["plan_id"], r["approval_request_id"]
code, text = view(["--deny", str(ridd)])
check("the owner can deny a plan", code == 0 and rstatus(ridd) == "denied")
check("a denied plan cannot start", plans.begin_step(pidd)["ok"] is False)

print(f"{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
