"""Secret guard at run time: a step that sets a secret is never sent, even in an approved plan."""
import sys
from pathlib import Path
from types import SimpleNamespace

from trabasist_server.tools import run_plan as rp

ROOT = Path(__file__).resolve().parent.parent
passed = 0
failed = 0


def check(name, cond):
    global passed, failed
    if cond:
        passed += 1
    else:
        failed += 1
        print("FAIL:", name)


audited = []
finished = []
sent = []


def fake_audit(tool, device, command, summary, **meta):
    audited.append((tool, device, command, summary))
    return 11


def fake_finish(plan_id, index, passed_, summary):
    finished.append((plan_id, index, passed_, summary))
    return {"ok": True, "plan_status": "paused", "completed": index}


def must_not_send(*a, **k):
    sent.append(a)
    raise AssertionError("a secret step was sent")


rp.write_audit = fake_audit
rp.plans.finish_step = fake_finish
rp.ssh_conn.run_exec = must_not_send

dev = SimpleNamespace(name="r1", platform="mikrotik", tag="lab", change_mode=True,
                      address="10.0.0.1", mgmt_interface=None, credentials="R1")
for cmd in ("/user add name=a password=abc123 group=full",
            "/ip ipsec identity add peer=p secret=abc123"):
    audited.clear()
    finished.clear()
    begin = {"ok": True, "plan_id": 5, "device": "r1", "index": 1, "total": 3,
             "step": {"command": cmd, "expect": None, "sudo": False},
             "request_id": 9, "tier": 2, "case_id": None}
    res = rp._run_claimed(dev, begin, None)
    check("step fails: " + cmd, res["status"] == "step_failed" and res["passed"] is False)
    check("not executed: " + cmd, res["executed"] is False and not sent)
    check("no value in the result: " + cmd, "abc123" not in str(res))
    check("no value in the audit: " + cmd, "abc123" not in str(audited))
    check("no value in the stored result: " + cmd, "abc123" not in str(finished))
    check("command shown as withheld: " + cmd, "withheld by secret-guard rule" in res["command"])
    check("plan result recorded as failed once: " + cmd,
          len(finished) == 1 and finished[0][:3] == (5, 1, False))
    check("one audit row: " + cmd, len(audited) == 1 and audited[0][0] == "run_plan_step")

src = ROOT.joinpath("trabasist_server", "tools", "run_plan.py").read_text(encoding="utf-8-sig")
check("run_plan calls find_secret before classify",
      0 < src.find("secret_guard.find_secret(") < src.find("cls = classify("))

print("%d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
