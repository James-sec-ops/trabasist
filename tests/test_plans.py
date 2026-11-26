"""Phase 4 plan approval, Stage A: filing, validation and step state. Real gates, temp database."""
import os
import sqlite3
import sys
import tempfile
import types
from datetime import timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import approve  # noqa: E402
from trabasist_server import approval_signer as signer  # noqa: E402
from trabasist_server import db  # noqa: E402
from trabasist_server import plans  # noqa: E402
from trabasist_server.approval_verify import command_sha256, parse_time, utcnow  # noqa: E402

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


def dev(name, platform="windows", tag="lab", change_mode=True):
    return types.SimpleNamespace(name=name, platform=platform, tag=tag, change_mode=change_mode)


DEV = dev("winserver1-admin")
LIN = dev("kali-lab", "linux")
PROD = dev("prod-win", tag="production")
OFF = dev("off-win", change_mode=False)
CISCO = dev("c1", "cisco")


def nreq():
    return c.execute("SELECT COUNT(*) FROM approval_requests").fetchone()[0]


def nplans():
    return c.execute("SELECT COUNT(*) FROM plans").fetchone()[0]


def prow(pid):
    return c.execute("SELECT * FROM plans WHERE id = ?", (pid,)).fetchone()


def used(rid):
    return c.execute("SELECT used_at FROM approvals WHERE request_id = ?", (rid,)).fetchone()["used_at"]


def rstatus(rid):
    return c.execute("SELECT status FROM approval_requests WHERE id = ?", (rid,)).fetchone()["status"]


def approve_it(rid):
    return approve.main([str(rid)], ask=lambda p: PASS, out=lambda line: None, scrypt_n=N)


def mk(steps, device=DEV, **kw):
    return plans.create_plan(device, steps, **kw)


READ = {"command": "ipconfig /all"}
CHG = {"command": "Restart-Service -Name Spooler"}

# ---- filing ----
S1 = [READ, CHG, {"command": "netstat -an", "expect": "LISTENING"}]
r = mk(S1)
check("a valid plan is filed", r["status"] == "filed" and r["tier"] == 2
      and r["plan_id"] and r["approval_request_id"])
pid1, rid1 = r["plan_id"], r["approval_request_id"]
left = (parse_time(r["approval_expires_at"]) - utcnow()).total_seconds()
check("the plan request lives 30 minutes", 1700 < left <= 1800)
check("steps are reported with tier and policy",
      [s["tier"] for s in r["steps"]] == [1, 2, 1]
      and [s["policy"] for s in r["steps"]] == ["allow"] * 3)
row = c.execute("SELECT * FROM approval_requests WHERE id = ?", (rid1,)).fetchone()
check("the request holds the canonical plan text",
      row["command"].startswith("PLAN {") and row["tier"] == 2 and row["device"] == DEV.name)
check("the plan row matches the request hash",
      prow(pid1)["plan_sha256"] == row["command_sha256"] == command_sha256(row["command"]))

n0, p0 = nreq(), nplans()
r2 = mk([{"expect": None, "sudo": False, "command": "ipconfig /all"},
         {"expect": None, "sudo": False, "command": "Restart-Service -Name Spooler"},
         {"command": "netstat -an", "expect": "LISTENING", "sudo": False}])
check("the same plan filed again is the same plan",
      r2["plan_id"] == pid1 and r2["reused"] is True and nreq() == n0 and nplans() == p0)

r = mk(S1 + [{"command": "Restart-Computer"}])
check("a Tier 3 step makes a Tier 3 plan",
      r["status"] == "filed" and r["tier"] == 3 and r["steps"][3]["policy"] == "needs_approval")
r = mk([CHG, READ], PROD)
check("a Tier 2 step on production needs approval",
      r["status"] == "filed" and r["steps"][0]["policy"] == "needs_approval")
r = mk([{"command": "systemctl restart cron", "sudo": True}, {"command": "uptime"}], LIN)
txt = c.execute("SELECT command FROM approval_requests WHERE id = ?",
                (r["approval_request_id"],)).fetchone()["command"]
check("a Linux plan carries the sudo flag in the signed text",
      r["status"] == "filed" and '"sudo":true' in txt)


def refused(steps, device=DEV, step=None):
    n0, p0 = nreq(), nplans()
    res = plans.create_plan(device, steps)
    ok = res["status"] == "refused" and nreq() == n0 and nplans() == p0
    if step is not None:
        ok = ok and res["step"] == step
    return ok


for label, steps, step in (
        ("empty list", [], None),
        ("not a list", "ipconfig", None),
        ("too many steps", [CHG] * 26, None),
        ("step not an object", [READ, "ipconfig"], 2),
        ("unknown key", [READ, dict(CHG, x=1)], 2),
        ("missing command", [READ, {}], 2),
        ("empty command", [READ, {"command": ""}], 2),
        ("command not text", [READ, {"command": 5}], 2),
        ("newline in command", [READ, {"command": "ipconfig\nwhoami"}], 2),
        ("command too long", [READ, {"command": "a" * 2001}], 2),
        ("sudo not a bool", [READ, dict(CHG, sudo="yes")], 2),
        ("sudo on Windows", [READ, dict(CHG, sudo=True)], 2),
        ("double quote on Windows", [READ, {"command": 'Write-Output "x"'}], 2),
        ("expect not text", [READ, dict(CHG, expect=5)], 2),
        ("empty expect", [READ, dict(CHG, expect="")], 2),
        ("expect too long", [READ, dict(CHG, expect="x" * 201)], 2),
        ("expect with a newline", [READ, dict(CHG, expect="a\nb")], 2),
        ("only read-only steps", [READ, {"command": "netstat -an"}], None)):
    check("refused: " + label, refused(steps, step=step))
check("refused: change step with change mode off, nothing filed", refused([READ, CHG], OFF, 2))
check("refused: Tier 3 step with change mode off", refused([READ, {"command": "Restart-Computer"}], OFF, 2))
check("refused: a platform with no plan support", refused([READ, CHG], CISCO))

# ---- a plan that runs to the end ----
S2 = [{"command": "route print"}, {"command": "Start-Service -Name Spooler"}, {"command": "netstat -an"}]
r = mk(S2)
pid2, rid2 = r["plan_id"], r["approval_request_id"]
b = plans.begin_step(pid2)
check("an unapproved plan cannot start",
      b["ok"] is False and b["code"] == "approval:no-approval"
      and (prow(pid2)["inflight"], prow(pid2)["status"]) == (0, "new"))
check("the owner approves the plan", approve_it(rid2) == 0)
b = plans.begin_step(pid2)
check("the first step is claimed",
      b["ok"] and b["index"] == 0 and b["total"] == 3 and b["step"]["command"] == "route print")
check("a second claim while a step runs is refused", plans.begin_step(pid2)["code"] == "plan:step-in-flight")
f = plans.finish_step(pid2, 0, True, "ok")
check("a pass advances the plan", f["ok"] and f["plan_status"] == "running" and f["completed"] == 1)
check("the approval is still unused mid-plan", used(rid2) is None and rstatus(rid2) == "approved")
check("a step cannot be reported twice", plans.finish_step(pid2, 0, True, "again")["ok"] is False)
b = plans.begin_step(pid2)
check("the next step is claimed", b["ok"] and b["index"] == 1)
check("a wrong step number is refused", plans.finish_step(pid2, 2, True, "x")["ok"] is False)
check("step 2 passes", plans.finish_step(pid2, 1, True, "ok")["ok"])
b = plans.begin_step(pid2)
f = plans.finish_step(pid2, 2, True, "ok")
check("the last pass completes the plan", b["index"] == 2 and f["plan_status"] == "done" and f["completed"] == 3)
check("a finished plan has used its approval", used(rid2) is not None and rstatus(rid2) == "used")
check("a finished plan cannot run again", plans.begin_step(pid2)["code"] == "plan:done")

# ---- a plan that fails: pause, then resume or revise ----
S3 = [{"command": "netstat -an"}, {"command": "Stop-Service -Name Spooler"}, {"command": "route print"}]
r = mk(S3)
pid3, rid3 = r["plan_id"], r["approval_request_id"]
approve_it(rid3)
plans.begin_step(pid3)
plans.finish_step(pid3, 0, True, "ok")
b = plans.begin_step(pid3)
f = plans.finish_step(pid3, 1, False, "exit code 1: boom")
check("a failed step pauses the plan", b["index"] == 1 and f["plan_status"] == "paused" and f["completed"] == 1)
check("a paused plan has used its approval", used(rid3) is not None and rstatus(rid3) == "used")
check("a paused plan cannot run on", plans.begin_step(pid3)["code"] == "plan:paused")
st = plans.plan_status(pid3)
check("status shows done, failed and pending steps",
      [s["state"] for s in st["steps"]] == ["done", "failed", "pending"] and st["plan_status"] == "paused")
check("the failure is recorded", st["results"][1]["passed"] is False and "boom" in st["results"][1]["summary"])

r = plans.resume_plan(DEV, pid3)
check("resume files the failed step and the rest as a new plan",
      r["status"] == "filed"
      and [s["command"] for s in r["steps"]] == ["Stop-Service -Name Spooler", "route print"]
      and r["parent_plan_id"] == pid3 and r["approval_request_id"] != rid3 and r["plan_id"] != pid3)
child, crid = r["plan_id"], r["approval_request_id"]
check("the parent stays paused", prow(pid3)["status"] == "paused" and prow(pid3)["next_step"] == 1)
check("resume refused for a finished plan", plans.resume_plan(DEV, pid2)["status"] == "refused")
check("resume refused for a plan that has not started", plans.resume_plan(DEV, pid1)["status"] == "refused")
check("resume refused for another device", plans.resume_plan(LIN, pid3)["status"] == "refused")
check("resume refused for an unknown plan", plans.resume_plan(DEV, 99999)["status"] == "refused")
r = plans.revise_plan(DEV, pid3, [{"command": "Start-Service -Name Spooler"},
                                  {"command": "route print", "expect": "Active Routes"}])
check("a revision is a new plan linked to the paused one",
      r["status"] == "filed" and r["parent_plan_id"] == pid3)
check("revise refused for a plan that is not paused",
      plans.revise_plan(DEV, pid2, [CHG, READ])["status"] == "refused")
approve_it(crid)
b = plans.begin_step(child)
check("an approved resume plan starts at its own first step",
      b["ok"] and b["index"] == 0 and b["step"]["command"] == "Stop-Service -Name Spooler")
plans.finish_step(child, 0, True, "ok")
b = plans.begin_step(child)
f = plans.finish_step(child, 1, True, "ok")
check("the resume plan completes", f["plan_status"] == "done")

# ---- interrupted steps and expiry ----
r = mk([READ, {"command": "Restart-Service -Name Print"}])
pid4, rid4 = r["plan_id"], r["approval_request_id"]
approve_it(rid4)
plans.begin_step(pid4)
later = utcnow() + timedelta(hours=1)
b = plans.begin_step(pid4, now=later)
check("an interrupted step pauses the plan once the approval has expired",
      b["code"] == "plan:paused" and prow(pid4)["status"] == "paused" and prow(pid4)["inflight"] == 0)
check("the interruption is recorded and the approval spent",
      "interrupted" in plans.plan_status(pid4)["results"][0]["summary"] and used(rid4) is not None)

r = mk([READ, {"command": "Stop-Service -Name Print"}])
pid5, rid5 = r["plan_id"], r["approval_request_id"]
approve_it(rid5)
b = plans.begin_step(pid5, now=later)
check("an expired approval cannot start a step",
      b["code"] == "approval:expired" and prow(pid5)["inflight"] == 0)

# ---- tampering ----
try:
    c.execute("UPDATE plans SET steps = '[]' WHERE id = ?", (pid5,))
    edited = True
except sqlite3.Error:
    edited = False
c.rollback()
check("plan steps cannot be edited after filing", edited is False)
try:
    c.execute("DELETE FROM plans WHERE id = ?", (pid5,))
    deleted = True
except sqlite3.Error:
    deleted = False
c.rollback()
check("plans cannot be deleted", deleted is False)
c.execute("DROP TRIGGER plans_bound_fields")
c.execute("UPDATE plans SET steps = ? WHERE id = ?",
          ('[{"command":"Restart-Computer","expect":null,"sudo":false}]', pid5))
c.commit()
check("a plan edited behind the trigger fails its hash check",
      plans.begin_step(pid5)["code"] == "plan:tampered")
db.init_db()

# ---- pass or fail is mechanical ----
ev = plans.evaluate_step
check("clean output passes", ev({"expect": None}, "hello")[0] is True)
check("an exit code note fails", ev({"expect": None}, "x\n[exit code 1: boom]")[0] is False)
check("an exit code note alone fails", ev({"expect": None}, "[exit code 2]")[0] is False)
check("an exit code note with brackets inside fails",
      ev({"expect": None}, "[exit code 1: At line:1 [Get-Service], ServiceCommandException]")[0] is False)
check("the read-limit note fails",
      ev({"expect": None}, "abc\n[output cut at the read limit; exit code unknown]")[0] is False)
check("the truncation note alone passes", ev({"expect": None}, "abc\n[output truncated]")[0] is True)
check("expected text found passes", ev({"expect": "LISTENING"}, "TCP 0.0.0.0:22 LISTENING")[0] is True)
check("expected text missing fails", ev({"expect": "LISTENING"}, "nothing")[0] is False)
check("expected text is case-sensitive", ev({"expect": "LISTENING"}, "listening")[0] is False)
check("empty output passes with no expectation", ev({"expect": None}, "")[0] is True)
check("empty output fails when text is expected", ev({"expect": "x"}, None)[0] is False)
check("an error note beats the expected text", ev({"expect": "ok"}, "ok\n[exit code 1]")[0] is False)
check("exit-code text in the middle of the output is not a failure",
      ev({"expect": None}, "[exit code 1] was printed\nmore")[0] is True)

# ---- misc ----
check("an unknown plan reports not found", plans.plan_status(99999)["status"] == "not_found")
src = Path(plans.__file__).read_text(encoding="utf-8-sig")
check("the plan module never imports the signer", "approval_signer" not in src)
decisions = {x[0] for x in c.execute("SELECT decision FROM audit_log WHERE tool = 'plan'")}
check("filing, pausing and finishing are audited", {"plan-filed", "plan-paused", "plan-done"} <= decisions)

print(f"{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
