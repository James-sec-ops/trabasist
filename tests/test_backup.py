# Phase 5 step 4: pre-change backup. No real device, no database.
import re
import sys
import types
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import trabasist_server.approval_request as ar
import trabasist_server.approval_verify as av
from trabasist_server.tools import backup, classifier, inventory, ssh_conn
from trabasist_server.tools import execute_command as ex
from trabasist_server.tools import run_plan as rp

passed = 0
failed = 0
TS = re.compile(r"[0-9]{8}-[0-9]{6}")


def check(name, cond):
    global passed, failed
    if cond:
        passed += 1
    else:
        failed += 1
        print("FAIL: " + name)


def dev(platform, name="d1", tag="lab", change=True):
    return inventory.Device(name, "10.0.0.1", platform, 22, "T1", tag, change)


saved = []


def patch(obj, attr, value):
    saved.append((obj, attr, getattr(obj, attr)))
    setattr(obj, attr, value)


creds = inventory.Credentials("u", "p")
calls = []
behavior = {"fn": lambda c, d: ""}


def fake_run(device, creds_, command, sudo=False, **kw):
    calls.append((command, sudo))
    return behavior["fn"](command, device)


def fresh():
    backup._DONE.clear()
    calls.clear()


generated = {"linux": [], "windows": [], "mikrotik": []}

try:
    patch(backup, "get_credentials", lambda label: creds)
    patch(backup, "write_audit", lambda *a, **k: 1)
    patch(backup, "_sleep", lambda s: None)
    patch(ssh_conn, "run_exec", fake_run)

    # ---- Linux ----
    fresh()
    behavior["fn"] = lambda c, d: ""
    res = backup.ensure_backup(dev("linux", "lin1"))
    cmds = [c for c, s in calls]
    generated["linux"] += cmds
    check("linux: backup ok", res.ok and res.name is not None)
    check("linux: four commands, all with sudo", len(calls) == 4 and all(s for c, s in calls))
    check("linux: directory is private", cmds[0] == "mkdir -p -m 700 /var/backups/trabasist")
    check("linux: tar then chmod then test",
          cmds[1].startswith("tar czf /var/backups/trabasist/etc-") and cmds[1].endswith(" /etc")
          and cmds[2].startswith("chmod 600 ") and cmds[3].startswith("test -s "))
    check("linux: every text is a recognised backup command",
          all(backup.is_backup_command("linux", c) for c in cmds))
    check("linux: one timestamp for all steps", len(set(TS.findall(" ".join(cmds)))) == 1)
    res2 = backup.ensure_backup(dev("linux", "lin1"))
    check("linux: second call is a no-op", res2.ok and len(calls) == 4)
    backup.ensure_backup(dev("linux", "lin2"))
    check("another device is backed up separately", len(calls) == 8)

    fresh()
    behavior["fn"] = lambda c, d: "tar: /etc: cannot open\n[exit code 2: tar failed]" if c.startswith("tar ") else ""
    res = backup.ensure_backup(dev("linux", "lin3"))
    check("linux: failed step blocks", not res.ok and "step 2 of 4" in res.detail)
    check("linux: stops at the failed step", len(calls) == 2)
    behavior["fn"] = lambda c, d: ""
    res = backup.ensure_backup(dev("linux", "lin3"))
    check("a failed backup is not remembered", res.ok and len(calls) == 6)

    fresh()
    behavior["fn"] = lambda c, d: "[output cut at the read limit; exit code unknown]"
    check("output cut at the read limit counts as a failure",
          not backup.ensure_backup(dev("linux", "lin4")).ok)

    fresh()

    def boom(c, d):
        raise ssh_conn.DeviceConnectionError("connection timed out or host unreachable")
    behavior["fn"] = boom
    res = backup.ensure_backup(dev("linux", "lin5"))
    check("connection failure blocks", not res.ok and "timed out" in res.detail and len(calls) == 1)

    # ---- Windows ----
    fresh()
    behavior["fn"] = lambda c, d: re.search(r"Write-Output (\S+)", c).group(1)
    res = backup.ensure_backup(dev("windows", "win1"))
    cmds = [c for c, s in calls]
    cmd = " ".join(cmds)
    generated["windows"] += cmds
    check("windows: backup ok in two steps",
          res.ok and len(calls) == 2 and all(s is False for c, s in calls))
    check("windows: an empty file fails the backup", "Length -eq 0" in cmd and cmd.count("throw") >= 2)
    check("windows: the features step allows for a cold start",
          backup._STEPS["windows"][1]["timeout"] >= 600)
    check("windows: text can reach PowerShell as is",
          all(ssh_conn.windows_text_ok(x) and len(x) < 2000 for x in cmds) and '"' not in cmd and "%" not in cmd)
    check("windows: every text is a recognised backup command",
          all(backup.is_backup_command("windows", x) for x in cmds))
    check("windows: no data leaves the device in the command",
          "C:\\ProgramData\\Trabasist\\backups" in cmd and "Out-File" in cmd)
    fresh()
    behavior["fn"] = lambda c, d: ""
    check("windows: missing success marker blocks", not backup.ensure_backup(dev("windows", "win2")).ok)
    fresh()
    behavior["fn"] = lambda c, d: "oops\n[exit code 1: error]"
    check("windows: exit note blocks", not backup.ensure_backup(dev("windows", "win3")).ok)

    # ---- MikroTik ----
    state = {}

    def mt_ok(c, d):
        m = TS.search(c)
        if m:
            state["ts"] = m.group(0)
        if c == "/file print":
            t = state["ts"]
            return "# NAME TYPE\n0 trabasist-%s.backup backup\n1 trabasist-%s.rsc script" % (t, t)
        return ""

    fresh()
    behavior["fn"] = mt_ok
    res = backup.ensure_backup(dev("mikrotik", "mt1"))
    cmds = [c for c, s in calls]
    generated["mikrotik"] += cmds
    check("mikrotik: backup ok", res.ok)
    check("mikrotik: export, backup save, then file listing",
          len(cmds) == 3 and cmds[0].startswith("/export file=trabasist-")
          and cmds[1].startswith("/system backup save name=trabasist-") and cmds[2] == "/file print")
    check("mikrotik: no sudo", all(s is False for c, s in calls))
    check("mikrotik: every text is a recognised backup command",
          all(backup.is_backup_command("mikrotik", c) for c in cmds))

    fresh()
    behavior["fn"] = lambda c, d: "failure: not enough space" if c.startswith("/export") else ""
    res = backup.ensure_backup(dev("mikrotik", "mt2"))
    check("mikrotik: error text blocks even with exit status 0", not res.ok and len(calls) == 1)

    fresh()
    behavior["fn"] = lambda c, d: "" if c != "/file print" else "# NAME\n0 other.txt"
    res = backup.ensure_backup(dev("mikrotik", "mt3"))
    check("mikrotik: files not listed blocks after 3 tries", not res.ok and len(calls) == 5)

    fresh()
    seen = {"n": 0}

    def mt_late(c, d):
        if c == "/file print":
            seen["n"] += 1
            if seen["n"] < 3:
                return "# NAME\n0 other.txt"
        return mt_ok(c, d)
    behavior["fn"] = mt_late
    res = backup.ensure_backup(dev("mikrotik", "mt4"))
    check("mikrotik: files that show up late are accepted", res.ok and len(calls) == 5)

    # ---- other cases ----
    fresh()
    res = backup.ensure_backup(dev("cisco", "c1"))
    check("no definition for cisco blocks", not res.ok and "no backup is defined" in res.detail and calls == [])
    patch(backup, "get_credentials",
          lambda label: (_ for _ in ()).throw(inventory.InventoryError("credentials missing")))
    behavior["fn"] = lambda c, d: ""
    res = backup.ensure_backup(dev("linux", "lin6"))
    check("missing credentials block", not res.ok and "credentials" in res.detail and calls == [])
    patch(backup, "get_credentials", lambda label: creds)

    # ---- strict pattern ----
    ts0 = "20260101-000000"
    check("pattern accepts the exact linux tar text",
          backup.is_backup_command("linux", "tar czf /var/backups/trabasist/etc-%s.tgz /etc" % ts0))
    for bad in ["tar czf /tmp/etc-%s.tgz /etc" % ts0,
                "tar czf /var/backups/trabasist/etc-%s.tgz /etc " % ts0,
                "tar czf /var/backups/trabasist/etc-%s.tgz /etc; rm -rf /" % ts0,
                "tar czf /var/backups/trabasist/etc-2026-000000.tgz /etc",
                "TAR czf /var/backups/trabasist/etc-%s.tgz /etc" % ts0,
                "tar czf /var/backups/trabasist/etc-%s.tgz /home" % ts0]:
        check("pattern refuses linux text: " + bad[:50], not backup.is_backup_command("linux", bad))
    check("pattern accepts the exact mikrotik export",
          backup.is_backup_command("mikrotik", "/export file=trabasist-%s" % ts0))
    for bad in ["/export file=other", "/export file=trabasist-%s " % ts0,
                "/system backup save name=trabasist-%s password=x" % ts0,
                "/system backup save name=trabasist-%s; /system reboot" % ts0]:
        check("pattern refuses mikrotik text: " + bad[:50], not backup.is_backup_command("mikrotik", bad))
    check("pattern is per platform",
          not backup.is_backup_command("mikrotik", "mkdir -p -m 700 /var/backups/trabasist")
          and not backup.is_backup_command("cisco", "/file print")
          and not backup.is_backup_command(None, "/file print")
          and not backup.is_backup_command("linux", None))
    check("windows pattern refuses an appended command",
          not backup.is_backup_command("windows", generated["windows"][0] + " ; calc"))

    # ---- the classifier does not let anyone run these free-form without approval ----
    for platform, texts in generated.items():
        for text in texts:
            c = classifier.classify(platform, text, "10.0.0.1")
            check("free-form %s backup text is Tier 3: %s" % (platform, text[:40]), c.tier == 3)

    # ---- execute_device_command: the gate sits before the approval is consumed ----
    current = [None]
    order = []
    backup_ok = [True]
    requests = []

    def fake_problem(status, device, command, reason, tried, tool=None, **meta):
        return {"status": status, "device": device, "command": command, "reason": reason}

    def fake_backup(d, **kw):
        order.append("backup")
        if backup_ok[0]:
            return backup.BackupResult(True, "ok", "x")
        return backup.BackupResult(False, "disk full", None)

    def fake_verify(request_id, device, tier, text, **kw):
        order.append("verify")
        return types.SimpleNamespace(ok=True, code="ok", reason="")

    def fake_send(device, creds_, command, sudo=False, **kw):
        order.append("send")
        return "done"

    def fake_request(*args, **kwargs):
        requests.append(args)
        return {"approval_request_id": 7, "approval_expires_at": "t", "approval_note": "n"}

    patch(ex.rd, "_find_device", lambda name: current[0])
    patch(ex.rd, "_problem", fake_problem)
    patch(ex.rd, "_meta", lambda *a, **k: {})
    patch(ex, "check_case_open", lambda c: None)
    patch(ex, "write_audit", lambda *a, **k: 1)
    patch(ex, "get_credentials", lambda label: creds)
    patch(ex, "record_diagnostic", lambda *a, **k: {"audit_id": 1, "step": None})
    patch(ssh_conn, "run_exec", fake_send)
    patch(backup, "ensure_backup", fake_backup)
    patch(av, "verify_approval", fake_verify)
    patch(ar, "create_request", fake_request)

    current[0] = dev("mikrotik", "t1")
    res = ex.execute_device_command("t1", "/interface bridge add name=bridge1")
    check("Tier 2: backup first, then the command", res["status"] == "ok" and order == ["backup", "send"])

    order.clear()
    backup_ok[0] = False
    res = ex.execute_device_command("t1", "/interface bridge add name=bridge1")
    check("Tier 2: failed backup refuses the change",
          res["status"] == "refused" and res.get("backup_failed") is True
          and "pre-change backup failed" in res["reason"] and res["executed"] is False
          and order == ["backup"])

    order.clear()
    res = ex.execute_device_command("t1", "/ip address print")
    check("Tier 1: no backup, even when backups would fail", res["status"] == "ok" and order == ["send"])

    order.clear()
    res = ex.execute_device_command("t1", "/system reboot")
    check("Tier 3 without approval: request filed, no backup, nothing sent",
          res["status"] == "needs_approval" and order == [] and len(requests) == 1)

    order.clear()
    res = ex.execute_device_command("t1", "/system reboot", approval_request_id=5)
    check("Tier 3 with approval and a failed backup: approval never verified, nothing sent",
          res["status"] == "refused" and order == ["backup"])

    order.clear()
    backup_ok[0] = True
    res = ex.execute_device_command("t1", "/system reboot", approval_request_id=5)
    check("Tier 3 with approval: backup before verify before send",
          res["status"] == "ok" and "backup" in order and "verify" in order and "send" in order
          and order.index("backup") < order.index("verify") < order.index("send"))

    # ---- run_plan_step: the gate sits before the step is claimed ----
    plan_row = {"id": 1, "device": "t1", "status": "new", "case_id": None, "request_id": 9, "tier": 2}
    approval_state = ["approved"]
    begins = []

    def fake_begin(pid):
        begins.append(pid)
        return {"ok": False, "code": "plan:test-stop", "reason": "stop here"}

    patch(rp.plans, "_get_plan", lambda pid: plan_row)
    patch(rp.plans, "plan_status", lambda pid: {"approval": approval_state[0]})
    patch(rp.plans, "begin_step", fake_begin)
    patch(rp, "check_case_open", lambda c: None)

    order.clear()
    backup_ok[0] = True
    res = rp.run_plan_step(1)
    check("plan: approved plan takes the backup, then the step is claimed",
          order == ["backup"] and begins == [1])

    order.clear()
    begins.clear()
    backup_ok[0] = False
    res = rp.run_plan_step(1)
    check("plan: failed backup refuses and claims nothing",
          res["status"] == "refused" and res.get("backup_failed") is True
          and begins == [] and order == ["backup"])

    order.clear()
    approval_state[0] = "pending"
    res = rp.run_plan_step(1)
    check("plan: no backup before the owner has approved", order == [] and begins == [1])
finally:
    for obj, attr, value in reversed(saved):
        setattr(obj, attr, value)

print("%d passed%s" % (passed, ", %d FAILED" % failed if failed else ""))
sys.exit(1 if failed else 0)
