# Phase 5 step 1: MikroTik platform plumbing. No real device, no database.
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from trabasist_server import plans
from trabasist_server.tools import classifier, command_allowlist, policy, ssh_conn
from trabasist_server.tools import execute_command as ex
from trabasist_server.tools import inventory

passed = 0
failed = 0


def check(name, cond):
    global passed, failed
    if cond:
        passed += 1
    else:
        failed += 1
        print("FAIL: " + name)


def raises(fn, exc):
    try:
        fn()
    except exc:
        return True
    except Exception:
        return False
    return False


def dev(platform, tag="lab", change=True):
    if platform == "cisco":
        # Not an inventory platform yet: build the object directly to test the refusals.
        return inventory.Device("t1", "10.0.0.1", "cisco", 22, "T1", tag, change)
    return inventory._parse_device({
        "name": "t1", "address": "10.0.0.1", "platform": platform, "port": 22,
        "credentials": "T1", "tag": tag, "change_mode": change})


# ---- allowlist and inventory ----
check("mikrotik is a known platform", "mikrotik" in command_allowlist.PLATFORMS)
check("mikrotik has no named commands yet", command_allowlist.list_commands("mikrotik") == {})
check("named command refused on mikrotik",
      raises(lambda: command_allowlist.build_command("mikrotik", "print"),
             command_allowlist.CommandRefused))
check("inventory accepts a mikrotik device", dev("mikrotik").platform == "mikrotik")
check("inventory still refuses an unknown platform",
      raises(lambda: dev("juniper"), inventory.InventoryError))

# ---- classifier: everything on mikrotik is Tier 3 for now ----
for cmd in ["/ip address print", "/system resource print", "/export",
            "/system reset-configuration", "/system reboot",
            "/ip address add address=192.168.88.1/24 interface=ether2",
            "/ip address print; /system reboot", "/ip address print | :put", ""]:
    cls = classifier.classify("mikrotik", cmd)
    check("tier 3 for mikrotik: " + repr(cmd), cls.tier == 3)
check("rule says no rules yet",
      classifier.classify("mikrotik", "/ip address print").rule == "tier3:no-rules-yet")

# ---- policy ----
tier3 = classifier.classify("mikrotik", "/ip address print")
check("lab, change on: needs approval", policy.decide(tier3, "lab", True).action == "needs_approval")
check("production, change on: needs approval",
      policy.decide(tier3, "production", True).action == "needs_approval")
check("change off: refused", policy.decide(tier3, "lab", False).action == "refused")

# ---- plans (pure parts only) ----
rows, ref = plans._normalize(dev("mikrotik"), [{"command": "/ip address print"}])
check("plan step accepted for mikrotik",
      ref is None and rows == [{"command": "/ip address print", "expect": None, "sudo": False}])
rows, ref = plans._normalize(
    dev("mikrotik"), [{"command": '/ip dns set servers="8.8.8.8"'}])
check("double quote is allowed in a mikrotik plan step", ref is None)
rows, ref = plans._normalize(dev("mikrotik"), [{"command": "/ip address print", "sudo": True}])
check("sudo refused in a mikrotik plan", ref is not None and "sudo" in ref["reason"])
rows, ref = plans._normalize(dev("cisco"), [{"command": "show version"}])
check("cisco plans still refused", ref is not None and "not available" in ref["reason"])
rows, tier, ref = plans._assess(dev("mikrotik"), [{"command": "/ip address print",
                                                    "expect": None, "sudo": False}])
check("assess: tier 3 on a lab device with change mode on",
      ref is None and tier == 3 and rows[0]["rule"] == "tier3:no-rules-yet")
rows, tier, ref = plans._assess(dev("mikrotik", "production", False),
                                [{"command": "/ip address print", "expect": None, "sudo": False}])
check("assess: refused when change mode is off",
      ref is not None and ref["status"] == "refused")


# ---- ssh_conn.run_exec with a fake SSH client ----
class _In:
    def close(self):
        pass


class _Chan:
    def __init__(self, status):
        self.status = status

    def recv_exit_status(self):
        return self.status

    def close(self):
        pass


class _Out:
    def __init__(self, data, status):
        self.data = data
        self.channel = _Chan(status)

    def read(self, n=-1):
        return self.data if n is None or n < 0 else self.data[:n]


class FakeClient:
    sent = []

    def load_host_keys(self, path):
        pass

    def set_missing_host_key_policy(self, policy_obj):
        pass

    def connect(self, *args, **kwargs):
        pass

    def exec_command(self, cmd, timeout=None, get_pty=False):
        FakeClient.sent.append(cmd)
        return _In(), _Out(b"ok\n", 0), _Out(b"", 0)

    def close(self):
        pass


creds = inventory.Credentials("u", "p")
kh = Path(tempfile.mkdtemp()) / "known_hosts"
kh.write_text("x\n")
real_client = ssh_conn.paramiko.SSHClient
ssh_conn.paramiko.SSHClient = FakeClient
try:
    mt = dev("mikrotik")
    out = ssh_conn.run_exec(mt, creds, "/ip address print", known_hosts=str(kh))
    check("mikrotik exec returns output", out == "ok")
    check("mikrotik text sent exactly as given", FakeClient.sent == ["/ip address print"])
    ssh_conn.run_exec(mt, creds, '/ip dns set servers="8.8.8.8"', known_hosts=str(kh))
    check("no wrapper or sudo for mikrotik", FakeClient.sent[-1] == '/ip dns set servers="8.8.8.8"')
    n = len(FakeClient.sent)
    check("sudo refused for mikrotik",
          raises(lambda: ssh_conn.run_exec(mt, creds, "/ip address print",
                                           known_hosts=str(kh), sudo=True),
                 ssh_conn.DeviceConnectionError))
    check("multi-line text refused for mikrotik",
          raises(lambda: ssh_conn.run_exec(mt, creds, "/a\n/b", known_hosts=str(kh)),
                 ssh_conn.DeviceConnectionError))
    check("cisco still refused",
          raises(lambda: ssh_conn.run_exec(dev("cisco"), creds, "show version",
                                           known_hosts=str(kh)),
                 ssh_conn.DeviceConnectionError))
    check("nothing was sent by the refused calls", len(FakeClient.sent) == n)
    ssh_conn.run_exec(dev("linux"), creds, "ls /tmp", known_hosts=str(kh), sudo=True)
    check("linux sudo prefix unchanged", FakeClient.sent[-1] == "sudo -n -- ls /tmp")
    ssh_conn.run_exec(dev("windows"), creds, "Get-Date", known_hosts=str(kh))
    check("windows wrapper unchanged", FakeClient.sent[-1].startswith("powershell.exe -NoProfile"))
finally:
    ssh_conn.paramiko.SSHClient = real_client

# ---- execute_device_command with stubs (no database) ----
import trabasist_server.approval_request as ar

saved = []


def patch(obj, name, value):
    saved.append((obj, name, getattr(obj, name)))
    setattr(obj, name, value)


current = [None]
run_calls = []
request_calls = []


def fake_problem(status, device, command, reason, tried, tool=None, **meta):
    return {"status": status, "device": device, "command": command, "reason": reason}


def fake_request(*args, **kwargs):
    request_calls.append(args)
    return {"approval_request_id": 7, "approval_expires_at": "t", "approval_note": "n"}


def fake_run(device, creds_, command, sudo=False, **kwargs):
    run_calls.append(command)
    return "ran"


try:
    patch(ex, "check_case_open", lambda case_id: None)
    patch(ex, "write_audit", lambda *a, **k: 1)
    patch(ex.rd, "_find_device", lambda name: current[0])
    patch(ex.rd, "_problem", fake_problem)
    patch(ex.rd, "_meta", lambda *a, **k: {})
    patch(ex.ssh_conn, "run_exec", fake_run)
    patch(ar, "create_request", fake_request)

    current[0] = dev("mikrotik")
    res = ex.execute_device_command("t1", "/ip address print")
    check("mikrotik command needs approval", res["status"] == "needs_approval")
    check("needs approval is tier 3 and not executed", res["tier"] == 3 and res["executed"] is False)
    check("a request was filed", len(request_calls) == 1)
    check("nothing was sent", run_calls == [])

    res = ex.execute_device_command("t1", "/ip address print", sudo=True)
    check("sudo refused for mikrotik", res["status"] == "refused" and "sudo" in res["reason"])
    check("no request filed for the sudo attempt", len(request_calls) == 1)

    current[0] = dev("mikrotik", "production", False)
    res = ex.execute_device_command("t1", "/ip address print")
    check("change mode off: refused", res["status"] == "refused")
    check("change mode off: no request, nothing sent", len(request_calls) == 1 and run_calls == [])

    current[0] = dev("cisco")
    res = ex.execute_device_command("t1", "show version")
    check("cisco still refused", res["status"] == "refused" and "not available" in res["reason"])
finally:
    for obj, name, value in reversed(saved):
        setattr(obj, name, value)

print("%d passed%s" % (passed, ", %d FAILED" % failed if failed else ""))
sys.exit(1 if failed else 0)
