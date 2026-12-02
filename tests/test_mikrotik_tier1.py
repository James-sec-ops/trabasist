# Phase 5 step 2: read-only RouterOS commands. No real device, no database.
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from trabasist_server.tools import classifier, command_allowlist, mikrotik_read, ssh_conn
from trabasist_server.tools import execute_command as ex
from trabasist_server.tools import inventory
from trabasist_server.tools import run_device_command as rd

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
    return inventory._parse_device({
        "name": "t1", "address": "10.0.0.1", "platform": platform, "port": 22,
        "credentials": "T1", "tag": tag, "change_mode": change})


# ---- named commands ----
named = command_allowlist.list_commands("mikrotik")
check("at least 25 named commands", len(named) >= 25)
texts = [command_allowlist.build_command("mikrotik", n) for n in named]
check("named texts are unique", len(set(texts)) == len(texts))
for n, t in zip(named, texts):
    check(n + ": ends with ' print'", t.endswith(" print"))
    c = classifier.classify("mikrotik", t)
    check(n + ": Tier 1", c.tier == 1 and c.rule == "tier1:allowlist:" + n)
    check(n + ": menu is in the free-form list", mikrotik_read.classify_read(t) is not None)
    cn, cls = classifier.classify_named("mikrotik", n)
    check(n + ": classify_named is Tier 1", cls.tier == 1 and cn == t)
check("named command with a parameter refused",
      raises(lambda: command_allowlist.build_command("mikrotik", "resource", {"x": 1}),
             command_allowlist.CommandRefused))
check("version pairs are both present", "wireless_v6" in named and "wifi_v7" in named)

# ---- free-form print rule: Tier 1 ----
for cmd in ["/interface wifi print", "/interface wireless print", "/ip firewall mangle print",
            "/ip address print detail", "/ip route print terse", "/ip address print count-only",
            "/ip dhcp-server lease print brief", "/ipv6 address print without-paging",
            "/routing ospf neighbor print", "/queue simple print", "/system ntp client servers print"]:
    c = classifier.classify("mikrotik", cmd)
    check("Tier 1: " + cmd, c.tier == 1)

# ---- everything else stays Tier 3 ----
for cmd in ["/ip address print file=x", "/ip address print follow", "/ip address print as-value",
            '/ip address print where address~"10."', "/ip address print; /system reboot",
            "/ip address print\n", "/ip address print ", " /ip address print", "ip address print",
            "/IP ADDRESS PRINT", "/ip  address print", "/ip address print detail terse",
            "/ppp secret print", "/user print", "/interface wireless security-profiles print",
            "/interface wifi security print", "/interface wireguard print",
            "/routing bgp peer print", "/routing bgp connection print",
            "/routing ospf interface print", "/system script print", "/certificate print",
            "/snmp community print", "/export", "/export hide-sensitive",
            "/ip address remove 0", "/ip address add address=1.1.1.1/24 interface=ether1",
            ":put [/ip address print]", "/tool fetch url=http://x", "/system reboot",
            "/ip address print > x", "/ip address print | :put", "/ip address print \u00e9"]:
    c = classifier.classify("mikrotik", cmd)
    check("Tier 3: " + repr(cmd), c.tier == 3)
check("linux unaffected", classifier.classify("linux", "/ip address print").tier == 3)
check("cisco unaffected", classifier.classify("cisco", "/ip address print").tier == 3)
check("non-text input is Tier 3", classifier.classify("mikrotik", None).tier == 3)
check("classify_read rejects non-text", mikrotik_read.classify_read(None) is None)

# ---- run_command goes through the exec channel for mikrotik ----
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
    out = ssh_conn.run_command(dev("mikrotik"), creds, "/ip address print", known_hosts=str(kh))
    check("run_command returns the exec output", out == "ok")
    check("run_command sends the text exactly", FakeClient.sent == ["/ip address print"])
finally:
    ssh_conn.paramiko.SSHClient = real_client

# ---- both tool paths, with stubs (no database) ----
saved = []


def patch(obj, name, value):
    saved.append((obj, name, getattr(obj, name)))
    setattr(obj, name, value)


current = [None]
sent = []


def fake_run_command(device, creds_, command_text, *args, **kwargs):
    sent.append(command_text)
    return "fake output"


def fake_run_exec(device, creds_, command_text, sudo=False, **kwargs):
    sent.append(command_text)
    return "fake output"


try:
    patch(rd, "_find_device", lambda name: current[0])
    patch(rd, "check_case_open", lambda case_id: None)
    patch(rd, "write_audit", lambda *a, **k: 1)
    patch(rd, "get_credentials", lambda label: creds)
    patch(rd, "run_command", fake_run_command)
    patch(rd, "record_diagnostic", lambda *a, **k: {"audit_id": 1, "step": None})
    patch(ex, "check_case_open", lambda case_id: None)
    patch(ex, "write_audit", lambda *a, **k: 1)
    patch(ex, "get_credentials", lambda label: creds)
    patch(ex, "record_diagnostic", lambda *a, **k: {"audit_id": 1, "step": None})
    patch(ex.ssh_conn, "run_exec", fake_run_exec)

    current[0] = dev("mikrotik", "production", False)
    res = rd.run_device_command("t1", "ip_address")
    check("named command runs on a production device",
          res["status"] == "ok" and res["command"] == "/ip address print" and "fake" in res["output"])
    res = rd.run_device_command("t1", "reboot")
    check("unknown name refused", res["status"] == "refused")
    check("only the allowed command was sent", sent == ["/ip address print"])

    sent.clear()
    res = ex.execute_device_command("t1", "/interface wifi print")
    check("free-form print runs without approval", res["status"] == "ok" and res["tier"] == 1
          and res["executed"] is True and sent == ["/interface wifi print"])
    res = ex.execute_device_command("t1", "/ip address print", sudo=True)
    check("sudo still refused", res["status"] == "refused")
    res = ex.execute_device_command("t1", "/system reboot")
    check("change command still not run on a production device",
          res["status"] == "refused" and sent == ["/interface wifi print"])
finally:
    for obj, name, value in reversed(saved):
        setattr(obj, name, value)

print("%d passed%s" % (passed, ", %d FAILED" % failed if failed else ""))
sys.exit(1 if failed else 0)
