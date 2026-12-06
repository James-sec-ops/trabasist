# Phase 5 pack 1: the management-interface guard and the switching shapes. No device, no database.
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from trabasist_server import plans
from trabasist_server.tools import classifier, inventory
from trabasist_server.tools import execute_command as ex

passed = 0
failed = 0
MGMT = "192.168.88.1"


def check(name, cond):
    global passed, failed
    if cond:
        passed += 1
    else:
        failed += 1
        print("FAIL: " + name)


def c(cmd, iface="ether2"):
    return classifier.classify("mikrotik", cmd, MGMT, iface)


def dev(iface="", tag="lab", change=True):
    return inventory.Device("t1", "10.0.0.1", "mikrotik", 22, "T1", tag, change, iface)


# ---- inventory ----
def parse(extra):
    raw = {"name": "t1", "address": "10.0.0.1", "platform": "mikrotik", "port": 22,
           "credentials": "T1"}
    raw.update(extra)
    return inventory._parse_device(raw)


check("mgmt_interface defaults to empty", parse({}).mgmt_interface == "")
check("mgmt_interface is read", parse({"mgmt_interface": "ether2"}).mgmt_interface == "ether2")
for bad in ["bad name!", "-ether1", 5, ["ether2"], "x" * 40]:
    try:
        parse({"mgmt_interface": bad})
        ok = False
    except inventory.InventoryError:
        ok = True
    check("mgmt_interface refused: %r" % (bad,), ok)
check("positional Device construction still works",
      inventory.Device("a", "1.2.3.4", "linux", 22, "A", "lab", True).mgmt_interface == "")

# ---- Tier 2 with a declared management interface ----
TIER2 = [
    ("/interface bridge port add bridge=bridge1 interface=ether3", "tier2:mikrotik:bridge-port-add"),
    ("/interface bridge port add bridge=bridge1 interface=ether3 pvid=10", "tier2:mikrotik:bridge-port-add"),
    ("/interface bridge port add interface=ether4 bridge=bridge1", "tier2:mikrotik:bridge-port-add"),
    ("/interface bridge vlan add bridge=bridge1 vlan-ids=10", "tier2:mikrotik:bridge-vlan-add"),
    ("/interface bridge vlan add bridge=bridge1 vlan-ids=10,20 tagged=ether1 untagged=ether3",
     "tier2:mikrotik:bridge-vlan-add"),
    ("/interface bridge vlan add bridge=bridge1 vlan-ids=10-20 tagged=bridge1",
     "tier2:mikrotik:bridge-vlan-add"),
    ("/interface vlan add name=vlan10 vlan-id=10 interface=ether3", "tier2:mikrotik:vlan-add"),
    ("/interface bonding add name=bond1 slaves=ether3,ether4", "tier2:mikrotik:bonding-add"),
    ("/interface bonding add name=bond1 slaves=ether3,ether4 mode=802.3ad", "tier2:mikrotik:bonding-add"),
    ("/interface bridge add name=bridge1", "tier2:mikrotik:bridge-add"),
]
for cmd, rule in TIER2:
    r = c(cmd)
    check("Tier 2: " + cmd, r.tier == 2 and r.rule == rule)

# ---- Tier 3: the management port, or no declared port ----
for cmd in ["/interface bridge port add bridge=bridge1 interface=ether2",
            "/interface bridge vlan add bridge=bridge1 vlan-ids=10 tagged=ether2",
            "/interface bridge vlan add bridge=bridge1 vlan-ids=10 untagged=ether3,ether2",
            "/interface bonding add name=bond1 slaves=ether2,ether3"]:
    r = c(cmd)
    check("touches the management port: " + cmd,
          r.tier == 3 and r.rule == "tier3:mikrotik:touches-management-port")
for iface in [None, ""]:
    check("no declared port: bridge port add is Tier 3 (%r)" % (iface,),
          c("/interface bridge port add bridge=bridge1 interface=ether3", iface).rule == "tier3:mikrotik:bridge-port")
    check("no declared port: bridge vlan add is Tier 3 (%r)" % (iface,),
          c("/interface bridge vlan add bridge=bridge1 vlan-ids=10", iface).rule == "tier3:mikrotik:bridge-vlan")
    check("no declared port: bonding add is Tier 3 (%r)" % (iface,),
          c("/interface bonding add name=bond1 slaves=ether3,ether4", iface).rule == "tier3:mikrotik:bonding")
    check("no declared port: a VLAN interface is still Tier 2 (%r)" % (iface,),
          c("/interface vlan add name=vlan10 vlan-id=10 interface=ether3", iface).tier == 2)
    r = c("/interface bridge add name=bridge1", iface)
    check("no declared port: bridge add is Tier 2 with a reminder (%r)" % (iface,),
          r.tier == 2 and "mgmt_interface" in r.reason)
check("declared port: no reminder on bridge add",
      "mgmt_interface" not in c("/interface bridge add name=bridge1").reason)

# ---- Tier 3: off-shape ----
for cmd in ["/interface vlan add name=vlan10 vlan-id=0 interface=ether3",
            "/interface vlan add name=vlan10 vlan-id=4095 interface=ether3",
            "/interface vlan add name=vlan10 vlan-id=abc interface=ether3",
            "/interface vlan add name=vlan10 interface=ether3",
            "/interface bridge port add bridge=bridge1 interface=ether3 pvid=0",
            "/interface bridge port add bridge=bridge1 interface=ether3 hw=no",
            "/interface bridge port add bridge=bridge1",
            "/interface bridge vlan add bridge=bridge1 vlan-ids=10,5000",
            "/interface bridge vlan add bridge=bridge1",
            "/interface bonding add name=bond1 slaves=ether3,ether4 mode=nonsense",
            "/interface bonding add name=bond1",
            "/interface bridge set bridge1 vlan-filtering=yes",
            "/interface bridge remove bridge1",
            "/interface bridge port remove 0",
            "/interface bridge port add bridge=bridge1 interface=ether3; /system reboot",
            "/interface bridge port add bridge=bridge1 interface=ether3 "]:
    check("Tier 3: " + repr(cmd), c(cmd).tier == 3)
check("linux unaffected",
      classifier.classify("linux", "/interface vlan add name=v vlan-id=10 interface=e", MGMT, "ether2").tier == 3)

# ---- the device's declared port reaches the classifier ----
def step(cmd):
    return {"command": cmd, "expect": None, "sudo": False}


rows, tier, ref = plans._assess(dev("ether2"), [
    step("/interface bridge add name=bridge1"),
    step("/interface bridge port add bridge=bridge1 interface=ether3"),
    step("/interface bridge port add bridge=bridge1 interface=ether4")])
check("plan: ports other than the management port keep the plan at Tier 2", ref is None and tier == 2)
rows, tier, ref = plans._assess(dev("ether2"), [
    step("/interface bridge port add bridge=bridge1 interface=ether2")])
check("plan: the management port makes the plan Tier 3", ref is None and tier == 3)
rows, tier, ref = plans._assess(dev(""), [
    step("/interface bridge port add bridge=bridge1 interface=ether3")])
check("plan: no declared port makes a bridge port step Tier 3", ref is None and tier == 3)

# ---- execute_device_command, with stubs (no database) ----
import trabasist_server.approval_request as ar

saved = []


def patch(obj, attr, value):
    saved.append((obj, attr, getattr(obj, attr)))
    setattr(obj, attr, value)


current = [None]
sent = []
requests = []


def fake_problem(status, device, command, reason, tried, tool=None, **meta):
    return {"status": status, "device": device, "command": command, "reason": reason}


def fake_request(*args, **kwargs):
    requests.append(args)
    return {"approval_request_id": 7, "approval_expires_at": "t", "approval_note": "n"}


def fake_run(device, creds_, command, sudo=False, **kwargs):
    sent.append(command)
    return "done"


try:
    patch(ex, "check_case_open", lambda case_id: None)
    patch(ex, "write_audit", lambda *a, **k: 1)
    patch(ex, "get_credentials", lambda label: inventory.Credentials("u", "p"))
    patch(ex, "record_diagnostic", lambda *a, **k: {"audit_id": 1, "step": None})
    patch(ex.rd, "_find_device", lambda name: current[0])
    patch(ex.rd, "_problem", fake_problem)
    patch(ex.rd, "_meta", lambda *a, **k: {})
    patch(ex.ssh_conn, "run_exec", fake_run)
    patch(ex.backup, "ensure_backup", lambda d, **k: ex.backup.BackupResult(True, "stub", None))
    patch(ar, "create_request", fake_request)

    cmd = "/interface bridge port add bridge=bridge1 interface=ether3"
    current[0] = dev("ether2")
    res = ex.execute_device_command("t1", cmd)
    check("declared port: another port runs on a lab device", res["status"] == "ok" and sent == [cmd])
    sent.clear()
    res = ex.execute_device_command("t1", "/interface bridge port add bridge=bridge1 interface=ether2")
    check("declared port: the management port needs approval",
          res["status"] == "needs_approval" and sent == [] and len(requests) == 1)
    current[0] = dev("")
    res = ex.execute_device_command("t1", cmd)
    check("no declared port: it needs approval, never blocked",
          res["status"] == "needs_approval" and sent == [] and len(requests) == 2)
finally:
    for obj, attr, value in reversed(saved):
        setattr(obj, attr, value)

print("%d passed%s" % (passed, ", %d FAILED" % failed if failed else ""))
sys.exit(1 if failed else 0)
