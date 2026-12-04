# Phase 5 step 3: RouterOS Tier 2 rules and the management guard. No device, no database.
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from trabasist_server import plans
from trabasist_server.tools import classifier
from trabasist_server.tools import execute_command as ex
from trabasist_server.tools import inventory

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


def c(cmd, mgmt=MGMT):
    return classifier.classify("mikrotik", cmd, mgmt)


def dev(tag="lab", change=True, address="10.0.0.1"):
    return inventory.Device("t1", address, "mikrotik", 22, "T1", tag, change)


# ---- Tier 2 shapes ----
TIER2 = [
    ("/ip address add address=10.10.10.1/24 interface=ether2", "tier2:mikrotik:address-add"),
    ("/ip address add interface=ether2 address=10.10.10.1/24", "tier2:mikrotik:address-add"),
    ("/ip address add address=192.168.89.1/24 interface=bridge1", "tier2:mikrotik:address-add"),
    ("/ip pool add name=pool1 ranges=10.10.10.10-10.10.10.200", "tier2:mikrotik:pool-add"),
    ("/ip dhcp-server network add address=10.10.10.0/24 gateway=10.10.10.1",
     "tier2:mikrotik:dhcp-network-add"),
    ("/ip dhcp-server network add address=10.10.10.0/24 gateway=10.10.10.1 dns-server=8.8.8.8,1.1.1.1",
     "tier2:mikrotik:dhcp-network-add"),
    ("/ip dhcp-server add name=dhcp1 interface=ether2 address-pool=pool1 disabled=no lease-time=10m",
     "tier2:mikrotik:dhcp-server-add"),
    ("/ip dhcp-client add interface=ether1 disabled=no add-default-route=yes use-peer-dns=yes",
     "tier2:mikrotik:dhcp-client-add"),
    ("/ip firewall nat add chain=srcnat action=masquerade out-interface=ether1",
     "tier2:mikrotik:nat-masquerade"),
    ("/ip firewall nat add out-interface=ether1 action=masquerade chain=srcnat",
     "tier2:mikrotik:nat-masquerade"),
    ("/ip dns set servers=8.8.8.8,1.1.1.1 allow-remote-requests=yes", "tier2:mikrotik:dns-set"),
    ("/system ntp client set enabled=yes primary-ntp=129.6.15.28", "tier2:mikrotik:ntp-client-set"),
    ("/system ntp client servers add address=pool.ntp.org", "tier2:mikrotik:ntp-server-add"),
    ("/system ntp client servers add address=129.6.15.28", "tier2:mikrotik:ntp-server-add"),
    ("/ip route add dst-address=0.0.0.0/0 gateway=192.168.100.1", "tier2:mikrotik:route-add-default"),
    ("/ip route add dst-address=0.0.0.0/0 gateway=192.168.100.1 distance=2",
     "tier2:mikrotik:route-add-default"),
    ("/ip route add dst-address=172.16.0.0/16 gateway=10.10.10.254", "tier2:mikrotik:route-add"),
    ("/interface bridge add name=bridge1", "tier2:mikrotik:bridge-add"),
]
for cmd, rule in TIER2:
    r = c(cmd)
    check("Tier 2: " + cmd, r.tier == 2 and r.rule == rule)

# ---- Tier 3: the management guard ----
GUARD = [
    "/ip address add address=192.168.88.5/24 interface=ether3",
    "/ip address add address=192.168.88.1/32 interface=ether3",
    "/ip address add address=192.168.0.1/16 interface=ether3",
    "/ip route add dst-address=0.0.0.0/0 gateway=192.168.88.1",
    "/ip route add dst-address=192.168.0.0/16 gateway=10.10.10.254",
    "/ip route add dst-address=192.168.88.0/24 gateway=10.10.10.254",
]
for cmd in GUARD:
    r = c(cmd)
    check("guard Tier 3: " + cmd, r.tier == 3 and r.rule == "tier3:mikrotik:touches-management")

# unknown management address: address and route adds are Tier 3, the others are unaffected
for m in [None, "127.0.0.1", "router.lan", "0.0.0.0", "", 5]:
    r = c("/ip address add address=10.10.10.1/24 interface=ether2", m)
    check("address add with management %r is Tier 3" % (m,),
          r.tier == 3 and r.rule == "tier3:mikrotik:mgmt-unknown")
    r = c("/ip route add dst-address=0.0.0.0/0 gateway=192.168.100.1", m)
    check("route add with management %r is Tier 3" % (m,),
          r.tier == 3 and r.rule == "tier3:mikrotik:mgmt-unknown")
    r = c("/ip pool add name=pool1 ranges=10.10.10.10-10.10.10.200", m)
    check("pool add with management %r stays Tier 2" % (m,), r.tier == 2)
    r = c("/ip firewall nat add chain=srcnat action=masquerade out-interface=ether1", m)
    check("nat add with management %r stays Tier 2" % (m,), r.tier == 2)
check("default argument means unknown management",
      classifier.classify("mikrotik", "/ip address add address=10.10.10.1/24 interface=ether2").tier == 3)

# ---- Tier 3: unsafe values and off-shape variants ----
TIER3 = [
    "/ip address add address=127.0.0.1/8 interface=ether2",
    "/ip address add address=224.0.0.1/24 interface=ether2",
    "/ip address add address=10.0.0.1/7 interface=ether2",
    "/ip address add address=255.255.255.255/32 interface=ether2",
    "/ip address add address=300.1.1.1/24 interface=ether2",
    "/ip address add address=10.10.10.1/33 interface=ether2",
    "/ip address add address=10.10.10.1/24",
    "/ip address add interface=ether2",
    "/ip address add address=10.10.10.1/24 interface=ether2 comment=x",
    '/ip address add address=10.10.10.1/24 interface="ether2"',
    "/ip address add address=10.10.10.1/24 address=10.10.10.2/24 interface=ether2",
    "/ip address add address=10.10.10.1/24  interface=ether2",
    "/ip address add address=10.10.10.1/24 interface=ether2 ",
    "/ip address add Address=10.10.10.1/24 interface=ether2",
    "/ip address add ",
    "/ip address add",
    "/ip pool add name=pool1 ranges=10.10.10.200-10.10.10.10",
    "/ip pool add name=pool1",
    "/ip dhcp-server network add address=10.10.10.5/24 gateway=10.10.10.1",
    "/ip dhcp-server add name=dhcp1 interface=ether2",
    "/ip dhcp-server add name=dhcp1 interface=ether2 address-pool=pool1 lease-time=forever",
    "/ip dhcp-client add interface=ether1 add-default-route=special-classless",
    "/ip firewall nat add chain=dstnat action=masquerade out-interface=ether1",
    "/ip firewall nat add chain=srcnat action=dst-nat out-interface=ether1",
    "/ip firewall nat add chain=srcnat action=masquerade",
    "/ip firewall nat add chain=srcnat action=masquerade out-interface=ether1 to-addresses=1.2.3.4",
    "/ip firewall filter add chain=input action=drop",
    "/ip dns set servers=8.8.8.8,8.8.4.4,1.1.1.1,9.9.9.9,4.4.4.4",
    "/ip dns set servers=127.0.0.1",
    "/ip dns set allow-remote-requests=yes",
    "/system ntp client set enabled=maybe",
    "/system ntp client set primary-ntp=129.6.15.28",
    "/ip route add dst-address=10.0.0.1/8 gateway=10.10.10.254",
    "/ip route add dst-address=0.0.0.0/0 gateway=ether1",
    "/ip route add dst-address=0.0.0.0/0 gateway=192.168.100.1 distance=0",
    "/ip route add dst-address=0.0.0.0/0 gateway=192.168.100.1 distance=256",
    "/ip route add gateway=192.168.100.1",
    "/interface bridge add",
    "/interface bridge add name=bridge1 protocol-mode=none",
    "/ip address set 0 address=10.10.10.1/24",
    "/ip address remove 0",
    "/ip address disable 0",
    "/ip route remove 0",
    "/ip dns set servers=8.8.8.8; /system reboot",
    "/ip pool add name=pool1 ranges=10.10.10.10-10.10.10.200 | :put",
    "/user add name=x password=y group=full",
    "/system reset-configuration",
    "/system reboot",
]
for cmd in TIER3:
    r = c(cmd)
    check("Tier 3: " + repr(cmd), r.tier == 3)

r = c("/interface bridge port add bridge=bridge1 interface=ether2")
check("bridge port add is Tier 3 for its own reason",
      r.tier == 3 and r.rule == "tier3:mikrotik:bridge-port")
check("unknown command is tier3:unknown", c("/system reboot").rule == "tier3:unknown")
check("empty command is Tier 3", c("").tier == 3)
check("non-ASCII command is Tier 3", c("/ip pool add name=p\u00e9 ranges=1.1.1.1-1.1.1.2").tier == 3)
check("linux unaffected",
      classifier.classify("linux", "/ip pool add name=pool1 ranges=10.10.10.10-10.10.10.20", MGMT).tier == 3)
check("cisco unaffected",
      classifier.classify("cisco", "/ip pool add name=pool1 ranges=10.10.10.10-10.10.10.20", MGMT).tier == 3)
check("read-only print is still Tier 1", c("/ip address print").tier == 1)

# ---- plans: the device address reaches the classifier ----
def step(cmd):
    return {"command": cmd, "expect": None, "sudo": False}


rows, tier, ref = plans._assess(dev(), [
    step("/interface bridge add name=bridge1"),
    step("/ip address add address=10.10.10.1/24 interface=bridge1"),
    step("/ip firewall nat add chain=srcnat action=masquerade out-interface=ether1")])
check("plan of Tier 2 steps is Tier 2", ref is None and tier == 2)
rows, tier, ref = plans._assess(dev(), [
    step("/interface bridge add name=bridge1"),
    step("/interface bridge port add bridge=bridge1 interface=ether2")])
check("a bridge port step makes the plan Tier 3", ref is None and tier == 3)
rows, tier, ref = plans._assess(dev(), [
    step("/ip address add address=10.0.0.5/24 interface=ether2")])
check("address overlapping the device address makes the plan Tier 3 (address is passed through)",
      ref is None and tier == 3)
rows, tier, ref = plans._assess(dev(address="router.lan"), [
    step("/ip address add address=10.10.10.1/24 interface=ether2")])
check("host name device: address add is Tier 3", ref is None and tier == 3)

# ---- execute_device_command, with stubs (no database) ----
import trabasist_server.approval_request as ar

saved = []


def patch(obj, name, value):
    saved.append((obj, name, getattr(obj, name)))
    setattr(obj, name, value)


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
    return "fake output"


try:
    patch(ex, "check_case_open", lambda case_id: None)
    patch(ex, "write_audit", lambda *a, **k: 1)
    patch(ex, "get_credentials", lambda label: inventory.Credentials("u", "p"))
    patch(ex, "record_diagnostic", lambda *a, **k: {"audit_id": 1, "step": None})
    patch(ex.rd, "_find_device", lambda name: current[0])
    patch(ex.rd, "_problem", fake_problem)
    patch(ex.rd, "_meta", lambda *a, **k: {})
    patch(ex.ssh_conn, "run_exec", fake_run)
    patch(ex.backup, "ensure_backup",
          lambda dev, **k: ex.backup.BackupResult(True, "stub", None))
    patch(ar, "create_request", fake_request)

    current[0] = dev("lab", True)
    res = ex.execute_device_command("t1", "/interface bridge add name=bridge1")
    check("Tier 2 runs on a lab device with change mode on",
          res["status"] == "ok" and res["tier"] == 2 and res["executed"] is True
          and sent == ["/interface bridge add name=bridge1"] and requests == [])

    sent.clear()
    res = ex.execute_device_command("t1", "/ip address add address=10.0.0.5/24 interface=ether2")
    check("address overlapping the device address needs approval",
          res["status"] == "needs_approval" and res["tier"] == 3 and sent == [])

    res = ex.execute_device_command("t1", "/interface bridge port add bridge=bridge1 interface=ether2")
    check("bridge port add needs approval", res["status"] == "needs_approval" and sent == [])

    current[0] = dev("production", True)
    n = len(requests)
    res = ex.execute_device_command("t1", "/interface bridge add name=bridge1")
    check("Tier 2 on a production device needs approval",
          res["status"] == "needs_approval" and len(requests) == n + 1 and sent == [])

    current[0] = dev("lab", False)
    n = len(requests)
    res = ex.execute_device_command("t1", "/interface bridge add name=bridge1")
    check("Tier 2 with change mode off is refused, no request",
          res["status"] == "refused" and len(requests) == n and sent == [])
finally:
    for obj, name, value in reversed(saved):
        setattr(obj, name, value)

print("%d passed%s" % (passed, ", %d FAILED" % failed if failed else ""))
sys.exit(1 if failed else 0)
