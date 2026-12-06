# Phase 5: the blank-to-internet MikroTik plan, end to end, against a fake RouterOS.
# The fake's output formats come from memory, so this proves our logic (gates, plan, backup
# order, verification steps), not the real router's behaviour. That stays open until a live check.
import json
import os
import sys
import tempfile
import types
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import approve  # noqa: E402
from trabasist_server.tools import backup as _backup  # noqa: E402
from trabasist_server import approval_signer as signer  # noqa: E402
from trabasist_server import db, plans  # noqa: E402
from trabasist_server.tools import run_device_command as rd  # noqa: E402
from trabasist_server.tools import run_plan as rp  # noqa: E402
from trabasist_server.tools import ssh_conn  # noqa: E402
from trabasist_server.tools.classifier import classify  # noqa: E402

N = 2 ** 10
PASS = "correct horse battery staple"
passed = failed = 0
calls = []
events = []


def check(name, ok):
    global passed, failed
    if ok:
        passed += 1
        print("PASS", name)
    else:
        failed += 1
        print("FAIL", name)


def stub_backup(dev, **kw):
    events.append("backup")
    return _backup.BackupResult(True, "stubbed in this test", None)


_backup.ensure_backup = stub_backup

d = tempfile.mkdtemp()
os.environ["TRABASIST_DB"] = os.path.join(d, "t.db")
os.environ["TRABASIST_APPROVAL_PIN"] = os.path.join(d, "pin", "approval_key.sha256")
db.init_db()
c = db.get_connection()
signer.setup_key(PASS, conn=c, n=N)


class FakeRouter:
    IFACES = {"ether1", "ether2", "ether3", "ether4"}

    def __init__(self):
        self.reset()

    def reset(self):
        self.client = None
        self.default_route = False
        self.nat = []
        self.pools = set()
        self.networks = []
        self.servers = []
        self.dns = None
        self.ntp = False

    @staticmethod
    def kv(rest):
        out = {}
        for token in rest.split(" "):
            key, _, value = token.partition("=")
            out[key] = value
        return out

    def run(self, cmd):
        if cmd.startswith("/ip dhcp-client add "):
            a = self.kv(cmd[len("/ip dhcp-client add "):])
            if a.get("interface") not in self.IFACES:
                return "failure: input does not match any value of interface"
            self.client = a["interface"]
            if a.get("add-default-route") == "yes":
                self.default_route = True
            return ""
        if cmd == "/ip dhcp-client print":
            if self.client is None:
                return ""
            return "# INTERFACE USE-PEER-DNS ADD-DEFAULT-ROUTE STATUS ADDRESS\n0 %s yes yes bound 10.20.30.40/24" % self.client
        if cmd.startswith("/ip firewall nat add "):
            a = self.kv(cmd[len("/ip firewall nat add "):])
            if a.get("out-interface") not in self.IFACES:
                return "failure: input does not match any value of out-interface"
            self.nat.append(a)
            return ""
        if cmd == "/ip firewall nat print":
            return "".join("%d chain=srcnat action=masquerade out-interface=%s\n" % (i, n["out-interface"])
                           for i, n in enumerate(self.nat))
        if cmd.startswith("/ip pool add "):
            a = self.kv(cmd[len("/ip pool add "):])
            self.pools.add(a.get("name"))
            return ""
        if cmd.startswith("/ip dhcp-server network add "):
            self.networks.append(self.kv(cmd[len("/ip dhcp-server network add "):]))
            return ""
        if cmd.startswith("/ip dhcp-server add "):
            a = self.kv(cmd[len("/ip dhcp-server add "):])
            if a.get("address-pool") not in self.pools:
                return "failure: item not found"
            self.servers.append(a)
            return ""
        if cmd == "/ip dhcp-server print":
            return "".join("%d %s %s %s\n" % (i, s["name"], s["interface"], s["address-pool"])
                           for i, s in enumerate(self.servers))
        if cmd.startswith("/ip dns set "):
            self.dns = self.kv(cmd[len("/ip dns set "):])
            return ""
        if cmd == "/system ntp client set enabled=yes":
            self.ntp = True
            return ""
        if cmd == "/ip route print":
            if self.default_route:
                return "# DST-ADDRESS GATEWAY DISTANCE\n0 A S 0.0.0.0/0 10.20.30.1 1\n1 ADC 192.168.88.0/24 ether2 0"
            return "# DST-ADDRESS GATEWAY DISTANCE\n0 ADC 192.168.88.0/24 ether2 0"
        if cmd == "/ping 8.8.8.8 count=3":
            if self.default_route:
                return "sent=3 received=3 packet-loss=0% min-rtt=11ms avg-rtt=12ms max-rtt=14ms"
            return "sent=3 received=0 packet-loss=100%"
        return "bad command name"


router = FakeRouter()


def fake_run_exec(device, creds, command_text, known_hosts=None, timeout=30, sudo=False):
    calls.append((command_text, sudo))
    events.append("send")
    return router.run(command_text)


ssh_conn.run_exec = fake_run_exec
rp.get_credentials = lambda name: types.SimpleNamespace(username="u", password="p")

DEV = types.SimpleNamespace(name="rt1", platform="mikrotik", tag="lab", change_mode=True,
                            credentials="RT1", address="192.168.88.1", port=22)
rd._find_device = lambda n: DEV


def approve_it(rid):
    return approve.main([str(rid)], ask=lambda p: PASS, out=lambda line: None, scrypt_n=N)


def step(pid):
    return rp.run_plan_step(pid)


def pstatus(pid):
    return plans.plan_status(pid)["plan_status"]


EXAMPLE = ROOT / "examples" / "mikrotik_internet_plan.json"
STEPS = json.loads(EXAMPLE.read_text(encoding="utf-8-sig"))["steps"]
check("the example plan has 12 steps", len(STEPS) == 12)
tiers = [classify("mikrotik", s["command"], DEV.address).tier for s in STEPS]
check("the example plan: only the ping is above Tier 2", tiers.count(3) == 1 and tiers[-1] == 3)
check("the example plan: its checks are read-only Tier 1", tiers.count(1) == 4)

# ---- the happy path ----
r = rp.propose_plan("rt1", STEPS)
pid, rid = r["plan_id"], r["approval_request_id"]
check("the plan is filed and nothing runs",
      r["status"] == "filed" and r["executed"] is False and not calls)
r = step(pid)
check("before approval nothing is sent and no backup is taken",
      r["status"] == "needs_approval" and not calls and "backup" not in events)
check("the owner approves the plan", approve_it(rid) == 0)
results = [step(pid) for _ in STEPS]
check("every step passes", all(x["status"] == "ok" and x["passed"] for x in results))
check("the plan is done", pstatus(pid) == "done")
check("the backup is taken before the first command", events[:2] == ["backup", "send"])
check("the commands were sent in order, without sudo",
      calls == [(s["command"], False) for s in STEPS])
check("the router ended up with a default route, NAT, DHCP, DNS and NTP",
      router.default_route and len(router.nat) == 1 and len(router.servers) == 1
      and router.dns is not None and router.ntp)
check("the last step proves internet access", "received=3" in results[-1]["output"])
n = len(calls)
check("a finished plan sends nothing more", step(pid)["status"] == "done" and len(calls) == n)

# ---- RouterOS errors with exit status 0: the check step catches them ----
router.reset()
calls.clear()
events.clear()
bad = [dict(s) for s in STEPS]
bad[0] = {"command": STEPS[0]["command"].replace("interface=ether1", "interface=ether9")}
r = rp.propose_plan("rt1", bad)
pid2, rid2 = r["plan_id"], r["approval_request_id"]
approve_it(rid2)
r1 = step(pid2)
check("an add that RouterOS rejects with exit status 0 passes by itself", r1["status"] == "ok")
r2 = step(pid2)
check("the read-back step catches it and pauses the plan",
      r2["status"] == "step_failed" and "expected text" in r2["why"] and pstatus(pid2) == "paused")
check("nothing after the check is sent", len(calls) == 2)

# ---- revise the remaining steps, approve again, finish ----
r = rp.revise_plan(pid2, STEPS)
check("the paused plan is revised with the corrected steps",
      r["status"] == "filed" and r["parent_plan_id"] == pid2 and r["executed"] is False)
rpid, rrid = r["plan_id"], r["approval_request_id"]
approve_it(rrid)
results = [step(rpid) for _ in STEPS]
check("the revised plan runs to the end",
      all(x["status"] == "ok" for x in results) and pstatus(rpid) == "done")
check("the router now has internet access", router.client == "ether1" and router.default_route)

print(f"{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
