# Phase 3 step 4: bounded journalctl read is Tier 1; everything near it stays Tier 3.
import os
import sys
import tempfile
import types
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from trabasist_server import db  # noqa: E402
from trabasist_server.tools import execute_command as ex  # noqa: E402
from trabasist_server.tools import run_device_command as rd  # noqa: E402
from trabasist_server.tools import ssh_conn  # noqa: E402
from trabasist_server.tools.classifier import classify  # noqa: E402
from trabasist_server.tools.policy import decide  # noqa: E402

passed = failed = 0


def check(name, ok):
    global passed, failed
    if ok:
        passed += 1
        print("PASS", name)
    else:
        failed += 1
        print("FAIL", name)


def tier(cmd, platform="linux"):
    return classify(platform, cmd).tier


for cmd in ("journalctl -n 50 --no-pager", "journalctl -n 1 --no-pager",
            "journalctl -n 500 --no-pager", "journalctl -u ssh -n 100 --no-pager",
            "journalctl -u NetworkManager.service -n 20 --no-pager"):
    check(f"Tier 1: {cmd}", tier(cmd) == 1)

for cmd in ("journalctl -n 0 --no-pager", "journalctl -n 501 --no-pager",
            "journalctl -n 5000 --no-pager", "journalctl -n 50",
            "journalctl --no-pager -n 50", "journalctl -n 50 --no-pager --vacuum-size=1M",
            "journalctl --vacuum-time=1s", "journalctl -n 50 --no-pager; reboot",
            "journalctl -n 50 --no-pager | cat", "journalctl -n 50 --no-pager > /tmp/x",
            "journalctl -n 50 --no-pager && reboot", "journalctl -u -n 50 --no-pager",
            "journalctl -u a;b -n 50 --no-pager", "JOURNALCTL -n 50 --no-pager",
            "journalctl -n 50  --no-pager", " journalctl -n 50 --no-pager",
            "journalctl -n 50 --no-pager ", "journalctl -n 5\x300 --no-pager\n"):
    check(f"Tier 3: {cmd!r}", tier(cmd) == 3)

check("other platforms get no journal rule", tier("journalctl -n 5 --no-pager", "windows") == 3
      and tier("journalctl -n 5 --no-pager", "mikrotik") == 3)
check("existing Tier 2 rule unchanged", tier("systemctl restart cron") == 2)
check("protected service still Tier 3", tier("systemctl restart ssh") == 3)

c1 = classify("linux", "journalctl -n 50 --no-pager")
for tag, mode in (("lab", True), ("lab", False), ("production", False), ("production", True)):
    check(f"policy allows Tier 1 on {tag}, change mode {mode}", decide(c1, tag, mode).action == "allow")

# end to end through the tool, with a fake SSH layer
d = tempfile.mkdtemp()
os.environ["TRABASIST_DB"] = os.path.join(d, "t.db")
db.init_db()
calls = []


def fake_run_exec(device, creds, command_text, known_hosts=None, timeout=30, sudo=False):
    calls.append((command_text, sudo))
    return "log line"


ssh_conn.run_exec = fake_run_exec
ex.get_credentials = lambda name: types.SimpleNamespace(username="u", password="p")
dev = types.SimpleNamespace(name="kali-lab", platform="linux", tag="production",
                            change_mode=False, credentials="KALI")
rd._find_device = lambda name: dev
r = ex.execute_device_command("kali-lab", "journalctl -n 50 --no-pager", sudo=True)
check("protected journal read runs with sudo, no approval, production, change mode off",
      r["status"] == "ok" and r["tier"] == 1 and r["approval_used"] is False
      and calls == [("journalctl -n 50 --no-pager", True)] and r["output"] == "log line")
r = ex.execute_device_command("kali-lab", "journalctl -n 50 --no-pager --vacuum-size=1M", sudo=True)
check("near-miss journalctl does not run", r["status"] != "ok" and len(calls) == 1)

print(f"{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
