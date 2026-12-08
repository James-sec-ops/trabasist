"""Secret guard in check_device_command: refused before classifying, no approval request filed."""
import sys
from pathlib import Path
from types import SimpleNamespace

from trabasist_server.tools import run_device_command as rd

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


def source(*parts):
    return ROOT.joinpath(*parts).read_text(encoding="utf-8-sig")


audited = []


def fake_audit(tool, device, command, summary, **meta):
    audited.append((tool, device, command, summary))
    return 7


rd.write_audit = fake_audit
rd._find_device = lambda name: SimpleNamespace(
    name="r1", platform="mikrotik", tag="lab", change_mode=True,
    address="10.0.0.1", mgmt_interface=None)

for cmd in ("/user add name=a password=abc123 group=full",
            "/ip ipsec identity add peer=p secret=abc123",
            "/interface wireguard set wg0 private-key=abc123"):
    audited.clear()
    res = rd.check_device_command("r1", cmd)
    check("refused: " + cmd, res["status"] == "refused")
    check("no approval request filed: " + cmd, "approval_request_id" not in res)
    check("no value in the result: " + cmd, "abc123" not in str(res))
    check("no value in the audit: " + cmd, "abc123" not in str(audited))
    check("audited as the check tool: " + cmd,
          len(audited) == 1 and audited[0][0] == "check_device_command")
    check("audit command is withheld: " + cmd, "withheld by secret-guard rule" in audited[0][2])

audited.clear()
res = rd.check_device_command("r1", "/ip address print")
check("a normal command is still checked", res["status"] == "checked" and res["tier"] == 1)

src_rd = source("trabasist_server", "tools", "run_device_command.py")
check("run_device_command calls find_secret before classify",
      0 < src_rd.find("secret_guard.find_secret(") < src_rd.find("cls = classify("))
src_srv = source("trabasist_server", "server.py")
check("server instructions mention the secret rule", "sets a secret" in src_srv)

print("%d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
