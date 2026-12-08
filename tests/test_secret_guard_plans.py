"""Secret guard in plans: a step that sets a secret stops the whole plan from being filed."""
import sys
from pathlib import Path
from types import SimpleNamespace

from trabasist_server import plans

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


mk = SimpleNamespace(name="r1", platform="mikrotik", tag="lab", change_mode=True)
lx = SimpleNamespace(name="k1", platform="linux", tag="lab", change_mode=True)
win = SimpleNamespace(name="w1", platform="windows", tag="lab", change_mode=True)

good = {"command": "/ip address add address=10.0.0.1/24 interface=ether2"}
norm, refusal = plans._normalize(mk, [good])
check("a plan without secrets still normalizes", norm is not None and refusal is None)

bad_cases = [
    (mk, "/user add name=a password=abc123 group=full"),
    (mk, "/ip ipsec identity add peer=p secret=abc123"),
    (mk, "/interface wireguard set wg0 private-key=abc123"),
    (lx, "echo bob:abc123 | chpasswd"),
    (lx, "passwd bob"),
    (win, "ConvertTo-SecureString 'abc123' -AsPlainText -Force"),
    (win, "net user bob abc123"),
]
for dev, cmd in bad_cases:
    steps = [good, {"command": cmd}]
    norm, refusal = plans._normalize(dev, steps)
    check("normalize refuses: " + cmd, norm is None and refusal and refusal["status"] == "refused")
    if refusal:
        check("names step 2: " + cmd, refusal["step"] == 2)
        check("no value echoed: " + cmd, "abc123" not in str(refusal))
        check("says set it yourself: " + cmd, "set it on the device yourself" in refusal["reason"])
    res = plans.create_plan(dev, steps)
    check("create_plan refuses, files nothing: " + cmd,
          res["status"] == "refused" and "abc123" not in str(res))

# A secret in the first step is caught too
norm, refusal = plans._normalize(mk, [{"command": "/user set admin password=abc123"}, good])
check("secret in step 1", norm is None and refusal["step"] == 1)

# Wiring: the guard is imported and called before the later checks
src_plans = source("trabasist_server", "plans.py")
check("plans imports secret_guard", "import secret_guard" in src_plans)
check("plans calls find_secret", src_plans.count("secret_guard.find_secret(") == 1)
src_exec = source("trabasist_server", "tools", "execute_command.py")
check("execute_command calls find_secret before classify",
      0 < src_exec.find("secret_guard.find_secret(") < src_exec.find("cls = classify("))

print("%d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
