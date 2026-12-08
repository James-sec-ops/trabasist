"""The guard's own wording must survive redact() unchanged, so the audit log stays readable."""
import sys
from pathlib import Path

from trabasist_server.redact import redact
from trabasist_server.tools.secret_guard import find_secret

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


CASES = [
    ("mikrotik", "/user add name=bob password=abc123 group=full"),
    ("mikrotik", "/ip ipsec identity add peer=p1 secret=abc123"),
    ("mikrotik", "/ip ipsec identity add peer=p1 preshared-key=abc123"),
    ("mikrotik", "/interface wireguard set wg0 private-key=abc123"),
    ("mikrotik", "/routing bgp connection add tcp-md5-key=abc123"),
    ("mikrotik", "/interface wireless security-profiles set sp wpa2-pre-shared-key=abc123"),
    ("mikrotik", "/certificate import file-name=a passphrase=abc123"),
    ("mikrotik", "/snmp set trap-community=abc123"),
    ("linux", "mysql --password=abc123"),
    ("linux", "chpasswd"),
    ("linux", "echo bob:abc123 | chpasswd"),
    ("linux", "passwd bob"),
    ("linux", "useradd -p hashvalue bob"),
    ("windows", "ConvertTo-SecureString 'abc123' -AsPlainText -Force"),
    ("windows", "New-LocalUser -Name bob -Password $p"),
    ("windows", "net user bob abc123"),
]
for platform, cmd in CASES:
    f = find_secret(platform, cmd)
    check("found: " + cmd, f is not None)
    if f is None:
        continue
    check("placeholder survives redact: " + cmd, redact(f.shown) == f.shown)
    check("reason survives redact: " + cmd, redact(f.reason) == f.reason)
    check("label has no space, = or colon: " + cmd, all(ch not in f.code for ch in " =:"))
    check("placeholder names the rule: " + cmd,
          f.shown == "[withheld by secret-guard rule: %s]" % f.code)
    check("reason carries the label: " + cmd, "(%s)" % f.code in f.reason)
    check("no value anywhere: " + cmd,
          not any(v in f.shown + f.reason + f.code for v in ("abc123", "hashvalue")))
    check("reason still says set it yourself: " + cmd,
          "set it on the device yourself" in f.reason
          and "No approval request was filed" in f.reason)

# The wording used for a plan step stopped at run time must survive redact too
check("run-time reason survives redact",
      redact("the step sets a credential (password); it was not sent")
      == "the step sets a credential (password); it was not sent")

# Wiring: every caller uses the safe placeholder and none builds its own
for parts in (("trabasist_server", "tools", "execute_command.py"),
              ("trabasist_server", "tools", "run_device_command.py"),
              ("trabasist_server", "tools", "run_plan.py")):
    src = source(*parts)
    check("uses found_secret.shown: " + parts[-1], "found_secret.shown" in src)
    check("no hand-built placeholder: " + parts[-1], "withheld by secret guard" not in src)
check("run_plan uses the label in its failure text",
      "found_secret.code" in source("trabasist_server", "tools", "run_plan.py"))

print("%d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
