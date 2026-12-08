"""Tests for the secret guard and the redaction patterns. Pure: no device, no database."""
import sys
from trabasist_server.redact import redact
from trabasist_server.tools import secret_guard
from trabasist_server.tools.secret_guard import find_secret

passed = 0
failed = 0


def check(name, cond):
    global passed, failed
    if cond:
        passed += 1
    else:
        failed += 1
        print("FAIL:", name)


REFUSED = [
    ("mikrotik", "/user add name=bob password=abc123 group=full"),
    ("mikrotik", "/user set admin password = abc123"),
    ("mikrotik", "/user set admin PASSWORD=abc123"),
    ("mikrotik", '/user set admin password="two words"'),
    ("mikrotik", "/ip ipsec identity add peer=p1 secret=abc123"),
    ("mikrotik", "/ip ipsec identity add peer=p1 preshared-key=abc123"),
    ("mikrotik", "/ip ipsec identity add peer=p1 ipsec-secret=abc123"),
    ("mikrotik", "/interface wireguard set wg0 private-key=abc123"),
    ("mikrotik", "/routing bgp connection add tcp-md5-key=abc123"),
    ("mikrotik", "/interface wireless security-profiles set sp wpa2-pre-shared-key=abc123"),
    ("mikrotik", "/certificate import file-name=a passphrase=abc123"),
    ("mikrotik", "/snmp set trap-community=abc123"),
    ("linux", "mysql --password=abc123"),
    ("linux", "chpasswd"),
    ("linux", "echo bob:abc123 | chpasswd"),
    ("linux", "passwd bob"),
    ("linux", "sudo passwd bob"),
    ("linux", "useradd -p hashvalue bob"),
    ("linux", "usermod --password hashvalue bob"),
    ("linux", "htpasswd -b file bob abc123"),
    ("windows", "ConvertTo-SecureString 'abc123' -AsPlainText -Force"),
    ("windows", "New-LocalUser -Name bob -Password $p"),
    ("windows", "net user bob abc123"),
    ("windows", "net user bob *"),
    ("cisco", "enable secret=abc123"),
]
for platform, cmd in REFUSED:
    f = find_secret(platform, cmd)
    check("refused: %s %s" % (platform, cmd), f is not None)
    if f is not None:
        check("no value echoed: " + cmd, "abc123" not in f.name + f.reason
              and "hashvalue" not in f.name + f.reason and "two words" not in f.reason)

ALLOWED = [
    ("mikrotik", "/ip address print"),
    ("mikrotik", "/ip address add address=10.0.0.1/24 interface=ether2"),
    ("mikrotik", "/user print"),
    ("mikrotik", "/ip dhcp-server network add address=10.0.0.0/24 gateway=10.0.0.1 dns-server=8.8.8.8"),
    ("mikrotik", "/ip firewall nat add chain=srcnat action=masquerade out-interface=ether1"),
    ("mikrotik", "/snmp community print"),
    ("mikrotik", "/ip service set passwordless=yes"),
    ("linux", "getent passwd"),
    ("linux", "cat /etc/passwd"),
    ("linux", "grep password /var/log/auth.log"),
    ("linux", "systemctl restart cron"),
    ("linux", "ls /usr/bin/passwd"),
    ("windows", "Get-LocalUser"),
    ("windows", "net user bob"),
    ("windows", "net user bob /add"),
    ("windows", "Restart-Service -Name Spooler"),
    ("windows", "chpasswd"),
    ("linux", "net user bob abc123"),
    ("linux", "ConvertTo-SecureString"),
]
for platform, cmd in ALLOWED:
    check("allowed: %s %s" % (platform, cmd), find_secret(platform, cmd) is None)

check("non-text command is not a finding", find_secret("linux", None) is None)
check("non-text platform is not a finding", find_secret(None, "passwd bob") is None)
check("empty command is not a finding", find_secret("linux", "") is None)
check("rule name", secret_guard.RULE == "secret-guard")
f = find_secret("mikrotik", "/user add name=a password=abc123")
check("finding names the property", f.name == "password=")
check("message says no approval filed", "No approval request was filed" in f.reason)

# Redaction: existing behaviour still holds
check("redact None", redact(None) is None)
check("redact plain value", redact("password=abc123") == "password=[REDACTED]")
check("redact token with space", redact("token abc123") == "token [REDACTED]")
check("redact private key block",
      redact("-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----")
      == "[REDACTED PRIVATE KEY]")
check("redact leaves ordinary text", redact("ip address print") == "ip address print")
# Redaction: new names and quoted values
for text in ("preshared-key=abc123", "private-key=abc123", "passphrase=abc123",
             "tcp-md5-key=abc123", "authentication-key=abc123", "wpa-pre-shared-key=abc123",
             "psk=abc123", "ipsec-secret=abc123", "PASSWORD: abc123"):
    check("redacted: " + text, "abc123" not in redact(text))
check("double-quoted value fully masked", "b c" not in redact('password="a b c" group=full'))
check("single-quoted value fully masked", "b c" not in redact("secret='a b c' x=1"))
check("text after a quoted secret kept", "group=full" in redact('password="a b c" group=full'))
check("password in a longer word kept", redact("passwords=3") == "passwords=3")

print("%d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
