"""Secret guard. Pure functions: nothing is run, sent or stored here.

Secrets (passwords, pre-shared keys, private keys) must never travel through Claude, the
approval record, the plan text or the audit log. A command or plan step that sets one is
refused outright: an approval cannot fix it, because the secret would already be in the chat.
The owner sets the secret on the device (console, Winbox or their own SSH session) and then
carries on with the plan.

find_secret() returns a Finding, or None when nothing was found. It never raises and never
returns the secret value: the Finding holds only the property name and a fixed message.
This is a safety layer, not a guarantee: a secret hidden in a shape it does not know is
still caught by the classifier as Tier 3 and shown to the owner at approval.
"""
import re
from typing import NamedTuple

RULE = "secret-guard"


class Finding(NamedTuple):
    name: str
    reason: str
    shown: str
    code: str


_NAMES = (r"password|passwd|passphrase|secret|private-key|pre-?shared-key|psk|"
          r"md5-key|auth(?:entication)?-key|community")

# key=value, any platform: password=x, ipsec-secret=x, wpa-pre-shared-key=x, --password=x.
# The name must start a word (so "x.password=" and "mypsk=" still match, "passwordless=" does not).
_KV_RE = re.compile(r"(?<![A-Za-z0-9])([A-Za-z0-9_-]*?(?:%s))\s*=" % _NAMES, re.IGNORECASE)

# Windows: secret-carrying PowerShell parameters and "net user <name> <password>".
_PS_RE = re.compile(
    r"(?<![A-Za-z0-9_-])-(password|newpassword|oldpassword|passphrase|secret|token|apikey|"
    r"asplaintext|securestring)(?![A-Za-z0-9_-])", re.IGNORECASE)
_PS_CONVERT_RE = re.compile(r"(?<![A-Za-z0-9_-])convertto-securestring(?![A-Za-z0-9_-])",
                            re.IGNORECASE)
_NETUSER_RE = re.compile(r"(?<![A-Za-z0-9_-])net1?\s+user\s+\S+\s+(?!/)\S", re.IGNORECASE)

# Linux: commands whose whole purpose is to set a password.
_LINUX_START_RE = re.compile(
    r"(?:sudo\s+(?:-\S+\s+)*)?(?:passwd|chpasswd|htpasswd|smbpasswd|mkpasswd)(?![A-Za-z0-9_/.-])")
_LINUX_ANY_RE = re.compile(
    r"(?<![A-Za-z0-9_/.-])(chpasswd|htpasswd|smbpasswd)(?![A-Za-z0-9_/.-])")
_LINUX_USER_P_RE = re.compile(
    r"(?:sudo\s+(?:-\S+\s+)*)?(?:useradd|usermod|adduser)\s(?:.*\s)?(?:-p|--password)(?:\s|=|$)")

_MESSAGE = ("this command sets a credential (%s). Credentials are never sent through Claude or "
            "Trabasist: set it on the device yourself (console, Winbox or your own SSH "
            "session), then carry on. No approval request was filed.")


def _safe_code(name):
    """A label with no space, = or : in it, so redact() never garbles it in the audit log."""
    code = re.sub(r"[^A-Za-z0-9]+", "-", name).strip("-").lower()
    return code or "unnamed"


def _finding(name):
    code = _safe_code(name)
    return Finding(name, _MESSAGE % code, "[withheld by secret-guard rule: %s]" % code, code)


def find_secret(platform, command):
    """Return Finding(name, reason) if the command sets a secret, else None. Never raises."""
    if not isinstance(platform, str) or not isinstance(command, str):
        return None

    m = _KV_RE.search(command)
    if m:
        return _finding(m.group(1).lower() + "=")

    if platform == "windows":
        m = _PS_RE.search(command)
        if m:
            return _finding("-" + m.group(1))
        if _PS_CONVERT_RE.search(command):
            return _finding("ConvertTo-SecureString")
        if _NETUSER_RE.search(command):
            return _finding("net user <name> <password>")

    if platform == "linux":
        m = _LINUX_START_RE.match(command.lstrip())
        if m:
            return _finding("password command")
        m = _LINUX_ANY_RE.search(command)
        if m:
            return _finding(m.group(1))
        if _LINUX_USER_P_RE.match(command.lstrip()):
            return _finding("useradd/usermod -p")

    return None
