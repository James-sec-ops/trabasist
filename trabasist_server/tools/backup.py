# Phase 5 step 4: pre-change backup.
#
# Before the first change on a device in a session, Trabasist saves a backup on the device itself.
# If the backup fails, the change is not run (and no approval is used up).
#
#   * One fixed definition per platform. Each command is built from a fixed template; only the
#     timestamp (digits) varies. Before sending, each text is matched against a strict pattern of
#     its template. These are the only commands Trabasist sends that the classifier does not rule
#     on: if anyone sends the same text free-form it is Tier 3.
#   * Once per device per server session. A failed backup is never remembered, so it is retried.
#   * The backup stays on the device. Nothing from it goes into the chat. Old backups are never
#     deleted here (deleting is Tier 3).
import re
import threading
import time
from typing import NamedTuple, Optional

from trabasist_server.redact import redact
from trabasist_server.tools import ssh_conn
from trabasist_server.tools.audit import write_audit
from trabasist_server.tools.inventory import InventoryError, get_credentials

TOOL = "pre_change_backup"
_TS = "{ts}"
_TS_RE = "[0-9]{8}-[0-9]{6}"
_sleep = time.sleep


class BackupResult(NamedTuple):
    ok: bool
    detail: str
    name: Optional[str]


def _step(cmd, sudo=False, timeout=60, expect=(), errors=False, tries=1):
    return {"cmd": cmd, "sudo": sudo, "timeout": timeout, "expect": tuple(expect),
            "errors": errors, "tries": tries}


_LIN = "/var/backups/trabasist"
_WIN_DIR = r"C:\ProgramData\Trabasist\backups"
_WIN_ENV = "$ErrorActionPreference = 'Stop'; "

# Step 1: the fast part. Every file written for this timestamp must be non-empty.
_WIN_CORE = "".join((
    _WIN_ENV,
    "New-Item -ItemType Directory -Force -Path " + _WIN_DIR + " | Out-Null; ",
    "ipconfig /all | Out-File -FilePath " + _WIN_DIR + r"\ipconfig-{ts}.txt; ",
    "netsh advfirewall export " + _WIN_DIR + r"\firewall-{ts}.wfw | Out-Null; ",
    "if ($LASTEXITCODE -ne 0) { throw 'firewall export failed' }; ",
    "Get-Service | Select-Object Name,Status,StartType | Out-File -FilePath "
    + _WIN_DIR + r"\services-{ts}.txt; ",
    "foreach ($f in Get-ChildItem -Path " + _WIN_DIR + r" -Filter *-{ts}.*) ",
    "{ if ($f.Length -eq 0) { throw 'empty backup file' } }; ",
    "Write-Output BACKUP-CORE-OK-{ts}",
))

# Step 2: Get-WindowsFeature can take minutes the first time after the machine starts.
_WIN_FEATURES = "".join((
    _WIN_ENV,
    "Get-WindowsFeature | Select-Object Name,InstallState | Out-File -FilePath "
    + _WIN_DIR + r"\features-{ts}.txt; ",
    "if ((Get-Item " + _WIN_DIR + r"\features-{ts}.txt).Length -eq 0) ",
    "{ throw 'empty features file' }; ",
    "Write-Output BACKUP-FEATURES-OK-{ts}",
))

_STEPS = {
    "linux": (
        _step("mkdir -p -m 700 " + _LIN, sudo=True),
        _step("tar czf " + _LIN + "/etc-{ts}.tgz /etc", sudo=True, timeout=180),
        _step("chmod 600 " + _LIN + "/etc-{ts}.tgz", sudo=True),
        _step("test -s " + _LIN + "/etc-{ts}.tgz", sudo=True),
    ),
    "windows": (
        _step(_WIN_CORE, timeout=180, expect=("BACKUP-CORE-OK-{ts}",)),
        _step(_WIN_FEATURES, timeout=600, expect=("BACKUP-FEATURES-OK-{ts}",)),
    ),
    "mikrotik": (
        _step("/export file=trabasist-{ts}", errors=True),
        _step("/system backup save name=trabasist-{ts}", errors=True),
        _step("/file print", tries=3, expect=("trabasist-{ts}.rsc", "trabasist-{ts}.backup")),
    ),
}

_NAMES = {
    "linux": _LIN + "/etc-{ts}.tgz",
    "windows": _WIN_DIR + r"\*-{ts}.*",
    "mikrotik": "trabasist-{ts}.rsc and trabasist-{ts}.backup",
}

# Words RouterOS prints when a command did not work (it often still exits with status 0).
_ERROR_WORDS = ("failure", "bad command", "expected end of command", "syntax error",
                "no such item", "invalid value", "input does not match",
                "not enough permissions", "ambiguous")
_NOTE_RE = re.compile(r"\[(exit code -?[0-9]+[^\]]*|output cut at the read limit[^\]]*)\]\s*\Z")


def _compile(template):
    return re.compile(re.escape(template).replace(re.escape(_TS), _TS_RE))


_PATTERNS = {platform: tuple(_compile(s["cmd"]) for s in steps)
             for platform, steps in _STEPS.items()}

_LOCK = threading.Lock()
_DONE = {}


def is_backup_command(platform, text):
    """True only for the exact text of one of Trabasist's own backup commands."""
    patterns = _PATTERNS.get(platform) if isinstance(platform, str) else None
    return bool(patterns) and isinstance(text, str) and any(p.fullmatch(text) for p in patterns)


def _audit(dev, command, summary):
    try:
        return write_audit(TOOL, getattr(dev, "name", "?"), command, summary,
                           rule="backup:fixed", decision="allow")
    except Exception:
        return None


def _fail(dev, detail, command="pre-change backup"):
    _audit(dev, command, "FAILED: " + detail)
    return BackupResult(False, detail, None)


def _check(step, out, ts):
    text = out or ""
    if _NOTE_RE.search(text):
        return "the command reported an error: " + redact(text[-200:]).strip()
    if step["errors"]:
        low = text.lower()
        for word in _ERROR_WORDS:
            if word in low:
                return "the device reported: " + redact(text[-200:]).strip()
    for wanted in step["expect"]:
        if wanted.replace(_TS, ts) not in text:
            return "expected text not found in the output: " + wanted.replace(_TS, ts)
    return None


def ensure_backup(dev):
    """Take the pre-change backup of dev if none was taken this session. Never raises."""
    platform = getattr(dev, "platform", None)
    steps = _STEPS.get(platform)
    if steps is None:
        return _fail(dev, "no backup is defined for %s devices" % platform)
    key = (getattr(dev, "name", None), getattr(dev, "address", None), getattr(dev, "port", None))
    with _LOCK:
        done = _DONE.get(key)
        if done is not None:
            return BackupResult(True, "already taken in this session", done)
        ts = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
        try:
            creds = get_credentials(getattr(dev, "credentials", None))
        except InventoryError as exc:
            return _fail(dev, "credentials unavailable: %s" % exc)
        total = len(steps)
        for number, step in enumerate(steps, start=1):
            text = step["cmd"].replace(_TS, ts)
            if not is_backup_command(platform, text):
                return _fail(dev, "internal error: step %d is not a recognised backup command" % number)
            why = None
            for attempt in range(step["tries"]):
                if attempt:
                    _sleep(2)
                try:
                    out = ssh_conn.run_exec(dev, creds, text, sudo=step["sudo"],
                                            timeout=step["timeout"])
                except ssh_conn.DeviceConnectionError as exc:
                    why = str(exc)
                    break
                why = _check(step, out, ts)
                if why is None:
                    break
            if why is not None:
                return _fail(dev, "step %d of %d failed: %s" % (number, total, why), text)
            _audit(dev, text, "BACKUP step %d of %d ok" % (number, total))
        name = _NAMES[platform].replace(_TS, ts)
        _DONE[key] = name
        _audit(dev, "pre-change backup", "BACKUP OK: " + name)
        return BackupResult(True, "backup taken", name)
