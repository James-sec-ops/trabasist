"""File logic for SSH key login. Key files live outside the project; .env only holds their path."""
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from dotenv import dotenv_values

from trabasist_server.tools.device_setup import SetupError, _backup, _quote, _write_atomic
from trabasist_server.tools.inventory import _LABEL_RE, PROJECT_ROOT, keys_dir

_NAME_RE = re.compile(r"^[A-Z0-9_]{1,48}$")


def _check_label(label):
    if not isinstance(label, str) or not _LABEL_RE.fullmatch(label):
        raise SetupError("invalid credentials label")


def _line_re(names):
    return re.compile(r"^\s*(?:export\s+)?(?:" + "|".join(re.escape(n) for n in names) + r")\s*=")


def set_env_line(path, name, value):
    """Set one NAME=value line in .env, replacing any existing line for NAME."""
    path = Path(path)
    if not _NAME_RE.fullmatch(name):
        raise SetupError("invalid setting name")
    if not isinstance(value, str) or not value or any(ch in value for ch in "\r\n\x00"):
        raise SetupError("invalid value")
    text = path.read_text(encoding="utf-8-sig") if path.exists() else ""
    rx = _line_re([name])
    out = "".join(ln for ln in text.splitlines(keepends=True) if not rx.match(ln))
    if out and not out.endswith("\n"):
        out += "\n"
    out += f"{name}={_quote(value)}\n"
    if path.exists():
        _backup(path)
    _write_atomic(path, out)


def drop_env_lines(path, names):
    """Remove the lines for these names from .env. Returns how many lines were removed."""
    path = Path(path)
    if not path.exists():
        return 0
    for n in names:
        if not _NAME_RE.fullmatch(n):
            raise SetupError("invalid setting name")
    rx = _line_re(names)
    lines = path.read_text(encoding="utf-8-sig").splitlines(keepends=True)
    kept = [ln for ln in lines if not rx.match(ln)]
    removed = len(lines) - len(kept)
    if removed:
        _backup(path)
        _write_atomic(path, "".join(kept))
    return removed


def generate_key(label):
    """Create an ed25519 key pair outside the project. Returns (private key path, public key text)."""
    _check_label(label)
    folder = keys_dir()
    resolved = folder.resolve()
    if resolved == PROJECT_ROOT or PROJECT_ROOT in resolved.parents:
        raise SetupError("the keys folder must be outside the project folder")
    folder.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    path = folder / f"{label.lower()}_ed25519_{stamp}"
    pub_path = Path(str(path) + ".pub")
    if path.exists() or pub_path.exists():
        raise SetupError("a key with this name already exists; wait a second and try again")
    try:
        done = subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "trabasist-" + label.lower(), "-f", str(path)],
            capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        raise SetupError("ssh-keygen could not be run") from None
    if done.returncode != 0 or not path.is_file() or not pub_path.is_file():
        raise SetupError("ssh-keygen failed")
    return path, pub_path.read_text(encoding="utf-8").strip()


def activate_pending_key(env, label):
    """Make the pending key the active one and remove the pending line."""
    _check_label(label)
    pending = dotenv_values(env, interpolate=False).get(f"{label}_KEY_PENDING")
    if not pending:
        raise SetupError("there is no pending key for this device")
    set_env_line(env, f"{label}_KEY_FILE", pending)
    drop_env_lines(env, [f"{label}_KEY_PENDING"])
