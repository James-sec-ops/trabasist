"""File logic for manage_device: edit and remove entries in devices.json, .env and known_hosts.
No network, no prompts. Messages never contain passwords."""
import json
import re
from pathlib import Path

from dotenv import dotenv_values

from trabasist_server.tools.device_setup import (
    SetupError, _backup, _check_value, _quote, _write_atomic)
from trabasist_server.tools.hostkey_setup import _hostname_for
from trabasist_server.tools.inventory import (
    DEFAULT_TAG, InventoryError, _IFACE_NAME_RE, _LABEL_RE, _parse_device)

EDITABLE = ("address", "port", "tag", "change_mode", "mgmt_interface")
_DEFAULTS = {"port": 22, "tag": DEFAULT_TAG, "change_mode": False, "mgmt_interface": ""}


def parse_mgmt_interface(value):
    value = (value or "").strip()
    if value and not _IFACE_NAME_RE.fullmatch(value):
        raise SetupError("interface name: letters, digits, dots, underscores or hyphens (max 32), or leave it empty")
    return value


def _check_label(label):
    if not isinstance(label, str) or not _LABEL_RE.fullmatch(label):
        raise SetupError("invalid credentials label")


def _read(path):
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except FileNotFoundError:
        raise SetupError("device inventory file not found") from None
    except (json.JSONDecodeError, OSError):
        raise SetupError("device inventory file could not be read as JSON") from None
    devices = data.get("devices") if isinstance(data, dict) else None
    if not isinstance(devices, list):
        raise SetupError("inventory must contain a 'devices' list")
    return data


def _find(data, name):
    hits = [i for i, d in enumerate(data["devices"]) if isinstance(d, dict) and d.get("name") == name]
    if not hits:
        raise SetupError(f"device not in inventory: {name!r}")
    if len(hits) > 1:
        raise SetupError(f"device is listed more than once, fix devices.json by hand: {name!r}")
    return hits[0]


def _write_json(path, data):
    _write_atomic(Path(path), json.dumps(data, indent=2) + "\n")


def update_device_entry(path, name, changes):
    """Change address, port, tag, change_mode or mgmt_interface of one device.
    Returns (old_values, new_values) for the fields that really changed."""
    path = Path(path)
    unknown = set(changes) - set(EDITABLE)
    if unknown:
        raise SetupError("cannot change: " + ", ".join(sorted(unknown)))
    data = _read(path)
    i = _find(data, name)
    raw = data["devices"][i]
    new = dict(raw)
    for key, value in changes.items():
        if key == "mgmt_interface" and value == "":
            new.pop("mgmt_interface", None)
        else:
            new[key] = value
    try:
        _parse_device(new)
    except InventoryError as exc:
        raise SetupError(str(exc)) from None
    old_vals, new_vals = {}, {}
    for key in changes:
        before, after = raw.get(key, _DEFAULTS.get(key)), new.get(key, _DEFAULTS.get(key))
        if before != after:
            old_vals[key], new_vals[key] = before, after
    if not new_vals:
        return {}, {}
    _backup(path)
    data["devices"][i] = new
    _write_json(path, data)
    return old_vals, new_vals


def remove_device_entry(path, name):
    """Remove one device from the inventory. Returns the removed entry."""
    path = Path(path)
    data = _read(path)
    removed = data["devices"].pop(_find(data, name))
    _backup(path)
    _write_json(path, data)
    return removed


def _key_re(label):
    return re.compile(r"^\s*(?:export\s+)?" + re.escape(label) + r"_(?:USERNAME|PASSWORD)\s*=")


def set_credentials(path, label, username=None, password=None):
    """Replace the saved login for LABEL. None keeps the current value."""
    path = Path(path)
    _check_label(label)
    existing = dotenv_values(path, interpolate=False) if path.exists() else {}
    user = username if username is not None else existing.get(f"{label}_USERNAME")
    pw = password if password is not None else existing.get(f"{label}_PASSWORD")
    _check_value("username", user)
    _check_value("password", pw)
    text = path.read_text(encoding="utf-8-sig") if path.exists() else ""
    rx = _key_re(label)
    out = "".join(ln for ln in text.splitlines(keepends=True) if not rx.match(ln))
    if out and not out.endswith("\n"):
        out += "\n"
    out += f"{label}_USERNAME={_quote(user)}\n{label}_PASSWORD={_quote(pw)}\n"
    if path.exists():
        _backup(path)
    _write_atomic(path, out)


def remove_credentials(path, label):
    """Remove LABEL_USERNAME and LABEL_PASSWORD from .env. Returns True if any line was removed."""
    path = Path(path)
    _check_label(label)
    if not path.exists():
        return False
    rx = _key_re(label)
    lines = path.read_text(encoding="utf-8-sig").splitlines(keepends=True)
    kept = [ln for ln in lines if not rx.match(ln)]
    if len(kept) == len(lines):
        return False
    _backup(path)
    _write_atomic(path, "".join(kept))
    return True


def remove_host_key(path, address, port):
    """Remove the saved host key lines for exactly this address and port. Returns how many."""
    path = Path(path)
    if not path.is_file():
        return 0
    target = _hostname_for(address, port)
    out, removed = [], 0
    for ln in path.read_text(encoding="utf-8").splitlines(keepends=True):
        parts = ln.split()
        if len(parts) >= 3 and not parts[0].startswith(("#", "@", "|")):
            hosts = parts[0].split(",")
            if target in hosts:
                removed += 1
                rest = [h for h in hosts if h != target]
                if rest:
                    body = ln.lstrip()
                    out.append(",".join(rest) + body[len(parts[0]):])
                continue
        out.append(ln)
    if removed:
        _backup(path)
        _write_atomic(path, "".join(out))
    return removed
