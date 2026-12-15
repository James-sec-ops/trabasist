"""Load the device inventory and credentials. Secrets are never printed or logged."""
import ipaddress
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import dotenv_values

from trabasist_server.tools.command_allowlist import PLATFORMS

PROJECT_ROOT = Path(__file__).resolve().parents[2]
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_LABEL_RE = re.compile(r"^[A-Z0-9_]{1,32}$")
_IFACE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$")
_HOST_RE = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")


TAGS = ("lab", "production")
DEFAULT_TAG = "production"


class InventoryError(ValueError):
    pass


@dataclass(frozen=True)
class Device:
    name: str
    address: str
    platform: str
    port: int
    credentials: str
    tag: str = DEFAULT_TAG
    change_mode: bool = False
    mgmt_interface: str = ""


@dataclass(frozen=True)
class Credentials:
    username: str
    password: str = field(repr=False)
    key_file: str = ""
    key_passphrase: str = field(default="", repr=False)


def env_path():
    return Path(os.environ.get("TRABASIST_ENV", PROJECT_ROOT / ".env"))


def inventory_path():
    return Path(os.environ.get("TRABASIST_DEVICES", PROJECT_ROOT / "devices.json"))


def _valid_address(value):
    if not isinstance(value, str):
        return False
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return bool(_HOST_RE.fullmatch(value))


def _parse_device(raw):
    if not isinstance(raw, dict):
        raise InventoryError("each device must be an object")
    name, address = raw.get("name"), raw.get("address")
    platform, label = raw.get("platform"), raw.get("credentials")
    port = raw.get("port", 22)
    if not isinstance(name, str) or not _NAME_RE.fullmatch(name):
        raise InventoryError(f"invalid device name: {name!r}")
    if not _valid_address(address):
        raise InventoryError(f"invalid address for {name}")
    if platform not in PLATFORMS:
        raise InventoryError(f"unsupported platform for {name}: {platform!r}")
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise InventoryError(f"invalid port for {name}")
    if not isinstance(label, str) or not _LABEL_RE.fullmatch(label):
        raise InventoryError(f"invalid credentials label for {name}")
    tag = raw.get("tag", DEFAULT_TAG)
    if not isinstance(tag, str) or tag not in TAGS:
        raise InventoryError(f"invalid tag for {name}: must be 'lab' or 'production'")
    change_mode = raw.get("change_mode", False)
    if not isinstance(change_mode, bool):
        raise InventoryError(f"invalid change_mode for {name}: must be true or false")
    mgmt_interface = raw.get("mgmt_interface", "")
    if not isinstance(mgmt_interface, str) or (mgmt_interface and not _IFACE_NAME_RE.fullmatch(mgmt_interface)):
        raise InventoryError(f"invalid mgmt_interface for {name}")
    return Device(name, address, platform, port, label, tag, change_mode, mgmt_interface)


def load_inventory(path=None):
    path = Path(path) if path else inventory_path()
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except FileNotFoundError:
        raise InventoryError("device inventory file not found")
    except json.JSONDecodeError:
        raise InventoryError("device inventory file is not valid JSON")
    devices = data.get("devices") if isinstance(data, dict) else None
    if not isinstance(devices, list):
        raise InventoryError("inventory must contain a 'devices' list")
    result = {}
    for raw in devices:
        dev = _parse_device(raw)
        if dev.name in result:
            raise InventoryError(f"duplicate device name: {dev.name}")
        result[dev.name] = dev
    return result


def _read_device_list(path):
    path = Path(path) if path else inventory_path()
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except FileNotFoundError:
        raise InventoryError("device inventory file not found")
    except json.JSONDecodeError:
        raise InventoryError("device inventory file is not valid JSON")
    devices = data.get("devices") if isinstance(data, dict) else None
    if not isinstance(devices, list):
        raise InventoryError("inventory must contain a 'devices' list")
    return devices


def load_inventory_report(path=None):
    """Load every valid device and report the bad ones instead of failing everything.

    Returns (devices, problems). devices maps name to Device. problems is a list of
    short messages. A device with an invalid field is skipped, never loaded with
    guessed values.
    """
    result, problems = {}, []
    for index, raw in enumerate(_read_device_list(path), start=1):
        try:
            dev = _parse_device(raw)
        except InventoryError as exc:
            problems.append(f"entry {index}: {str(exc)[:200]}")
            continue
        if dev.name in result:
            problems.append(f"entry {index}: duplicate device name: {dev.name}")
            continue
        result[dev.name] = dev
    return result, problems


def get_device(name, path=None):
    inv = load_inventory(path)
    if not isinstance(name, str) or name not in inv:
        raise InventoryError(f"device not in inventory: {name!r}")
    return inv[name]


def keys_dir():
    return Path(os.environ.get("TRABASIST_KEYS", Path.home() / ".trabasist" / "keys"))


def _check_key_file(label, value):
    try:
        p = Path(value)
        ok = p.is_absolute() and p.is_file()
        inside = ok and PROJECT_ROOT in p.resolve().parents
    except (OSError, ValueError):
        ok = inside = False
    if not ok:
        raise InventoryError(f"key file for {label} is missing or is not an absolute path")
    if inside:
        raise InventoryError(f"key file for {label} is inside the project folder; keep keys outside it")


def get_credentials(label):
    if not isinstance(label, str) or not _LABEL_RE.fullmatch(label):
        raise InventoryError("invalid credentials label")
    file_values = dotenv_values(env_path(), interpolate=False)
    user = os.environ.get(f"{label}_USERNAME") or file_values.get(f"{label}_USERNAME")
    password = os.environ.get(f"{label}_PASSWORD") or file_values.get(f"{label}_PASSWORD")
    key_file = os.environ.get(f"{label}_KEY_FILE") or file_values.get(f"{label}_KEY_FILE") or ""
    passphrase = os.environ.get(f"{label}_KEY_PASSPHRASE") or file_values.get(f"{label}_KEY_PASSPHRASE") or ""
    if key_file:
        _check_key_file(label, key_file)
    if not user or not (password or key_file):
        raise InventoryError(f"credentials for {label} are missing from .env")
    return Credentials(user, password or "", key_file, passphrase)
