"""manage_device: list, edit and remove devices.

Run from PowerShell:
    python -m trabasist_server.manage_device list
    python -m trabasist_server.manage_device edit NAME
    python -m trabasist_server.manage_device remove NAME

Command-line tool only. It is NOT an MCP tool and is never registered in server.py,
so an AI client cannot call it. Tag, change mode and the saved login can only be
changed here. Passwords are typed hidden, go only into .env and are never printed
or audited.
"""
import getpass
import sys

from trabasist_server.add_device import _address, _audit_test_login, _confirm_host_key, _port
from trabasist_server.tools.audit import write_audit
from trabasist_server.tools.command_allowlist import build_command
from trabasist_server.tools.device_manage import (
    parse_mgmt_interface, remove_credentials, remove_device_entry, remove_host_key,
    set_credentials, update_device_entry)
from trabasist_server.tools.device_setup import SetupError, _check_value
from trabasist_server.tools.hostkey_setup import HostKeyError, trust_host_key
from trabasist_server.tools.inventory import (
    InventoryError, TAGS, env_path, get_credentials, inventory_path,
    load_inventory, load_inventory_report)
from trabasist_server.tools.ssh_conn import DeviceConnectionError, known_hosts_path, run_command

from trabasist_server import key_commands as kc

USAGE = "Usage: python -m trabasist_server.manage_device list | edit NAME | remove NAME | keygen NAME | activate-key NAME | drop-password NAME"
_MODES = {"on": True, "yes": True, "true": True, "off": False, "no": False, "false": False}


def _audit(out, device, action, summary):
    # Wording rule: avoid the words secret, password and token followed by a space, = or :
    try:
        write_audit("manage_device", device, action, summary)
    except Exception:
        out("  (could not write the audit log)")


def _tag(value):
    if value.lower() not in TAGS:
        raise ValueError("choose lab or production")
    return value.lower()


def _mode(value):
    if value.lower() not in _MODES:
        raise ValueError("answer on or off")
    return _MODES[value.lower()]


def _mgmt(value):
    return "" if value == "-" else parse_mgmt_interface(value)


def _keep(ask, prompt, current, shown, convert, out, tries=3):
    for _ in range(tries):
        raw = ask(f"{prompt} [{shown}]: ").strip()
        if raw == "":
            return current
        try:
            return convert(raw)
        except ValueError as exc:
            out(f"  {exc}")
    raise SetupError("too many invalid answers")


def _new_password(ask_secret, out, tries=3):
    first = ask_secret("New password (hidden, Enter keeps the current one): ")
    if first == "":
        return None
    for attempt in range(tries):
        second = ask_secret("Repeat password: ")
        if first == second:
            _check_value("password", first)
            return first
        out("  passwords do not match")
        if attempt < tries - 1:
            first = ask_secret("New password (hidden): ")
    raise SetupError("the saved login was not changed")


def _v(value):
    return "none" if value == "" else value


def _login_kind(device):
    # Shows only the kind of login. Never a password and never a key path.
    try:
        creds = get_credentials(device.credentials)
    except Exception:
        return "missing"
    if creds.key_file and creds.password:
        return "key+password"
    if creds.key_file:
        return "key"
    return "password"


def _show_list(out):
    devices, problems = load_inventory_report(inventory_path())
    if not devices and not problems:
        out("No devices in the inventory.")
        return 0
    out(f"{'NAME':<20} {'ADDRESS':<20} {'PORT':>5}  {'PLATFORM':<8}  {'TAG':<10} {'CHANGE':<6} {'LOGIN':<13} MGMT")
    for d in devices.values():
        mode = "on" if d.change_mode else "off"
        out(f"{d.name:<20} {d.address:<20} {d.port:>5}  {d.platform:<8}  {d.tag:<10} {mode:<6} {_login_kind(d):<13} {d.mgmt_interface or '-'}")
    for p in problems:
        out("PROBLEM " + p)
    return 0


def _test_login(name, out):
    device = load_inventory(inventory_path())[name]
    try:
        command_text = build_command(device.platform, "uptime")
    except Exception:
        out("No built-in test command for this platform. Run a read-only check from chat instead.")
        return 0
    try:
        output = run_command(device, get_credentials(device.credentials), command_text)
    except (DeviceConnectionError, InventoryError) as exc:
        _audit_test_login(out, name, command_text, f"FAILED: {exc}")
        out(f"Test login failed: {exc}")
        return 1
    _audit_test_login(out, name, command_text, "OK")
    out("Test login OK: " + (output.splitlines()[0] if output else "(no output)"))
    return 0


def _edit(name, ask, ask_secret, out):
    devices, _ = load_inventory_report(inventory_path())
    dev = devices.get(name)
    if dev is None:
        raise SetupError(f"device not in inventory, or its entry is invalid: {name}")
    out(f"Editing {name} ({dev.platform}). Press Enter to keep a value.")
    address = _keep(ask, "IP address or hostname", dev.address, dev.address, _address, out)
    port = _keep(ask, "SSH port", dev.port, dev.port, _port, out)
    tag = _keep(ask, "Tag (lab or production)", dev.tag, dev.tag, _tag, out)
    mode = _keep(ask, "Change mode (on or off)", dev.change_mode,
                 "on" if dev.change_mode else "off", _mode, out)
    mgmt = dev.mgmt_interface
    if dev.platform == "mikrotik":
        mgmt = _keep(ask, "Management port that carries the session ('-' clears)",
                     mgmt, mgmt or "none", _mgmt, out)
    new_user = new_pw = None
    if ask("Change the saved login (username or password)? [no]: ").strip().lower() == "yes":
        user = ask("New username (Enter keeps the current one): ").strip()
        if user:
            _check_value("username", user)
            new_user = user
        new_pw = _new_password(ask_secret, out)
    wanted = (("address", address), ("port", port), ("tag", tag),
              ("change_mode", mode), ("mgmt_interface", mgmt))
    changes = {k: v for k, v in wanted if v != getattr(dev, k)}
    login_changed = new_user is not None or new_pw is not None
    if not changes and not login_changed:
        out("Nothing to change.")
        return 0

    risky = []
    if tag == "lab" and dev.tag != "lab":
        risky.append("tagged lab")
    if mode and not dev.change_mode:
        risky.append("change mode turned on")
    if risky:
        out(f"{name} will be " + " and ".join(risky) + ".")
        out("On a lab device with change mode on, Tier 2 changes (configuration, service restarts)")
        out("run without asking you. Tier 3 commands still need your approval.")
        if ask(f"Type the device name ({name}) to confirm: ").strip() != name:
            raise SetupError("not confirmed; nothing was saved")

    if "address" in changes or "port" in changes:
        out("The address or port changed. Reading the host key there (no login yet)...")
        key, needs_saving = _confirm_host_key(address, port, ask, out)
        if needs_saving:
            trust_host_key(known_hosts_path(), address, port, key)
            out("Host key saved.")

    old_vals, new_vals = update_device_entry(inventory_path(), name, changes) if changes else ({}, {})
    if login_changed:
        set_credentials(env_path(), dev.credentials, new_user, new_pw)
    parts = [f"{k} {_v(old_vals[k])} -> {_v(new_vals[k])}" for k in new_vals]
    if login_changed:
        parts.append("login changed")
    summary = "; ".join(parts)
    _audit(out, name, "edit", summary)
    out(f"Saved: {summary}.")

    if (({"address", "port"} & set(changes)) or login_changed) and \
            ask("Run a test login now? [yes]: ").strip().lower() in ("", "yes"):
        return _test_login(name, out)
    return 0


def _remove(name, ask, out):
    devices, problems = load_inventory_report(inventory_path())
    dev = devices.get(name)
    if dev is None:
        raise SetupError(f"device not in inventory, or its entry is invalid: {name}")
    others = [d for n, d in devices.items() if n != name]
    keep_login = bool(problems) or any(d.credentials == dev.credentials for d in others)
    keep_key = bool(problems) or any((d.address, d.port) == (dev.address, dev.port) for d in others)
    why = "an invalid inventory entry might use it" if problems else "another device uses it"
    out(f"Remove {name} ({dev.platform}, {dev.address}:{dev.port}, tag {dev.tag}).")
    out("This will:")
    out("  - remove it from devices.json")
    if keep_login:
        out(f"  - KEEP its saved login in .env ({why})")
    else:
        out(f"  - remove its saved login from .env ({dev.credentials}_USERNAME and {dev.credentials}_PASSWORD)")
    if keep_key:
        out(f"  - KEEP the saved host key ({why})")
    else:
        out("  - remove its saved host key")
    out("Cases and the audit log are kept. The .bak files keep the previous copy, including the old")
    out("login. Delete them by hand if you want it gone.")
    if ask(f"Type the device name ({name}) to confirm: ").strip() != name:
        raise SetupError("not confirmed; nothing was removed")
    remove_device_entry(inventory_path(), name)
    login_removed = False if keep_login else remove_credentials(env_path(), dev.credentials)
    keys_removed = 0 if keep_key else remove_host_key(known_hosts_path(), dev.address, dev.port)
    summary = (f"removed {dev.address}:{dev.port} tag {dev.tag}; "
               f"login lines removed: {'yes' if login_removed else 'no'}; host key lines removed: {keys_removed}")
    _audit(out, name, "remove", summary)
    out(f"Removed {name}.")
    return 0


def run_manage(argv, ask=input, ask_secret=getpass.getpass, out=print):
    try:
        if len(argv) == 1 and argv[0] == "list":
            return _show_list(out)
        if len(argv) == 2 and argv[0] == "edit":
            return _edit(argv[1], ask, ask_secret, out)
        if len(argv) == 2 and argv[0] == "keygen":
            return kc.keygen(argv[1], out)
        if len(argv) == 2 and argv[0] == "activate-key":
            return kc.activate(argv[1], out)
        if len(argv) == 2 and argv[0] == "drop-password":
            return kc.drop_password(argv[1], ask, out)
        if len(argv) == 2 and argv[0] == "remove":
            return _remove(argv[1], ask, out)
        out(USAGE)
        return 2
    except (SetupError, HostKeyError, InventoryError) as exc:
        out(f"Stopped: {exc}")
        return 1
    except (KeyboardInterrupt, EOFError):
        out("Cancelled.")
        return 1


def main():
    sys.exit(run_manage(sys.argv[1:]))


if __name__ == "__main__":
    main()
