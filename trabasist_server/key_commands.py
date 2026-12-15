"""Terminal commands for SSH key login, called from manage_device.

Not an MCP tool and never registered in server.py. The private key stays in its file and is
never printed or audited. Audit wording avoids the words key, secret and password followed by
a space, = or :, because redact() would garble them."""
from dotenv import dotenv_values

from trabasist_server.tools import key_manage as km
from trabasist_server.tools.audit import write_audit
from trabasist_server.tools.command_allowlist import build_command
from trabasist_server.tools.device_setup import SetupError
from trabasist_server.tools.inventory import (
    Credentials, _check_key_file, env_path, inventory_path, load_inventory_report)
from trabasist_server.tools.ssh_conn import DeviceConnectionError, run_command


def _audit(out, device, action, summary):
    try:
        write_audit("manage_device", device, action, summary)
    except Exception:
        out("  (could not write the audit log)")


def _device(name):
    devices, _ = load_inventory_report(inventory_path())
    dev = devices.get(name)
    if dev is None:
        raise SetupError(f"device not in inventory, or its entry is invalid: {name}")
    return dev


def _verify(dev, user, key_path, out, action):
    """A test login with this key alone. Raises SetupError if it cannot be shown to work."""
    try:
        command = build_command(dev.platform, "uptime")
    except Exception:
        raise SetupError("there is no built-in test command for this platform, so the key cannot "
                         "be checked here; nothing was changed") from None
    try:
        _check_key_file(dev.credentials, key_path)
    except Exception as exc:
        raise SetupError(str(exc)) from None
    out("Testing a login with the key only (no password)...")
    try:
        output = run_command(dev, Credentials(user, "", key_path), command)
    except DeviceConnectionError as exc:
        _audit(out, dev.name, action, f"FAILED: test login with the pair: {exc}")
        raise SetupError(f"the test login with the key failed ({exc}); nothing was changed") from None
    out("Test login OK: " + (output.splitlines()[0] if output else "(no output)"))


def keygen(name, out):
    dev = _device(name)
    label = dev.credentials
    path, pub = km.generate_key(label)
    km.set_env_line(env_path(), label + "_KEY_PENDING", str(path))
    _audit(out, name, "keygen", "new ed25519 pair created; inactive until activate-key passes")
    out(f"Created a new key pair for {name}.")
    out(f"  Private key (stays on this PC, never shown): {path}")
    out(f"  Public key: {pub}")
    out("")
    if dev.platform == "linux":
        out("Install the public key on the device. On the device, as the Trabasist account, run:")
        out("  mkdir -p ~/.ssh && chmod 700 ~/.ssh")
        out(f"  echo '{pub}' >> ~/.ssh/authorized_keys")
        out("  chmod 600 ~/.ssh/authorized_keys")
    else:
        out("Install the public key on the device by your own method (not verified for this platform yet).")
    out("")
    out(f"Then run:  python -m trabasist_server.manage_device activate-key {name}")
    out("Nothing changes until a test login with the new key passes. The saved password stays as it is.")
    return 0


def activate(name, out):
    dev = _device(name)
    label = dev.credentials
    vals = dotenv_values(env_path(), interpolate=False)
    pending = vals.get(label + "_KEY_PENDING")
    user = vals.get(label + "_USERNAME")
    if not pending:
        raise SetupError("there is no pending key for this device; run keygen first")
    if not user:
        raise SetupError("the saved username for this device is missing from .env")
    _verify(dev, user, pending, out, "activate-key")
    old = vals.get(label + "_KEY_FILE")
    km.activate_pending_key(env_path(), label)
    _audit(out, name, "activate-key", "login switched to the new pair after a passing test login")
    out(f"Done. {name} now logs in with the new key only.")
    if old:
        out(f"The previous private key file is still on disk: {old}")
        out("Remove its public half from the device's authorized_keys, then delete the file when you are ready.")
    return 0


def drop_password(name, ask, out):
    dev = _device(name)
    label = dev.credentials
    vals = dotenv_values(env_path(), interpolate=False)
    key = vals.get(label + "_KEY_FILE")
    user = vals.get(label + "_USERNAME")
    if not key:
        raise SetupError("this device has no active key; run keygen and activate-key first")
    if not vals.get(label + "_PASSWORD"):
        raise SetupError("there is no stored password for this device")
    out(f"This removes the stored password for {name} from .env. The device will then accept only the key.")
    out("If the key stops working you would have to set a password again from the device and in .env.")
    if ask(f"Type the device name ({name}) to confirm: ").strip() != name:
        raise SetupError("not confirmed; nothing was changed")
    _verify(dev, user, key, out, "drop-password")
    km.drop_env_lines(env_path(), [label + "_PASSWORD"])
    _audit(out, name, "drop-password", "switched this device to pair-only login")
    out("Done. The stored password was removed from .env.")
    return 0
