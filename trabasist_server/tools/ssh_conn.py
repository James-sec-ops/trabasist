"""SSH connection to a device through Netmiko. Host keys are verified, never auto-accepted."""
import os
import re
import socket
from pathlib import Path

import paramiko
from netmiko import ConnectHandler
from netmiko.exceptions import NetmikoAuthenticationException, NetmikoTimeoutException

DEVICE_TYPES = {"linux": "linux"}
MAX_OUTPUT = 20000
# Fixed, internal strings (never built from user input).
_PROMPT_TEXT = "TBX> "
_PROMPT_RE = r"TBX> $"
_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_SET_PROMPT = "unset PROMPT_COMMAND; PS0=''; PS1='TBX> '; export SYSTEMD_COLORS=0 TERM=dumb\n"


class DeviceConnectionError(RuntimeError):
    """Connection or command failure. Messages never contain credentials."""


class HostKeyRefused(DeviceConnectionError):
    """The device's SSH host key is unknown or does not match known_hosts."""


def known_hosts_path():
    return Path(os.environ.get("TRABASIST_KNOWN_HOSTS", Path.home() / ".ssh" / "known_hosts"))


def _is_host_key_problem(exc):
    text = str(exc).lower()
    return ("known_hosts" in text or "badhostkey" in type(exc).__name__.lower()
            or "host key" in text or "does not match" in text)


_WIN_PREFIX = 'powershell.exe -NoProfile -NonInteractive -Command "'
def _load_key(path, passphrase):
    for cls in (paramiko.Ed25519Key, paramiko.RSAKey, paramiko.ECDSAKey):
        try:
            return cls.from_private_key_file(path, password=passphrase or None)
        except paramiko.PasswordRequiredException:
            raise DeviceConnectionError("the key file needs a passphrase")
        except (paramiko.SSHException, ValueError, OSError):
            continue
    raise DeviceConnectionError("the key file could not be read as an ed25519, RSA or ECDSA key, or the passphrase is wrong")


def _auth_args(creds):
    """Login arguments for paramiko. A device with a key file uses the key only, never the password."""
    key_file = getattr(creds, "key_file", "") or ""
    if key_file:
        pkey = _load_key(key_file, getattr(creds, "key_passphrase", ""))
        return {"pkey": pkey, "look_for_keys": False, "allow_agent": False}
    return {"password": creds.password, "look_for_keys": False, "allow_agent": False}


def _netmiko_auth(creds):
    key_file = getattr(creds, "key_file", "") or ""
    if not key_file:
        return {}
    passphrase = getattr(creds, "key_passphrase", "") or ""
    _load_key(key_file, passphrase)
    return {"use_keys": True, "key_file": key_file, "passphrase": passphrase or None, "password": ""}


_MAX_READ = MAX_OUTPUT * 4
# A fresh powershell.exe over SSH takes about 20 s for some cmdlets on the lab VM.
_WIN_MIN_TIMEOUT = 60


def _run_windows(device, creds, command_text, kh, timeout):
    """Windows OpenSSH: one plain exec channel, no prompt handling. Host keys are verified."""
    if not kh.is_file():
        raise HostKeyRefused("known_hosts file not found; connect once with ssh to trust the host")
    if any(ch in command_text for ch in '"\r\n\x00'):
        raise DeviceConnectionError("command text is not allowed")
    client = paramiko.SSHClient()
    client.load_host_keys(str(kh))
    client.set_missing_host_key_policy(paramiko.RejectPolicy())
    try:
        client.connect(device.address, port=device.port, username=creds.username,
                       **_auth_args(creds),
                       timeout=10, auth_timeout=15, banner_timeout=15)
        stdin, stdout, stderr = client.exec_command(_WIN_PREFIX + command_text + '"', timeout=timeout)
        stdin.close()
        raw = stdout.read(_MAX_READ)
        err = stderr.read(2000)
        status = stdout.channel.recv_exit_status()
    except DeviceConnectionError:
        raise
    except paramiko.AuthenticationException:
        raise DeviceConnectionError("authentication failed")
    except Exception as exc:
        if isinstance(exc, paramiko.BadHostKeyException) or _is_host_key_problem(exc):
            raise HostKeyRefused("host key not trusted or changed; verify the device, then trust it with ssh")
        if isinstance(exc, OSError):
            raise DeviceConnectionError("connection timed out or host unreachable")
        raise DeviceConnectionError(f"{type(exc).__name__} during SSH session")
    finally:
        client.close()
    text = _ANSI_RE.sub("", raw.decode("utf-8", errors="replace").replace("\r", "")).strip("\n")
    if status != 0:
        detail = err.decode("utf-8", errors="replace").replace("\r", "").strip()
        if detail.startswith("#< CLIXML"):
            detail = ""
        note = f"[exit code {status}" + (f": {detail[:300]}" if detail else "") + "]"
        text = f"{text}\n{note}" if text else note
    if len(text) > MAX_OUTPUT:
        text = text[:MAX_OUTPUT] + "\n[output truncated]"
    return text


_SUDO_PREFIX = "sudo -n -- "
_MAX_EXEC_LEN = 2000
_WIN_EXEC_TIMEOUT = 180


def windows_text_ok(command_text):
    """True if the text can reach PowerShell exactly as given through the cmd.exe SSH shell.

    A double quote would end the wrapper, cmd would expand a percent sign, and a trailing
    backslash would escape the closing quote.
    """
    return (isinstance(command_text, str) and '"' not in command_text
            and "%" not in command_text and not command_text.endswith("\\"))


def run_exec(device, creds, command_text, known_hosts=None, timeout=30, sudo=False):
    """Free-form command on a Linux or Windows device: one exec channel, no PTY, no prompt handling.

    The text is sent exactly as given. With sudo=True only the fixed prefix "sudo -n -- "
    is added, so sudo never prompts. This function does NOT classify or gate: the caller
    must have run the classifier, the policy gate and any approval check first.
    """
    if device.platform not in ("linux", "windows", "mikrotik"):
        raise DeviceConnectionError(f"platform not supported: {device.platform!r}")
    if not isinstance(sudo, bool):
        raise DeviceConnectionError("sudo must be true or false")
    if sudo and device.platform == "windows":
        raise DeviceConnectionError("sudo does not apply to Windows devices")
    if sudo and device.platform == "mikrotik":
        raise DeviceConnectionError("sudo does not apply to MikroTik devices")
    if (not isinstance(command_text, str) or not command_text
            or len(command_text) > _MAX_EXEC_LEN
            or any(ch in command_text for ch in "\r\n\x00")):
        raise DeviceConnectionError("command text is not allowed")
    kh = Path(known_hosts) if known_hosts else known_hosts_path()
    if not kh.is_file():
        raise HostKeyRefused("known_hosts file not found; connect once with ssh to trust the host")
    if device.platform == "windows":
        # The SSH shell is cmd.exe. A double quote would end the PowerShell wrapper, cmd would
        # expand a percent sign before PowerShell sees it, and a trailing backslash would
        # escape the closing quote. Refuse all three so the text that runs is the text approved.
        if not windows_text_ok(command_text):
            raise DeviceConnectionError("command text is not allowed")
        to_send = _WIN_PREFIX + command_text + '"'
        timeout = max(timeout, _WIN_EXEC_TIMEOUT)
    else:
        to_send = _SUDO_PREFIX + command_text if sudo else command_text

    client = paramiko.SSHClient()
    client.load_host_keys(str(kh))
    client.set_missing_host_key_policy(paramiko.RejectPolicy())
    status = None
    err = b""
    try:
        client.connect(device.address, port=device.port, username=creds.username,
                       **_auth_args(creds),
                       timeout=10, auth_timeout=15, banner_timeout=15)
        stdin, stdout, stderr = client.exec_command(to_send, timeout=timeout, get_pty=False)
        stdin.close()
        raw = stdout.read(_MAX_READ)
        if len(raw) >= _MAX_READ:
            stdout.channel.close()  # more output than we keep; do not wait for the command
        else:
            err = stderr.read(2000)
            status = stdout.channel.recv_exit_status()
    except DeviceConnectionError:
        raise
    except paramiko.AuthenticationException:
        raise DeviceConnectionError("authentication failed")
    except socket.timeout:
        raise DeviceConnectionError("command or connection timed out")
    except Exception as exc:
        if isinstance(exc, paramiko.BadHostKeyException) or _is_host_key_problem(exc):
            raise HostKeyRefused("host key not trusted or changed; verify the device, then trust it with ssh")
        if isinstance(exc, OSError):
            raise DeviceConnectionError("connection timed out or host unreachable")
        raise DeviceConnectionError(f"{type(exc).__name__} during SSH session")
    finally:
        client.close()

    out = _ANSI_RE.sub("", raw.decode("utf-8", errors="replace").replace("\r", "")).strip("\n")
    if len(out) > MAX_OUTPUT:
        out = out[:MAX_OUTPUT] + "\n[output truncated]"
    note = None
    if status is None:
        note = "[output cut at the read limit; exit code unknown]"
    elif status != 0:
        detail = err.decode("utf-8", errors="replace").replace("\r", "").strip()
        if detail.startswith("#< CLIXML"):
            detail = ""
        note = f"[exit code {status}" + (f": {detail[:300]}" if detail else "") + "]"
    if note:
        out = f"{out}\n{note}" if out else note
    return out


def run_command(device, creds, command_text, known_hosts=None, timeout=30):
    """Run one already-validated command and return its raw output text."""
    if device.platform == "windows":
        return _run_windows(device, creds, command_text,
                            Path(known_hosts) if known_hosts else known_hosts_path(),
                            max(timeout, _WIN_MIN_TIMEOUT))
    if device.platform == "mikrotik":
        # RouterOS: one exec channel, same host-key checks as run_exec.
        return run_exec(device, creds, command_text, known_hosts=known_hosts, timeout=timeout)

    device_type = DEVICE_TYPES.get(device.platform)
    if device_type is None:
        raise DeviceConnectionError(f"platform not supported: {device.platform!r}")
    kh = Path(known_hosts) if known_hosts else known_hosts_path()
    if not kh.is_file():
        raise HostKeyRefused("known_hosts file not found; connect once with ssh to trust the host")

    params = dict(
        device_type=device_type,
        host=device.address,
        port=device.port,
        username=creds.username,
        password=creds.password,
        ssh_strict=True,
        system_host_keys=False,
        alt_host_keys=True,
        alt_key_file=str(kh),
        use_keys=False,
        allow_agent=False,
        conn_timeout=10,
        auth_timeout=15,
        banner_timeout=15,
        timeout=timeout,
        fast_cli=False,
        session_log=None,
    )
    params.update(_netmiko_auth(creds))
    conn = None
    try:
        conn = ConnectHandler(**params)
        conn.write_channel(_SET_PROMPT)
        conn.read_until_pattern(_PROMPT_RE, read_timeout=15)
        out = conn.send_command(command_text, expect_string=_PROMPT_RE,
                                strip_prompt=False, read_timeout=timeout)
    except NetmikoAuthenticationException:
        raise DeviceConnectionError("authentication failed")
    except Exception as exc:
        if _is_host_key_problem(exc):
            raise HostKeyRefused("host key not trusted or changed; verify the device, then trust it with ssh")
        if isinstance(exc, NetmikoTimeoutException):
            raise DeviceConnectionError("connection timed out or host unreachable")
        raise DeviceConnectionError(f"{type(exc).__name__} during SSH session")
    finally:
        if conn is not None:
            try:
                conn.disconnect()
            except Exception:
                pass
    out = _ANSI_RE.sub("", out.replace("\r", ""))
    if out.endswith(_PROMPT_TEXT):
        out = out[: -len(_PROMPT_TEXT)]
    out = out.strip("\n")
    if len(out) > MAX_OUTPUT:
        out = out[:MAX_OUTPUT] + "\n[output truncated]"
    return out

