"""Phase 7: SSH key login, with fake SSH clients."""
import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import time
import types
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import paramiko  # noqa: E402
from dotenv import dotenv_values  # noqa: E402
from trabasist_server import key_commands as kc  # noqa: E402
from trabasist_server import manage_device as mm  # noqa: E402
from trabasist_server.db import db_path  # noqa: E402
from trabasist_server.tools import key_manage as km  # noqa: E402
from trabasist_server.tools import ssh_conn  # noqa: E402
from trabasist_server.tools.device_setup import SetupError, add_credentials  # noqa: E402
from trabasist_server.tools.inventory import (  # noqa: E402
    Credentials, InventoryError, PROJECT_ROOT, env_path, get_credentials, inventory_path)

passed = failed = 0
PW = "pw-test-value-1"


def check(name, ok):
    global passed, failed
    if ok:
        passed += 1
        print("PASS", name)
    else:
        failed += 1
        print("FAIL", name)


REAL = [inventory_path(), env_path(), ssh_conn.known_hosts_path(), db_path()]


def digest():
    return [hashlib.sha256(p.read_bytes()).hexdigest() if p.exists() else None for p in REAL]


real_before = digest()


def fresh():
    d = Path(tempfile.mkdtemp())
    os.environ["TRABASIST_DEVICES"] = str(d / "devices.json")
    os.environ["TRABASIST_ENV"] = str(d / ".env")
    os.environ["TRABASIST_KNOWN_HOSTS"] = str(d / "known_hosts")
    os.environ["TRABASIST_DB"] = str(d / "trabasist.db")
    os.environ["TRABASIST_KEYS"] = str(d / "keys")
    (d / "devices.json").write_text(json.dumps({"devices": [
        {"name": "kali-lab", "address": "127.0.0.1", "platform": "linux", "port": 2222,
         "credentials": "KALI_LAB", "tag": "lab", "change_mode": True}]}), encoding="utf-8")
    add_credentials(d / ".env", "KALI_LAB", "tsread", PW)
    (d / "known_hosts").write_text("[127.0.0.1]:2222 ssh-ed25519 AAAAfake\n", encoding="utf-8")
    return d


def refused_inv(label, fn):
    try:
        fn()
        check(label, False)
    except InventoryError:
        check(label, True)


# ---- credentials and key files
d = fresh()
env = env_path()
c0 = get_credentials("KALI_LAB")
check("password login is unchanged", c0.password == PW and c0.key_file == "" and c0.key_passphrase == "")
path, pub = km.generate_key("KALI_LAB")
check("key pair created outside the project", path.is_file() and PROJECT_ROOT not in path.resolve().parents)
check("public half returned, private half not", pub.startswith("ssh-ed25519 ") and "PRIVATE" not in pub)
check("private file is an OpenSSH key", "OPENSSH PRIVATE KEY" in path.read_text(encoding="utf-8"))
time.sleep(1.1)
path2, _ = km.generate_key("KALI_LAB")
check("a second key gets its own file", path2 != path and path2.is_file())
km.set_env_line(env, "KALI_LAB_KEY_FILE", str(path))
c1 = get_credentials("KALI_LAB")
check("key file read next to the password", c1.key_file == str(path) and c1.password == PW)
km.set_env_line(env, "KALI_LAB_KEY_FILE", str(path2))
check("setting a line replaces it", env.read_text(encoding="utf-8").count("KALI_LAB_KEY_FILE=") == 1
      and get_credentials("KALI_LAB").key_file == str(path2))
check("other lines kept", dotenv_values(env, interpolate=False)["KALI_LAB_USERNAME"] == "tsread")
check("dropping the password removes one line", km.drop_env_lines(env, ["KALI_LAB_PASSWORD"]) == 1)
c2 = get_credentials("KALI_LAB")
check("a key alone is enough", c2.password == "" and c2.key_file == str(path2))
km.set_env_line(env, "KALI_LAB_KEY_FILE", "keys/relative")
refused_inv("relative key path refused", lambda: get_credentials("KALI_LAB"))
km.set_env_line(env, "KALI_LAB_KEY_FILE", str(d / "nope"))
refused_inv("missing key file refused", lambda: get_credentials("KALI_LAB"))
km.set_env_line(env, "KALI_LAB_KEY_FILE", str(ROOT / "run_tests.py"))
refused_inv("key file inside the project refused", lambda: get_credentials("KALI_LAB"))
km.drop_env_lines(env, ["KALI_LAB_KEY_FILE"])
refused_inv("no key and no password refused", lambda: get_credentials("KALI_LAB"))
try:
    km.set_env_line(env, "bad name", "x")
    check("bad setting name refused", False)
except SetupError:
    check("bad setting name refused", True)

# ---- login arguments
d = fresh()
path, pub = km.generate_key("KALI_LAB")
a = ssh_conn._auth_args(Credentials("u", PW))
check("password creds give a password and no key",
      a.get("password") == PW and "pkey" not in a and a["look_for_keys"] is False and a["allow_agent"] is False)
a = ssh_conn._auth_args(Credentials("u", "", str(path)))
check("key creds give a key and no password",
      isinstance(a["pkey"], paramiko.Ed25519Key) and "password" not in a
      and a["look_for_keys"] is False and a["allow_agent"] is False)
a = ssh_conn._auth_args(Credentials("u", PW, str(path)))
check("with both, the key is used and the password is not sent", "pkey" in a and "password" not in a)
bad = d / "notakey"
bad.write_text("hello", encoding="utf-8")
try:
    ssh_conn._auth_args(Credentials("u", "", str(bad)))
    check("a text file is not a key", False)
except ssh_conn.DeviceConnectionError:
    check("a text file is not a key", True)
subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "testphrase-123", "-f", str(d / "pk")], check=True)
try:
    ssh_conn._auth_args(Credentials("u", "", str(d / "pk")))
    check("a protected key without its passphrase is refused", False)
except ssh_conn.DeviceConnectionError as exc:
    check("a protected key without its passphrase is refused", "passphrase" in str(exc))
a = ssh_conn._auth_args(Credentials("u", "", str(d / "pk"), "testphrase-123"))
check("a protected key opens with its passphrase", isinstance(a["pkey"], paramiko.Ed25519Key))
try:
    ssh_conn._auth_args(Credentials("u", "", str(d / "pk"), "wrong-phrase"))
    check("a wrong passphrase is refused", False)
except ssh_conn.DeviceConnectionError:
    check("a wrong passphrase is refused", True)
check("netmiko gets no key settings for a password login", ssh_conn._netmiko_auth(Credentials("u", PW)) == {})
n = ssh_conn._netmiko_auth(Credentials("u", "", str(path)))
check("netmiko gets key settings for a key login",
      n["use_keys"] is True and n["key_file"] == str(path) and n["password"] == "")

# ---- the real connect paths, with a fake paramiko client
seen = {}


class FakeIn:
    def close(self):
        pass


class FakeChan:
    def recv_exit_status(self):
        return 0


class FakeOut:
    channel = FakeChan()

    def read(self, n):
        return b"up 1 day\n"


class FakeClient:
    def load_host_keys(self, p):
        pass

    def set_missing_host_key_policy(self, p):
        pass

    def connect(self, host, **kw):
        seen.clear()
        seen.update(kw)

    def exec_command(self, cmd, timeout=None, get_pty=False):
        return FakeIn(), FakeOut(), FakeOut.__new__(FakeOut)

    def close(self):
        pass


real_client = paramiko.SSHClient
paramiko.SSHClient = FakeClient
kh = d / "known_hosts"
ldev = types.SimpleNamespace(name="x", platform="linux", address="127.0.0.1", port=2222)
wdev = types.SimpleNamespace(name="w", platform="windows", address="127.0.0.1", port=2223)
try:
    out = ssh_conn.run_exec(ldev, Credentials("u", "", str(path)), "uptime", known_hosts=kh)
    check("run_exec logs in with the key only", out == "up 1 day" and "pkey" in seen and "password" not in seen)
    out = ssh_conn.run_exec(ldev, Credentials("u", PW), "uptime", known_hosts=kh)
    check("run_exec still logs in with a password", seen.get("password") == PW and "pkey" not in seen)
    out = ssh_conn.run_command(wdev, Credentials("u", "", str(path)), "Get-Date", known_hosts=kh)
    check("the Windows path logs in with the key only", out == "up 1 day" and "pkey" in seen and "password" not in seen)
    try:
        ssh_conn.run_exec(ldev, Credentials("u", "", str(bad)), "uptime", known_hosts=kh)
        check("a bad key file gives a clear error", False)
    except ssh_conn.DeviceConnectionError as exc:
        check("a bad key file gives a clear error", "key file" in str(exc) and "during SSH session" not in str(exc))
finally:
    paramiko.SSHClient = real_client

# ---- terminal commands
seen_creds = []
behave = ["ok"]


def fake_run(dev, creds, command, **kw):
    seen_creds.append(creds)
    if behave[0] == "fail":
        raise ssh_conn.DeviceConnectionError("authentication failed")
    return "up 1 day"


kc.run_command = fake_run


def go(argv, answers=()):
    lines = []
    seq = iter(answers)
    try:
        code = mm.run_manage(list(argv), lambda p: next(seq), lambda p: "", lines.append)
    except StopIteration:
        code = "UNEXPECTED prompt"
    return code, "\n".join(lines)


def audit_cmds(d):
    conn = sqlite3.connect(d / "trabasist.db")
    try:
        return conn.execute("SELECT command, result_summary FROM audit_log WHERE tool = 'manage_device' ORDER BY id").fetchall()
    finally:
        conn.close()


d = fresh()
code, text = go(["keygen", "kali-lab"])
vals = dotenv_values(d / ".env", interpolate=False)
pend = vals.get("KALI_LAB_KEY_PENDING")
check("keygen succeeds and prints the public key and install steps",
      code == 0 and "ssh-ed25519" in text and "authorized_keys" in text)
check("keygen never prints the private key or the password",
      "OPENSSH PRIVATE KEY" not in text and PW not in text)
check("keygen records a pending key only", pend and Path(pend).is_file() and "KALI_LAB_KEY_FILE" not in vals)
check("the login is not changed yet", get_credentials("KALI_LAB").key_file == "")

behave[0] = "fail"
code, text = go(["activate-key", "kali-lab"])
vals = dotenv_values(d / ".env", interpolate=False)
check("a failing test login leaves everything as it was",
      code == 1 and "nothing was changed" in text and "KALI_LAB_KEY_FILE" not in vals
      and vals.get("KALI_LAB_KEY_PENDING") == pend)
behave[0] = "ok"
code, text = go(["activate-key", "kali-lab"])
vals = dotenv_values(d / ".env", interpolate=False)
check("activate switches to the key after a passing test login",
      code == 0 and vals.get("KALI_LAB_KEY_FILE") == pend and "KALI_LAB_KEY_PENDING" not in vals)
check("the test login used the key only", seen_creds[-1].key_file == pend and seen_creds[-1].password == "")
check("the password is still stored", vals.get("KALI_LAB_PASSWORD") == PW)
code, text = go(["activate-key", "kali-lab"])
check("activate with nothing pending refused", code == 1 and "no pending key" in text)

old = pend
time.sleep(1.1)
code, text = go(["keygen", "kali-lab"])
new_pend = dotenv_values(d / ".env", interpolate=False).get("KALI_LAB_KEY_PENDING")
check("a second keygen makes a new pending key and keeps the active one",
      code == 0 and new_pend != old and dotenv_values(d / ".env", interpolate=False)["KALI_LAB_KEY_FILE"] == old)
code, text = go(["activate-key", "kali-lab"])
check("rotation switches to the new key and names the old file", code == 0 and old in text
      and dotenv_values(d / ".env", interpolate=False)["KALI_LAB_KEY_FILE"] == new_pend)

code, text = go(["drop-password", "kali-lab"], ["wrong"])
check("drop-password needs the device name typed",
      code == 1 and dotenv_values(d / ".env", interpolate=False).get("KALI_LAB_PASSWORD") == PW)
behave[0] = "fail"
code, text = go(["drop-password", "kali-lab"], ["kali-lab"])
check("drop-password keeps the password when the key login fails",
      code == 1 and dotenv_values(d / ".env", interpolate=False).get("KALI_LAB_PASSWORD") == PW)
behave[0] = "ok"
code, text = go(["drop-password", "kali-lab"], ["kali-lab"])
vals = dotenv_values(d / ".env", interpolate=False)
check("drop-password removes the stored password after a key-only test",
      code == 0 and "KALI_LAB_PASSWORD" not in vals and vals["KALI_LAB_KEY_FILE"] == new_pend
      and seen_creds[-1].password == "")
check("the device still resolves its login", get_credentials("KALI_LAB").key_file == new_pend)
rows = audit_cmds(d)
check("keygen, activate and drop are audited",
      {"keygen", "activate-key", "drop-password"} <= {r[0] for r in rows})
check("audit never holds the password or a private key",
      all(PW not in str(r) and "OPENSSH" not in str(r) for r in rows))

d = fresh()
code, text = go(["drop-password", "kali-lab"], ["kali-lab"])
check("drop-password with no key refused", code == 1 and "no active key" in text)
code, text = go(["keygen", "ghost"])
check("keygen for an unknown device refused", code == 1 and "not in inventory" in text)
code, text = go(["keygen"])
check("keygen without a name shows usage", code == 2 and "keygen NAME" in text)

for k in ("TRABASIST_DEVICES", "TRABASIST_ENV", "TRABASIST_KNOWN_HOSTS", "TRABASIST_DB", "TRABASIST_KEYS"):
    os.environ.pop(k, None)
check("real devices.json, .env, known_hosts and database unchanged", digest() == real_before)

print(f"\n{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
