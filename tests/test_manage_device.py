import hashlib, json, os, sqlite3, tempfile
from pathlib import Path
from dotenv import dotenv_values

import trabasist_server.add_device as ad
import trabasist_server.manage_device as mm
from trabasist_server.add_device import run_add_device
from trabasist_server.db import db_path
from trabasist_server.manage_device import run_manage
from trabasist_server.tools import device_manage as dm
from trabasist_server.tools.device_setup import SetupError, add_credentials
from trabasist_server.tools.inventory import env_path, inventory_path, load_inventory
from trabasist_server.tools.ssh_conn import known_hosts_path

passed = failed = 0

def check(label, good):
    global passed, failed
    passed, failed = (passed + 1, failed) if good else (passed, failed + 1)
    print(("PASS " if good else "FAIL ") + label)

def refused(label, fn):
    try:
        fn()
        check(label, False)
    except SetupError:
        check(label, True)

REAL = [inventory_path(), env_path(), known_hosts_path(), db_path()]
def digest():
    return [hashlib.sha256(p.read_bytes()).hexdigest() if p.exists() else None for p in REAL]
real_before = digest()

PW_T = "p#ss w'rd end"

def fresh(extra=None):
    d = Path(tempfile.mkdtemp())
    os.environ["TRABASIST_DEVICES"] = str(d / "devices.json")
    os.environ["TRABASIST_ENV"] = str(d / ".env")
    os.environ["TRABASIST_KNOWN_HOSTS"] = str(d / "known_hosts")
    os.environ["TRABASIST_DB"] = str(d / "trabasist.db")
    devs = [
        {"name": "kali-lab", "address": "127.0.0.1", "platform": "linux", "port": 2222,
         "credentials": "KALI_LAB", "tag": "lab", "change_mode": True},
        {"name": "winserver1", "address": "127.0.0.1", "platform": "windows", "port": 2223,
         "credentials": "WIN1"},
        {"name": "winserver1-admin", "address": "127.0.0.1", "platform": "windows", "port": 2223,
         "credentials": "WIN1_ADMIN", "tag": "lab", "change_mode": True},
        {"name": "mt1", "address": "192.0.2.10", "platform": "mikrotik", "port": 22,
         "credentials": "MT1"},
    ]
    if extra:
        devs.append(extra)
    (d / "devices.json").write_text(json.dumps({"devices": devs}, indent=2) + "\n", encoding="utf-8")
    (d / ".env").write_text("OTHER=keep\n", encoding="utf-8")
    for label, user, pw in (("KALI_LAB", "tsread", PW_T), ("WIN1", "trabread", "w1-pass-test"),
                            ("WIN1_ADMIN", "Administrator", "wa-pass-test"), ("MT1", "mtuser", "mt-pass-test")):
        add_credentials(d / ".env", label, user, pw)
    (d / "known_hosts").write_text(
        "# comment\n[127.0.0.1]:2222 ssh-ed25519 AAAAfake1\n[127.0.0.1]:2223 ssh-ed25519 AAAAfake2\n"
        "192.0.2.10 ssh-ed25519 AAAAfake3\n", encoding="utf-8")
    return d

def scripted(items):
    items = list(items)
    def fn(prompt=""):
        if not items:
            raise RuntimeError("unexpected prompt: " + prompt)
        return items.pop(0)
    return fn

def go(argv, answers=(), secrets=()):
    lines = []
    try:
        code = run_manage(list(argv), scripted(answers), scripted(secrets), lines.append)
    except RuntimeError as exc:
        code = "UNEXPECTED " + str(exc)
    return code, "\n".join(lines)

def audit_rows(d):
    f = d / "trabasist.db"
    if not f.exists():
        return []
    conn = sqlite3.connect(f)
    try:
        return conn.execute("SELECT tool, device, command, result_summary FROM audit_log "
                            "WHERE tool = 'manage_device' ORDER BY id").fetchall()
    finally:
        conn.close()

def jdevs(d):
    return json.loads((d / "devices.json").read_text(encoding="utf-8"))["devices"]

# ---------- file logic: inventory
d = fresh()
p = d / "devices.json"
old, new = dm.update_device_entry(p, "winserver1", {"tag": "lab", "change_mode": True})
check("update returns old and new", old == {"tag": "production", "change_mode": False}
      and new == {"tag": "lab", "change_mode": True})
inv = load_inventory(p)
check("update saved, loader accepts", inv["winserver1"].tag == "lab" and inv["winserver1"].change_mode is True)
check("other devices untouched", inv["kali-lab"].port == 2222 and len(inv) == 4)
check("backup made", (d / "devices.json.bak").exists())
before = p.read_text(encoding="utf-8")
check("same values change nothing",
      dm.update_device_entry(p, "winserver1", {"tag": "lab"}) == ({}, {}) and p.read_text(encoding="utf-8") == before)
refused("string port refused", lambda: dm.update_device_entry(p, "kali-lab", {"port": "22"}))
refused("bad tag refused", lambda: dm.update_device_entry(p, "kali-lab", {"tag": "prod"}))
refused("string change mode refused", lambda: dm.update_device_entry(p, "kali-lab", {"change_mode": "yes"}))
refused("bad address refused", lambda: dm.update_device_entry(p, "kali-lab", {"address": "1.2.3.4; id"}))
refused("name not editable", lambda: dm.update_device_entry(p, "kali-lab", {"name": "x"}))
refused("platform not editable", lambda: dm.update_device_entry(p, "kali-lab", {"platform": "linux"}))
refused("unknown device refused", lambda: dm.update_device_entry(p, "ghost", {"tag": "lab"}))
check("refused edits changed nothing", p.read_text(encoding="utf-8") == before)
dm.update_device_entry(p, "mt1", {"mgmt_interface": "ether5"})
check("mgmt_interface set", load_inventory(p)["mt1"].mgmt_interface == "ether5")
refused("bad mgmt_interface refused", lambda: dm.update_device_entry(p, "mt1", {"mgmt_interface": "ether 5;"}))
dm.update_device_entry(p, "mt1", {"mgmt_interface": ""})
check("mgmt_interface cleared removes the key", "mgmt_interface" not in jdevs(d)[3])
check("parse_mgmt_interface accepts empty and ether5",
      dm.parse_mgmt_interface("") == "" and dm.parse_mgmt_interface(" ether5 ") == "ether5")
refused("parse_mgmt_interface refuses junk", lambda: dm.parse_mgmt_interface("a;b"))
gone = dm.remove_device_entry(p, "mt1")
check("remove returns the entry", gone["name"] == "mt1")
check("remove keeps the rest", list(load_inventory(p)) == ["kali-lab", "winserver1", "winserver1-admin"])
refused("remove unknown refused", lambda: dm.remove_device_entry(p, "ghost"))

# ---------- file logic: .env
env = d / ".env"
newpw = "new pw 'x' \\ end"
dm.set_credentials(env, "KALI_LAB", password=newpw)
vals = dotenv_values(env, interpolate=False)
check("password replaced, username kept", vals["KALI_LAB_PASSWORD"] == newpw and vals["KALI_LAB_USERNAME"] == "tsread")
check("other lines kept", vals["OTHER"] == "keep" and vals["WIN1_PASSWORD"] == "w1-pass-test")
check("one line each, no duplicates", env.read_text(encoding="utf-8").count("KALI_LAB_PASSWORD=") == 1)
check("env backup made", (d / ".env.bak").exists())
dm.set_credentials(env, "KALI_LAB", username="u2")
vals = dotenv_values(env, interpolate=False)
check("username replaced, password kept", vals["KALI_LAB_USERNAME"] == "u2" and vals["KALI_LAB_PASSWORD"] == newpw)
refused("line break refused", lambda: dm.set_credentials(env, "KALI_LAB", password="a\nb"))
refused("label with no login needs both", lambda: dm.set_credentials(env, "NOPE", username="u"))
refused("bad label refused", lambda: dm.set_credentials(env, "bad;label", username="u", password="p"))
check("remove credentials returns True", dm.remove_credentials(env, "WIN1") is True)
vals = dotenv_values(env, interpolate=False)
check("WIN1 gone, WIN1_ADMIN kept", "WIN1_USERNAME" not in vals and "WIN1_PASSWORD" not in vals
      and vals["WIN1_ADMIN_USERNAME"] == "Administrator")
check("remove credentials twice returns False", dm.remove_credentials(env, "WIN1") is False)

# ---------- file logic: known_hosts
kh = d / "known_hosts"
check("other port removes nothing", dm.remove_host_key(kh, "127.0.0.1", 2224) == 0)
check("port 2223 removed", dm.remove_host_key(kh, "127.0.0.1", 2223) == 1)
t = kh.read_text(encoding="utf-8")
check("other keys and comment kept", "[127.0.0.1]:2222" in t and "192.0.2.10" in t and "# comment" in t and ":2223" not in t)
check("port 22 uses the plain host", dm.remove_host_key(kh, "192.0.2.10", 22) == 1 and "192.0.2.10" not in kh.read_text(encoding="utf-8"))
check("missing known_hosts returns 0", dm.remove_host_key(d / "nope", "127.0.0.1", 22) == 0)

# ---------- CLI: usage and list
d = fresh({"name": "bad name!", "address": "10.0.0.1", "platform": "linux", "port": 22, "credentials": "BAD"})
code, text = go([])
check("no arguments shows usage", code == 2 and "Usage" in text)
code, text = go(["list"])
check("list shows devices, tags and the bad entry", code == 0 and "kali-lab" in text and "winserver1-admin" in text
      and "lab" in text and "PROBLEM" in text)
check("list never shows a password", PW_T not in text and "w1-pass-test" not in text and "mt-pass-test" not in text)

# ---------- CLI: list shows the login method
d = fresh({"name": "nocred", "address": "10.0.0.9", "platform": "linux", "port": 22, "credentials": "NOCRED"})
keyf = d / "kali_key"
keyf.write_text("not a real key", encoding="utf-8")
with open(d / ".env", "a", encoding="utf-8") as f:
    f.write("\nKALI_LAB_KEY_FILE='" + str(keyf).replace("\\", "/") + "'\n")


def login_of(text, name):
    for ln in text.splitlines()[1:]:
        parts = ln.split()
        if parts and parts[0] == name and len(parts) > 6:
            return parts[6]
    return None


code, text = go(["list"])
check("list header has a LOGIN column", "LOGIN" in text.splitlines()[0])
check("key and saved password show key+password", login_of(text, "kali-lab") == "key+password")
check("password only shows password", login_of(text, "winserver1") == "password")
check("no credentials show missing", login_of(text, "nocred") == "missing")
check("list never prints the key path", str(keyf) not in text and "kali_key" not in text)
lines = [ln for ln in (d / ".env").read_text(encoding="utf-8").splitlines() if not ln.startswith("KALI_LAB_PASSWORD=")]
(d / ".env").write_text("\n".join(lines) + "\n", encoding="utf-8")
code, text = go(["list"])
check("key without a saved password shows key", login_of(text, "kali-lab") == "key")
keyf.unlink()
code, text = go(["list"])
check("a key file that is gone shows missing", login_of(text, "kali-lab") == "missing")

# ---------- CLI: edit
d = fresh()
before = (d / "devices.json").read_text(encoding="utf-8")
code, text = go(["edit", "kali-lab"], ["", "", "", "", "no"])
check("edit with all Enter changes nothing", code == 0 and "Nothing to change" in text
      and (d / "devices.json").read_text(encoding="utf-8") == before)
code, text = go(["edit", "ghost"])
check("edit unknown device returns 1", code == 1 and "not in inventory" in text)
code, text = go(["edit", "kali-lab"], ["", "abc", "x", "y"])
check("three bad answers return 1, nothing saved", code == 1 and (d / "devices.json").read_text(encoding="utf-8") == before)

code, text = go(["edit", "kali-lab"], ["", "", "", "off", "no"])
check("change mode off needs no name", code == 0 and load_inventory(d / "devices.json")["kali-lab"].change_mode is False)
check("edit audited", any(r[1] == "kali-lab" and r[2] == "edit" and "change_mode True -> False" in r[3] for r in audit_rows(d)))

code, text = go(["edit", "winserver1"], ["", "", "lab", "on", "no", "nope"])
check("lab and change mode on, wrong name refused", code == 1 and "not confirmed" in text
      and load_inventory(d / "devices.json")["winserver1"].tag == "production")
code, text = go(["edit", "winserver1"], ["", "", "lab", "on", "no", "winserver1"])
w = load_inventory(d / "devices.json")["winserver1"]
check("lab and change mode on, right name saved", code == 0 and w.tag == "lab" and w.change_mode is True)
check("warning explains the effect", "Tier 2" in text)

code, text = go(["edit", "kali-lab"], ["", "", "", "", "yes", "newuser"], [PW_T + "2", PW_T + "2"])
# next prompt is the test login question
check("login edit asks about a test login", code == "UNEXPECTED unexpected prompt: Run a test login now? [yes]: ")
d = fresh()
code, text = go(["edit", "kali-lab"], ["", "", "", "", "yes", "newuser", "no"], [PW_T + "2", PW_T + "2"])
vals = dotenv_values(d / ".env", interpolate=False)
check("login edit saved", code == 0 and vals["KALI_LAB_USERNAME"] == "newuser" and vals["KALI_LAB_PASSWORD"] == PW_T + "2")
check("other lines kept after login edit", vals["OTHER"] == "keep" and vals["MT1_USERNAME"] == "mtuser")
check("password never printed", PW_T not in text and PW_T + "2" not in text)
check("audit has no password", all(PW_T not in str(r) for r in audit_rows(d)) and any("login changed" in r[3] for r in audit_rows(d)))
code, text = go(["edit", "kali-lab"], ["", "", "", "", "yes", ""], ["a", "b", "c", "d", "e", "f"])
check("password mismatch three times returns 1", code == 1)

d = fresh()
calls = []
mm._confirm_host_key = lambda a, pt, ask, out: (calls.append((a, pt)) or (None, False))
code, text = go(["edit", "kali-lab"], ["10.9.9.9", "", "", "", "no", "no"])
check("address change checks the new host key", code == 0 and calls == [("10.9.9.9", 2222)])
check("address saved", load_inventory(d / "devices.json")["kali-lab"].address == "10.9.9.9")

d = fresh()
code, text = go(["edit", "mt1"], ["", "", "", "", "ether5", "no"])
check("mikrotik edit asks for the management port", code == 0 and load_inventory(d / "devices.json")["mt1"].mgmt_interface == "ether5")
code, text = go(["edit", "mt1"], ["", "", "", "", "-", "no"])
check("dash clears the management port", code == 0 and load_inventory(d / "devices.json")["mt1"].mgmt_interface == "")
code, text = go(["edit", "kali-lab"], ["", "", "", "", "no"])
check("linux edit has no management port prompt", code == 0 and "Nothing to change" in text)

# ---------- CLI: remove
d = fresh()
before = (d / "devices.json").read_text(encoding="utf-8")
code, text = go(["remove", "winserver1"], ["wrong"])
check("remove with wrong name refused", code == 1 and (d / "devices.json").read_text(encoding="utf-8") == before)
code, text = go(["remove", "winserver1"], ["winserver1"])
vals = dotenv_values(d / ".env", interpolate=False)
check("remove winserver1 returns 0", code == 0 and "winserver1" not in load_inventory(d / "devices.json"))
check("its login removed, admin login kept", "WIN1_USERNAME" not in vals and vals["WIN1_ADMIN_USERNAME"] == "Administrator")
check("shared host key kept", ":2223" in (d / "known_hosts").read_text(encoding="utf-8") and "KEEP the saved host key" in text)
code, text = go(["remove", "winserver1-admin"], ["winserver1-admin"])
check("last device on that address removes the host key", code == 0 and ":2223" not in (d / "known_hosts").read_text(encoding="utf-8")
      and ":2222" in (d / "known_hosts").read_text(encoding="utf-8"))
check("remove audited without a password", any(r[2] == "remove" for r in audit_rows(d)) and all("pass-test" not in str(r) for r in audit_rows(d)))
code, text = go(["remove", "ghost"], [])
check("remove unknown returns 1", code == 1)

d = fresh({"name": "bad name!", "address": "10.0.0.1", "platform": "linux", "port": 22, "credentials": "BAD"})
code, text = go(["remove", "kali-lab"], ["kali-lab"])
vals = dotenv_values(d / ".env", interpolate=False)
check("with an invalid entry present, login and host key are kept",
      code == 0 and "KALI_LAB_USERNAME" in vals and ":2222" in (d / "known_hosts").read_text(encoding="utf-8"))

# ---------- add_device: management port for mikrotik only
ad._confirm_host_key = lambda a, pt, ask, out: (None, False)
ad.run_command = lambda *a, **k: "up 1 day"
ad.build_command = lambda platform, name: "uptime"

def add(answers, secrets):
    lines = []
    try:
        code = run_add_device(scripted(answers), scripted(secrets), lines.append)
    except RuntimeError as exc:
        code = "UNEXPECTED " + str(exc)
    return code, "\n".join(lines)

d = fresh()
code, text = add(["mt-test", "192.0.2.50", "mikrotik", "", "ether5", "mtu"], ["pw-test-1", "pw-test-1"])
dev = load_inventory(d / "devices.json")["mt-test"]
check("add mikrotik with a management port", code == 0 and dev.mgmt_interface == "ether5")
code, text = add(["mt-skip", "192.0.2.51", "mikrotik", "", "", "mtu"], ["pw-test-1", "pw-test-1"])
check("add mikrotik, Enter skips the management port", code == 0 and load_inventory(d / "devices.json")["mt-skip"].mgmt_interface == "")
code, text = add(["lx-test", "192.0.2.52", "linux", "", "u"], ["pw-test-1", "pw-test-1"])
check("linux add has no management port prompt", code == 0 and "mgmt_interface" not in jdevs(d)[-1])
code, text = add(["mt-bad", "192.0.2.53", "mikrotik", "", "ether 5", "a;b", "x y"], [])
check("bad management port three times returns 1", code == 1 and "mt-bad" not in load_inventory(d / "devices.json"))

for k in ("TRABASIST_DEVICES", "TRABASIST_ENV", "TRABASIST_KNOWN_HOSTS", "TRABASIST_DB"):
    os.environ.pop(k, None)
check("real devices.json, .env, known_hosts and database unchanged", digest() == real_before)

print(f"\n{passed} passed, {failed} failed")
