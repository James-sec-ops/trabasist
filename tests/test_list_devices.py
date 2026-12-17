"""list_devices tests (offline): read-only, shows no address, port or login details."""
import json
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

TMP = Path(tempfile.mkdtemp())
os.environ["TRABASIST_DB"] = str(TMP / "t.db")
DEV = TMP / "devices.json"
os.environ["TRABASIST_DEVICES"] = str(DEV)
DEV.write_text(json.dumps({"devices": [
    {"name": "zeta-win", "address": "192.0.2.30", "platform": "windows", "port": 2299,
     "credentials": "CREDLABELW"},
    {"name": "alpha-lab", "address": "192.0.2.10", "platform": "linux", "port": 2222,
     "credentials": "CREDLABELL", "tag": "lab", "change_mode": True},
    {"name": "mt-one", "address": "192.0.2.20", "platform": "mikrotik", "port": 22,
     "credentials": "CREDLABELM", "mgmt_interface": "ether5"},
    {"name": "bad name!", "address": "10.0.0.1", "platform": "linux", "credentials": "BAD"},
]}), encoding="utf-8")

from trabasist_server.tools.list_devices import list_devices  # noqa: E402
import trabasist_server.server as server  # noqa: E402

passed = failed = 0


def check(name, condition):
    global passed, failed
    if condition:
        passed += 1
        print("PASS", name)
    else:
        failed += 1
        print("FAIL", name)


r = list_devices()
check("status ok", r["status"] == "ok")
check("three valid devices listed, sorted by name",
      r["count"] == 3 and [d["name"] for d in r["devices"]] == ["alpha-lab", "mt-one", "zeta-win"])
check("each row has only name, platform, tag and change_mode",
      all(set(d) == {"name", "platform", "tag", "change_mode"} for d in r["devices"]))
by = {d["name"]: d for d in r["devices"]}
check("tag and change mode are shown correctly",
      by["alpha-lab"]["tag"] == "lab" and by["alpha-lab"]["change_mode"] is True
      and by["zeta-win"]["tag"] == "production" and by["zeta-win"]["change_mode"] is False)
text = json.dumps(r)
check("no address, port, credentials label or management port in the result",
      not any(x in text for x in ("192.0.2", "2222", "2299", "CREDLABEL", "ether5")))
check("the invalid entry is counted, not listed",
      r["skipped_entries"] == 1 and "bad name" not in text)
check("an audit row was written", isinstance(r["audit_id"], int))

conn = sqlite3.connect(TMP / "t.db")
try:
    rows = conn.execute("SELECT device, command, result_summary FROM audit_log "
                        "WHERE tool = 'list_devices'").fetchall()
finally:
    conn.close()
check("audit row says how many were listed", rows and "3 devices listed" in rows[-1][2])
check("audit row has no address or login details",
      all(not any(x in str(row) for x in ("192.0.2", "CREDLABEL")) for row in rows))

DEV.write_text(json.dumps({"devices": []}), encoding="utf-8")
r = list_devices()
check("an empty inventory gives an empty list", r["status"] == "ok" and r["count"] == 0 and r["devices"] == [])

os.environ["TRABASIST_DEVICES"] = str(TMP / "missing.json")
r = list_devices()
check("a missing inventory file fails cleanly", r["status"] == "failed" and "not found" in r["reason"])
os.environ["TRABASIST_DEVICES"] = str(DEV)

src = Path(server.__file__).read_text(encoding="utf-8-sig").replace("\r\n", "\n")
check("tool is registered with the MCP decorator", "@mcp.tool()\ndef list_devices(" in src)
check("server exposes list_devices", callable(getattr(server, "list_devices", None)))
check("server tool runs", server.list_devices()["status"] == "ok")
check("instructions mention list_devices", "list_devices" in server.INSTRUCTIONS)
mod = Path(sys.modules["trabasist_server.tools.list_devices"].__file__).read_text(encoding="utf-8")
check("module has no approval or signing code", "approval_signer" not in mod and "approve" not in mod.lower())

print(f"\n{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
