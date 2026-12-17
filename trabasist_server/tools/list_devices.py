"""List the devices in the inventory. Read-only; nothing is run on any device.

Shows only name, platform, tag and change mode. No address, port, credentials label,
login method or management port is returned.
"""
from trabasist_server.tools.audit import write_audit
from trabasist_server.tools.inventory import InventoryError, load_inventory_report

TOOL = "list_devices"


def _audit(summary):
    try:
        return write_audit(TOOL, "-", "list", summary)
    except Exception:
        return None


def list_devices() -> dict:
    try:
        devices, problems = load_inventory_report()
    except InventoryError as exc:
        reason = str(exc)[:200]
        return {"status": "failed", "reason": reason, "audit_id": _audit("FAILED: " + reason)}
    rows = [
        {"name": d.name, "platform": d.platform, "tag": d.tag, "change_mode": d.change_mode}
        for d in sorted(devices.values(), key=lambda d: d.name)
    ]
    audit_id = _audit(f"OK: {len(rows)} devices listed, {len(problems)} entries skipped")
    return {
        "status": "ok",
        "count": len(rows),
        "devices": rows,
        "skipped_entries": len(problems),
        "audit_id": audit_id,
    }
