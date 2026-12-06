# Phase 5 pack 1: MikroTik switching shapes that depend on the declared management interface.
#
# The owner declares one port as the management interface (mgmt_interface in devices.json) and
# leaves it out of every bridge and bond. These shapes are Tier 2 only when that port is declared
# and the command does not touch it. Without a declared port, or when the command touches it, they
# are Tier 3: needs the owner's approval, never blocked.
#
# Turning VLAN filtering on (a "set") is not here: it is Tier 3, because that is the classic lockout.
import re

from trabasist_server.tools.mikrotik_change import _off, _parse, _t2, _t3, _v_name

_VLAN_ID_RE = re.compile(r"[0-9]{1,4}")
_VLAN_IDS_RE = re.compile(r"[0-9]{1,4}([,-][0-9]{1,4})*")
_BOND_MODES = ("802.3ad", "active-backup", "balance-rr", "balance-xor", "broadcast",
               "balance-tlb", "balance-alb")
_HINT = "declare mgmt_interface for this device in devices.json so the management port is never touched"


def _v_vlan_id(v):
    return _VLAN_ID_RE.fullmatch(v) is not None and 1 <= int(v) <= 4094


def _v_vlan_ids(v):
    return (_VLAN_IDS_RE.fullmatch(v) is not None
            and all(1 <= int(n) <= 4094 for n in re.split("[,-]", v)))


def _v_namelist(v):
    parts = v.split(",")
    return 1 <= len(parts) <= 16 and all(_v_name(x) for x in parts)


def _v_bond_mode(v):
    return v in _BOND_MODES


def _bridge_add(rest, iface):
    p = _parse(rest, {"name": _v_name}, ("name",))
    if p is None:
        return _off("/interface bridge add")
    hint = "" if iface else " (" + _HINT + ")"
    return _t2("bridge-add", "add empty bridge %s%s" % (p["name"], hint))


def _bridge_port_add(rest, iface):
    p = _parse(rest, {"bridge": _v_name, "interface": _v_name, "pvid": _v_vlan_id},
               ("bridge", "interface"))
    if p is None:
        return _off("/interface bridge port add")
    if iface is None:
        return _t3("bridge-port",
                   "moving a port into a bridge cuts the session if it runs on that port; " + _HINT)
    if p["interface"] == iface:
        return _t3("touches-management-port", "the port is the declared management interface")
    return _t2("bridge-port-add", "add port %s to bridge %s" % (p["interface"], p["bridge"]))


def _bridge_vlan_add(rest, iface):
    p = _parse(rest, {"bridge": _v_name, "vlan-ids": _v_vlan_ids, "tagged": _v_namelist,
                      "untagged": _v_namelist}, ("bridge", "vlan-ids"))
    if p is None:
        return _off("/interface bridge vlan add")
    if iface is None:
        return _t3("bridge-vlan", "VLAN filtering can lock out the management port; " + _HINT)
    members = (p.get("tagged", "") + "," + p.get("untagged", "")).split(",")
    if iface in members:
        return _t3("touches-management-port", "the declared management interface is a member")
    return _t2("bridge-vlan-add", "add VLAN %s on bridge %s" % (p["vlan-ids"], p["bridge"]))


def _vlan_add(rest, iface):
    p = _parse(rest, {"name": _v_name, "vlan-id": _v_vlan_id, "interface": _v_name},
               ("name", "vlan-id", "interface"))
    if p is None:
        return _off("/interface vlan add")
    return _t2("vlan-add", "add VLAN interface %s (id %s) on %s"
               % (p["name"], p["vlan-id"], p["interface"]))


def _bonding_add(rest, iface):
    p = _parse(rest, {"name": _v_name, "slaves": _v_namelist, "mode": _v_bond_mode},
               ("name", "slaves"))
    if p is None:
        return _off("/interface bonding add")
    if iface is None:
        return _t3("bonding", "bonding moves ports and can cut the session; " + _HINT)
    if iface in p["slaves"].split(","):
        return _t3("touches-management-port", "the declared management interface is a slave")
    return _t2("bonding-add", "add bond %s over %s" % (p["name"], p["slaves"]))


_COMMANDS = (
    ("/interface bridge add ", _bridge_add),
    ("/interface bridge port add ", _bridge_port_add),
    ("/interface bridge vlan add ", _bridge_vlan_add),
    ("/interface vlan add ", _vlan_add),
    ("/interface bonding add ", _bonding_add),
)


def classify_switching(command, mgmt_interface=None):
    """Return (tier, rule, reason) for a recognised switching command, else None."""
    if not isinstance(command, str):
        return None
    iface = mgmt_interface if isinstance(mgmt_interface, str) and mgmt_interface else None
    for prefix, handler in _COMMANDS:
        if command.startswith(prefix):
            return handler(command[len(prefix):], iface)
    return None
