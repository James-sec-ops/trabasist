# Phase 5 step 3: RouterOS change commands that are Tier 2 (normal configuration).
#
# Strict shapes only. Each shape is "<fixed command words> key=value ..." with a fixed set of keys.
# Keys may come in any order. Values are checked one by one: no quotes, no spaces, no extra keys,
# no repeated keys. Anything else is Tier 3.
#
#   * Only adding something new is Tier 2. Changing, removing, disabling or moving an existing
#     object is Tier 3, because the session may depend on it. The exceptions are the DNS and NTP
#     client settings, which carry no session.
#   * Firewall filter rules, users, passwords, services, reset and reboot are never here.
#   * Moving a port into a bridge is Tier 3: if the session runs on that port it is cut.
#   * An address or route that touches the management address (the device address in the
#     inventory) is Tier 3. If that address is not a plain IPv4 address (a host name, or the
#     loopback address of a port forward) it cannot be compared, so those two shapes are Tier 3.
#   * A default route is Tier 2 when its gateway is not the management address. That cannot prove
#     the session does not use the existing route; plan order, the backup and the lab-only rule
#     cover that.
import ipaddress
import re

_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,31}")
_HOST_RE = re.compile(
    r"[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*")
_LEASE_RE = re.compile(r"[0-9]{1,5}[smhdw]")
_DIGITS_RE = re.compile(r"[0-9]{1,3}")
_V4_PREFIX_RE = re.compile(r"[0-9]{1,3}(\.[0-9]{1,3}){3}/[0-9]{1,2}")


def _ip4(text):
    try:
        return ipaddress.IPv4Address(text)
    except ValueError:
        return None


def _unicast(ip):
    return (ip is not None and not ip.is_loopback and not ip.is_unspecified
            and not ip.is_multicast and not ip.is_reserved)


def _mgmt(address):
    ip = _ip4(address) if isinstance(address, str) else None
    if ip is None or ip.is_loopback or ip.is_unspecified:
        return None
    return ip


# ---- value checks: each takes the text after "=" and returns True or False ----
def _v_name(v):
    return _NAME_RE.fullmatch(v) is not None


def _v_yesno(v):
    return v in ("yes", "no")


def _v_ip(v):
    return _unicast(_ip4(v))


def _v_iplist(v):
    parts = v.split(",")
    return 1 <= len(parts) <= 4 and all(_v_ip(x) for x in parts)


def _v_lease(v):
    return _LEASE_RE.fullmatch(v) is not None


def _v_host_or_ip(v):
    return len(v) <= 253 and (_v_ip(v) or _HOST_RE.fullmatch(v) is not None)


def _v_ifaddr(v):
    if _V4_PREFIX_RE.fullmatch(v) is None:
        return False
    try:
        ipaddress.IPv4Interface(v)
    except ValueError:
        return False
    return True


def _v_network(v):
    if _V4_PREFIX_RE.fullmatch(v) is None:
        return False
    try:
        ipaddress.IPv4Network(v, strict=True)
    except ValueError:
        return False
    return True


def _v_range(v):
    parts = v.split("-")
    if len(parts) != 2:
        return False
    a, b = _ip4(parts[0]), _ip4(parts[1])
    return _unicast(a) and _unicast(b) and a <= b


def _v_distance(v):
    return _DIGITS_RE.fullmatch(v) is not None and 1 <= int(v) <= 255


def _parse(rest, allowed, required):
    """Parse 'key=value key=value'. Return a dict, or None if it is not exactly the shape."""
    tokens = rest.split(" ") if rest else []
    out = {}
    for token in tokens:
        key, sep, value = token.partition("=")
        if not sep or not key or not value or "=" in value or key in out or key not in allowed:
            return None
        if not allowed[key](value):
            return None
        out[key] = value
    if not set(required) <= set(out):
        return None
    return out


def _t2(rule, reason):
    return (2, "tier2:mikrotik:" + rule, reason)


def _t3(rule, reason):
    return (3, "tier3:mikrotik:" + rule, reason)


def _off(command):
    return _t3("off-shape", command + " with parameters outside the strict Tier 2 shape")


_NO_MGMT = ("cannot compare with the management address (the device address is not a plain "
            "IPv4 address)")


# ---- the shapes ----
def _address_add(rest, mgmt):
    p = _parse(rest, {"address": _v_ifaddr, "interface": _v_name}, ("address", "interface"))
    if p is None:
        return _off("/ip address add")
    iface = ipaddress.IPv4Interface(p["address"])
    if not _unicast(iface.ip) or iface.network.prefixlen < 8:
        return _t3("unsafe-address", "loopback, unspecified, multicast, reserved or prefix below /8")
    if mgmt is None:
        return _t3("mgmt-unknown", _NO_MGMT)
    if mgmt in iface.network:
        return _t3("touches-management", "the network contains the management address")
    return _t2("address-add", "add address %s on %s" % (p["address"], p["interface"]))


def _pool_add(rest, mgmt):
    p = _parse(rest, {"name": _v_name, "ranges": _v_range}, ("name", "ranges"))
    if p is None:
        return _off("/ip pool add")
    return _t2("pool-add", "add address pool %s (%s)" % (p["name"], p["ranges"]))


def _dhcp_network_add(rest, mgmt):
    p = _parse(rest, {"address": _v_network, "gateway": _v_ip, "dns-server": _v_iplist},
               ("address", "gateway"))
    if p is None:
        return _off("/ip dhcp-server network add")
    return _t2("dhcp-network-add", "add DHCP network %s" % p["address"])


def _dhcp_server_add(rest, mgmt):
    p = _parse(rest, {"name": _v_name, "interface": _v_name, "address-pool": _v_name,
                      "lease-time": _v_lease, "disabled": _v_yesno},
               ("name", "interface", "address-pool"))
    if p is None:
        return _off("/ip dhcp-server add")
    return _t2("dhcp-server-add", "add DHCP server %s on %s" % (p["name"], p["interface"]))


def _dhcp_client_add(rest, mgmt):
    p = _parse(rest, {"interface": _v_name, "disabled": _v_yesno, "add-default-route": _v_yesno,
                      "use-peer-dns": _v_yesno, "use-peer-ntp": _v_yesno}, ("interface",))
    if p is None:
        return _off("/ip dhcp-client add")
    return _t2("dhcp-client-add", "add DHCP client on %s" % p["interface"])


def _nat_add(rest, mgmt):
    p = _parse(rest, {"chain": lambda v: v == "srcnat", "action": lambda v: v == "masquerade",
                      "out-interface": _v_name}, ("chain", "action", "out-interface"))
    if p is None:
        return _off("/ip firewall nat add")
    return _t2("nat-masquerade", "masquerade traffic leaving %s" % p["out-interface"])


def _dns_set(rest, mgmt):
    p = _parse(rest, {"servers": _v_iplist, "allow-remote-requests": _v_yesno}, ("servers",))
    if p is None:
        return _off("/ip dns set")
    return _t2("dns-set", "set DNS servers %s" % p["servers"])


def _ntp_client_set(rest, mgmt):
    p = _parse(rest, {"enabled": _v_yesno, "primary-ntp": _v_ip, "secondary-ntp": _v_ip},
               ("enabled",))
    if p is None:
        return _off("/system ntp client set")
    return _t2("ntp-client-set", "set the NTP client")


def _ntp_server_add(rest, mgmt):
    p = _parse(rest, {"address": _v_host_or_ip}, ("address",))
    if p is None:
        return _off("/system ntp client servers add")
    return _t2("ntp-server-add", "add NTP server %s" % p["address"])


def _route_add(rest, mgmt):
    p = _parse(rest, {"dst-address": _v_network, "gateway": _v_ip, "distance": _v_distance},
               ("dst-address", "gateway"))
    if p is None:
        return _off("/ip route add")
    if mgmt is None:
        return _t3("mgmt-unknown", _NO_MGMT)
    net = ipaddress.IPv4Network(p["dst-address"])
    if ipaddress.IPv4Address(p["gateway"]) == mgmt:
        return _t3("touches-management", "the gateway is the management address")
    if net.prefixlen == 0:
        return _t2("route-add-default", "add default route via %s" % p["gateway"])
    if mgmt in net:
        return _t3("touches-management", "the destination contains the management address")
    return _t2("route-add", "add route to %s via %s" % (p["dst-address"], p["gateway"]))


def _bridge_add(rest, mgmt):
    p = _parse(rest, {"name": _v_name}, ("name",))
    if p is None:
        return _off("/interface bridge add")
    return _t2("bridge-add", "add empty bridge %s" % p["name"])


def _bridge_port_add(rest, mgmt):
    return _t3("bridge-port", "moving a port into a bridge cuts the session if it runs on that port")


_COMMANDS = (
    ("/ip address add ", _address_add),
    ("/ip pool add ", _pool_add),
    ("/ip dhcp-server network add ", _dhcp_network_add),
    ("/ip dhcp-server add ", _dhcp_server_add),
    ("/ip dhcp-client add ", _dhcp_client_add),
    ("/ip firewall nat add ", _nat_add),
    ("/ip dns set ", _dns_set),
    ("/system ntp client set ", _ntp_client_set),
    ("/system ntp client servers add ", _ntp_server_add),
    ("/ip route add ", _route_add),
    ("/interface bridge add ", _bridge_add),
    ("/interface bridge port add ", _bridge_port_add),
)


def classify_change(command, mgmt_address=None):
    """Return (tier, rule, reason) for a recognised MikroTik change command, else None."""
    if not isinstance(command, str):
        return None
    mgmt = _mgmt(mgmt_address)
    for prefix, handler in _COMMANDS:
        if command.startswith(prefix):
            return handler(command[len(prefix):], mgmt)
    return None
