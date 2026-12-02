# Phase 5 step 2: read-only RouterOS commands.
#
# "<menu path> print" never changes anything on RouterOS, on any version or model. It is used
# two ways:
#   NAMED / TABLE   fixed texts for run_device_command (the Tier 1 allowlist)
#   READ_PATHS      menus for which a free-form "<path> print [one option]" is Tier 1
#
# Menus that exist only on some versions or packages are listed side by side (for example
# wireless on RouterOS 6 and wifi on RouterOS 7). On a router that lacks a menu the command only
# returns an error, which is harmless, so no version detection is needed.
#
# Menus that can show secrets are left out on purpose and stay Tier 3 (they need approval):
# ppp secrets, users, wireless and wifi security, VPN clients, wireguard, BGP, OSPF interface
# authentication, VRRP, EoIP, GRE, SNMP, scripts and certificates.
import re

NAMED = {
    "resource": "/system resource print",
    "routerboard": "/system routerboard print",
    "identity": "/system identity print",
    "clock": "/system clock print",
    "packages": "/system package print",
    "health": "/system health print",
    "ntp_client": "/system ntp client print",
    "interfaces": "/interface print",
    "ethernet": "/interface ethernet print",
    "bridges": "/interface bridge print",
    "bridge_ports": "/interface bridge port print",
    "bridge_vlans": "/interface bridge vlan print",
    "vlans": "/interface vlan print",
    "wireless_v6": "/interface wireless print",
    "wifi_v7": "/interface wifi print",
    "ip_address": "/ip address print",
    "ip_route": "/ip route print",
    "ip_arp": "/ip arp print",
    "ip_neighbors": "/ip neighbor print",
    "dns": "/ip dns print",
    "dhcp_client": "/ip dhcp-client print",
    "dhcp_server": "/ip dhcp-server print",
    "dhcp_leases": "/ip dhcp-server lease print",
    "dhcp_networks": "/ip dhcp-server network print",
    "ip_pool": "/ip pool print",
    "firewall_nat": "/ip firewall nat print",
    "firewall_filter": "/ip firewall filter print",
    "services": "/ip service print",
    "ipv6_address": "/ipv6 address print",
    "ipv6_route": "/ipv6 route print",
    "ospf_neighbors": "/routing ospf neighbor print",
    "routing_tables_v7": "/routing table print",
}

# Extra menus for free-form "<path> print" only (no named command).
_EXTRA = (
    "/system ntp client servers",
    "/system resource cpu",
    "/interface bonding",
    "/interface list",
    "/interface list member",
    "/interface wireless registration-table",
    "/interface wifi registration-table",
    "/interface ethernet switch",
    "/ip firewall mangle",
    "/ip firewall raw",
    "/ip firewall address-list",
    "/ip settings",
    "/ip dns static",
    "/ip dhcp-relay",
    "/ipv6 neighbor",
    "/ipv6 firewall filter",
    "/ipv6 dhcp-client",
    "/queue simple",
    "/queue tree",
    "/queue type",
    "/routing ospf instance",
    "/routing ospf area",
)

_SUFFIX = " print"


def _fixed(text):
    return (set(), lambda p: text)


TABLE = {name: _fixed(text) for name, text in NAMED.items()}

READ_PATHS = frozenset({text[: -len(_SUFFIX)] for text in NAMED.values()} | set(_EXTRA))

_PRINT_RE = re.compile(
    r"(/[a-z0-9-]+(?: [a-z0-9-]+){0,4}) print"
    r"(?: (?:terse|detail|brief|without-paging|count-only))?",
    re.ASCII)


def classify_read(command):
    """Return the menu path if command is exactly a safe '<path> print [option]', else None."""
    if not isinstance(command, str) or len(command) > 120 or not command.isascii():
        return None
    m = _PRINT_RE.fullmatch(command)
    if m is None:
        return None
    path = m.group(1)
    return path if path in READ_PATHS else None
