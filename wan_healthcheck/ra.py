"""Router Advertisements: reading what a link advertises, and sending the
deprecation RAs that move clients off a dead prefix."""

import socket
from collections.abc import Sequence
from ipaddress import IPv6Address, IPv6Network
from pathlib import Path
from typing import Final

from scapy.layers.inet6 import ICMPv6ND_RA, ICMPv6NDOptPrefixInfo

PROC_IF_INET6: Final[Path] = Path("/proc/net/if_inet6")


ALL_NODES_MULTICAST: Final[str] = "ff02::1"


# RFC 4862 clients clamp a received valid lifetime < 2h up to 2h anyway,
# so 7200 is the effective floor; preferred=0 is what actually deprecates.
DEPRECATION_VALID_LIFETIME: Final[int] = 7200


DEPRECATION_BURSTS: Final[int] = 3


DEPRECATION_BURST_GAP_S: Final[float] = 1.0


# Promotion: while the primary's WAN is down, the backup makes its own ISP
# prefix preferred again so clients source from an address whose uplink is
# alive. 300s keeps ndp -p visibly distinct from both 0 (standby) and the
# ~1800s networkd would advertise, without pinning clients to it for long
# after demotion.
PROMOTION_VALID_LIFETIME: Final[int] = 7200
PROMOTION_PREFERRED_LIFETIME: Final[int] = 300


# Promotion switches sourcing for every client at once, so it goes out as
# several fast back-to-back RAs rather than the slower deprecation cadence.
PROMOTION_BURSTS: Final[int] = 5
PROMOTION_BURST_GAP_S: Final[float] = 0.5


# RFC 4191 router-preference values, as raw 2-bit prf field values: scapy
# defaults prf to High, so every non-zero-lifetime advert must pass one of
# these explicitly - a standby advert accidentally sent at High would steal
# the LAN from the primary. Medium (not High) on promotion so the primary's
# High cleanly reasserts on recovery.
ROUTER_PREF_MEDIUM: Final[int] = 0
ROUTER_PREF_LOW: Final[int] = 3


# Router lifetime for adverts from a box that is still a router (standby and
# promoted). A lifetime-0 advert from networkd's own source address withdraws
# the box: clients delete the default route until networkd's next scheduled
# advert puts it back, and that repeats on every refresh. Same value as the
# RouterLifetimeSec=30 the README recommends for networkd.
LIVE_ROUTER_LIFETIME: Final[int] = 30


def _parse_if_inet6_line(line: str) -> tuple[IPv6Address, int, int, str] | None:
    """One /proc/net/if_inet6 line -> (address, prefixlen, scope, ifname)."""
    fields = line.split()
    if len(fields) != 6:
        return None
    raw, _ifindex, prefixlen_hex, scope_hex, _flags, ifname = fields
    try:
        address = IPv6Address(int(raw, 16))
        return address, int(prefixlen_hex, 16), int(scope_hex, 16), ifname
    except ValueError:
        return None


def prefixes_for_interface(
    interface: str,
    proc_path: Path = PROC_IF_INET6,
    within: Sequence[IPv6Network] = (),
) -> list[IPv6Network]:
    """Global-scope /64s on `interface` (the prefixes networkd advertises).

    `within` restricts the result to prefixes inside one of those networks.
    Empty (the default) returns every global prefix on the link, which is what
    a router with a single WAN wants.

    It matters when a router can hold an address in the *other* router's ISP
    space - which happens whenever it SLAACs off its peer's RAs. Deprecating
    everything on the link would then advertise "stop preferring the peer's
    prefix" to the whole LAN, taking down a WAN that is perfectly healthy.
    Passing the local ISP's aggregate makes that impossible to express.
    """
    prefixes: list[IPv6Network] = []
    for line in proc_path.read_text().splitlines():
        parsed = _parse_if_inet6_line(line)
        if parsed is None:
            continue
        address, _prefixlen, scope, ifname = parsed
        if ifname != interface or scope != 0:
            continue
        if not address.is_global:
            continue
        network = IPv6Network((address, 64), strict=False)
        if within and not any(network.subnet_of(allowed) for allowed in within):
            continue
        if network not in prefixes:
            prefixes.append(network)
    return prefixes


def link_locals_for_interface(
    interface: str, proc_path: Path = PROC_IF_INET6
) -> list[IPv6Address]:
    """Link-local addresses on `interface`, excluding /128s (keepalived VIPs).

    networkd's RA source is one of the interface's link-locals; rather than
    guess which, RAs are sent from each candidate (a router entry clients
    never saw is a harmless no-op entry). The fe80::1/128 VRRP VIP is
    excluded: post-failover it belongs to the backup router and stays live.
    """
    addresses: list[IPv6Address] = []
    for line in proc_path.read_text().splitlines():
        parsed = _parse_if_inet6_line(line)
        if parsed is None:
            continue
        address, prefixlen, scope, ifname = parsed
        if ifname != interface or scope != 0x20 or prefixlen == 128:
            continue
        if address not in addresses:
            addresses.append(address)
    # Deterministic order (numerical sort) rather than proc-read order, so
    # the daemon's source set is stable across reads and captures.
    addresses.sort()
    return addresses


def build_router_advert(
    prefixes: Sequence[IPv6Network],
    valid_lifetime: int = DEPRECATION_VALID_LIFETIME,
    preferred_lifetime: int = 0,
    router_lifetime: int = 0,
    router_preference: int = ROUTER_PREF_MEDIUM,
) -> bytes:
    """Router advert carrying prefix lifetimes.

    Defaults are the failover deprecation RA: router lifetime 0 (this box is
    no longer a router), each prefix preferred-lifetime 0. A standby advert
    passes LIVE_ROUTER_LIFETIME and ROUTER_PREF_LOW, so the box stays a
    last-choice router; a promotion passes LIVE_ROUTER_LIFETIME and
    ROUTER_PREF_MEDIUM with the promotion lifetimes.

    scapy defaults prf to High, so router_preference must be passed
    explicitly for every live advert - silently inheriting High on a
    standby/preferred-0 packet would steer the LAN at the healthy primary.

    Checksum is left zeroed; the kernel fills it for IPPROTO_ICMPV6 raw sockets.
    """
    # prf=High is scapy's default, not RFC 4191's: the wire encoding puts
    # 01 (Medium) in the low bits of the flags byte and 10/11 as High/Low,
    # so the numeric values here are deliberately not 0/1/2.
    packet = ICMPv6ND_RA(routerlifetime=router_lifetime, prf=router_preference, cksum=0)
    for prefix in prefixes:
        packet = packet / ICMPv6NDOptPrefixInfo(
            prefix=str(prefix.network_address),
            prefixlen=prefix.prefixlen,
            L=1,
            A=1,
            validlifetime=valid_lifetime,
            preferredlifetime=preferred_lifetime,
        )
    return bytes(packet)


def send_ra_packet(packet: bytes, interface: str, source: IPv6Address) -> None:
    """Transmit a raw ICMPv6 RA to all-nodes on `interface`."""
    ifindex = socket.if_nametoindex(interface)
    with socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6) as sock:
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
        sock.bind((str(source), 0, 0, ifindex))
        sock.sendto(packet, (ALL_NODES_MULTICAST, 0, 0, ifindex))
