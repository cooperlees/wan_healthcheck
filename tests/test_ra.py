import tempfile
import unittest
from ipaddress import IPv6Address, IPv6Network
from pathlib import Path
from scapy.layers.inet6 import ICMPv6ND_RA, ICMPv6NDOptPrefixInfo
from wan_healthcheck import ra
from wan_healthcheck.ra import (
    build_router_advert,
    link_locals_for_interface,
    prefixes_for_interface,
)
from .helpers import IF_INET6_FIXTURE


class RouterAdvertTest(unittest.TestCase):
    PREFIXES = [
        IPv6Network("2600:1700:1111:2::/64"),
        IPv6Network("2600:1700:1111:4::/64"),
    ]

    def test_bare_ra_dissects(self) -> None:
        packet = build_router_advert([])
        self.assertEqual(len(packet), 16)
        ra = ICMPv6ND_RA(packet)
        self.assertEqual(ra.type, 134)
        self.assertEqual(ra.code, 0)
        self.assertEqual(ra.routerlifetime, 0)
        self.assertEqual(ra.reachabletime, 0)
        self.assertEqual(ra.retranstimer, 0)

    def test_prefix_options(self) -> None:
        packet = build_router_advert(self.PREFIXES)
        self.assertEqual(len(packet), 16 + 32 * len(self.PREFIXES))
        ra = ICMPv6ND_RA(packet)
        # Deprecation default: no router, nothing preferred.
        self.assertEqual(ra.routerlifetime, 0)
        seen: list[IPv6Network] = []
        layer = ra.getlayer(ICMPv6NDOptPrefixInfo)
        while layer is not None:
            self.assertEqual(layer.type, 3)
            self.assertEqual(layer.len, 4)
            self.assertEqual(layer.prefixlen, 64)
            self.assertEqual(layer.L, 1)
            self.assertEqual(layer.A, 1)
            self.assertEqual(layer.validlifetime, 7200)
            self.assertEqual(layer.preferredlifetime, 0)
            seen.append(IPv6Network(f"{layer.prefix}/{layer.prefixlen}"))
            layer = layer.payload.getlayer(ICMPv6NDOptPrefixInfo)
        self.assertEqual(seen, self.PREFIXES)

    def test_standby_advert_is_a_low_preference_router(self) -> None:
        # Standby must never win a default-router election: an explicit Low
        # preference (scapy would otherwise default High).
        packet = build_router_advert(
            self.PREFIXES,
            router_lifetime=ra.LIVE_ROUTER_LIFETIME,
            router_preference=ra.ROUTER_PREF_LOW,
        )
        parsed = ICMPv6ND_RA(packet)
        self.assertEqual(parsed.routerlifetime, 30)
        self.assertEqual(parsed.prf, ra.ROUTER_PREF_LOW)
        # Raw flags byte: M/O/H/P clear, prf Low (0x18) in bits 3-4.
        self.assertEqual(packet[5] & 0xC7, 0)
        self.assertEqual(packet[5] & 0x18, 0x18)

    def test_promotion_advert_prefers_prefix_at_medium(self) -> None:
        packet = build_router_advert(
            self.PREFIXES,
            valid_lifetime=ra.PROMOTION_VALID_LIFETIME,
            preferred_lifetime=ra.PROMOTION_PREFERRED_LIFETIME,
            router_lifetime=30,
            router_preference=ra.ROUTER_PREF_MEDIUM,
        )
        parsed = ICMPv6ND_RA(packet)
        self.assertEqual(parsed.routerlifetime, 30)
        self.assertEqual(parsed.prf, ra.ROUTER_PREF_MEDIUM)
        layer = parsed.getlayer(ICMPv6NDOptPrefixInfo)
        assert layer is not None
        self.assertEqual(layer.validlifetime, 7200)
        self.assertEqual(layer.preferredlifetime, 300)

    def test_raw_bytes_sanity(self) -> None:
        packet = build_router_advert(self.PREFIXES)
        self.assertEqual(packet[0], 134)  # ICMPv6 type
        self.assertEqual(packet[1], 0)  # code
        self.assertEqual(packet[2:4], b"\x00\x00")  # checksum left for kernel
        self.assertEqual(packet[6:8], b"\x00\x00")  # router lifetime 0


class ProcNetParsingTest(unittest.TestCase):
    def setUp(self) -> None:
        self._dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._dir.cleanup)
        self.proc = Path(self._dir.name) / "if_inet6"
        self.proc.write_text(IF_INET6_FIXTURE)

    def test_prefixes_for_interface(self) -> None:
        """No filter: every global /64 on the link, both ISPs' included."""
        self.assertEqual(
            prefixes_for_interface("vlan69", self.proc),
            [
                IPv6Network("2600:1700:1111:2::/64"),
                IPv6Network("2600:1700:1111:4::/64"),
                IPv6Network("2601:2400:1111:8::/64"),
            ],
        )

    def test_within_keeps_only_local_isp(self) -> None:
        """The guard: a router holding a SLAAC address out of its peer's
        prefix must not be able to deprecate that peer's healthy prefix."""
        self.assertEqual(
            prefixes_for_interface(
                "vlan69", self.proc, within=[IPv6Network("2600:1700::/28")]
            ),
            [
                IPv6Network("2600:1700:1111:2::/64"),
                IPv6Network("2600:1700:1111:4::/64"),
            ],
        )

    def test_within_the_other_way_round(self) -> None:
        self.assertEqual(
            prefixes_for_interface(
                "vlan69", self.proc, within=[IPv6Network("2601:2400::/26")]
            ),
            [IPv6Network("2601:2400:1111:8::/64")],
        )

    def test_within_accepts_several_networks(self) -> None:
        self.assertEqual(
            prefixes_for_interface(
                "vlan69",
                self.proc,
                within=[
                    IPv6Network("2600:1700::/28"),
                    IPv6Network("2601:2400::/26"),
                ],
            ),
            prefixes_for_interface("vlan69", self.proc),
        )

    def test_within_matching_nothing_is_empty(self) -> None:
        """An RA with no prefixes still withdraws the router (lifetime 0),
        so this is degraded but not broken."""
        self.assertEqual(
            prefixes_for_interface(
                "vlan69", self.proc, within=[IPv6Network("2a00::/12")]
            ),
            [],
        )

    def test_empty_within_is_a_no_op(self) -> None:
        self.assertEqual(
            prefixes_for_interface("vlan69", self.proc, within=()),
            prefixes_for_interface("vlan69", self.proc),
        )

    def test_prefixes_other_interface(self) -> None:
        self.assertEqual(
            prefixes_for_interface("vlan70", self.proc),
            [IPv6Network("2600:1700:1111:6::/64")],
        )

    def test_link_locals_exclude_vip(self) -> None:
        self.assertEqual(
            link_locals_for_interface("vlan69", self.proc),
            [
                IPv6Address("fe80::2"),
                IPv6Address("fe80::ae1f:6bff:fe6f:d97"),
            ],
        )

    def test_unknown_interface_empty(self) -> None:
        self.assertEqual(prefixes_for_interface("eth9", self.proc), [])
        self.assertEqual(link_locals_for_interface("eth9", self.proc), [])
