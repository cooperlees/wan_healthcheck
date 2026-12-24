import tempfile
import unittest
from ipaddress import IPv6Address, IPv6Network
from pathlib import Path
from typing import Any
from unittest import mock
from wan_healthcheck import actions as actions_mod
from wan_healthcheck.actions import Actions
from wan_healthcheck.keepalived import write_track_file
from wan_healthcheck.networkd import DROPIN_BODY, DROPIN_NAME, NetworkdError
from .helpers import make_settings


class ActionsDryRunTest(unittest.IsolatedAsyncioTestCase):
    async def test_dry_run_touches_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            track = Path(tmp) / "att_weight"
            settings = make_settings(dry_run=True, track_file=track)
            actions = Actions(settings)
            with (
                mock.patch.object(actions_mod, "send_ra_packet") as send,
                mock.patch.object(actions_mod, "apply_networkd") as apply_nd,
                mock.patch.object(actions_mod, "dropin_path") as dropin,
            ):
                await actions.ensure_failover()
                await actions.ensure_fallback()
            send.assert_not_called()
            apply_nd.assert_not_called()
            dropin.assert_not_called()
            self.assertFalse(track.exists())

    async def test_dry_run_standby_does_not_log_every_pass(self) -> None:
        actions = Actions(make_settings(dry_run=True))
        with self.assertLogs(actions_mod.LOG, level="INFO") as logs:
            for _ in range(3):
                await actions.ensure_fallback()
                await actions.ensure_standby(promoted=False)
        self.assertEqual(len(logs.records), 2)

    async def test_dry_run_logs_only_on_intent_change(self) -> None:
        settings = make_settings(dry_run=True)
        actions = Actions(settings)
        with self.assertLogs(actions_mod.LOG, level="INFO") as logs:
            await actions.ensure_fallback()
            await actions.ensure_fallback()
            await actions.ensure_fallback()
            await actions.ensure_failover()
            await actions.ensure_failover()
            await actions.ensure_fallback()
        # One line per transition, not one per tick.
        self.assertEqual(len(logs.records), 3)


class ActionsTest(unittest.IsolatedAsyncioTestCase):
    """Drop-in based RA suppression, with a real temp dropin_root."""

    def setUp(self) -> None:
        self._dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._dir.cleanup)
        root = Path(self._dir.name)
        self.track = root / "att_weight"
        # Mirror the tmpfiles.d-created, daemon-writable drop-in dirs.
        self.dropins = {}
        for iface, base in (
            ("vlan69", "71-vlan69.network"),
            ("vlan70", "72-vlan70.network"),
            ("br-k8", "74-br-k8.network"),
        ):
            d = root / f"{base}.d"
            d.mkdir()
            self.dropins[iface] = d / DROPIN_NAME
        self.settings = make_settings(track_file=self.track, dropin_root=root)
        self.actions = Actions(self.settings)
        self._patch = mock.patch.object(
            actions_mod,
            "dropin_path",
            side_effect=lambda iface, root: self.dropins[iface],
        )
        self._patch.start()
        self.addCleanup(self._patch.stop)

    async def test_failover_writes_dropins_and_sends_ras(self) -> None:
        own = [IPv6Network("2601:241:8500:7d21::/64")]
        with (
            mock.patch.object(actions_mod, "apply_networkd") as apply_nd,
            mock.patch.object(actions_mod, "send_ra_packet") as send,
            mock.patch.object(actions_mod, "prefixes_for_interface", return_value=own),
            mock.patch.object(
                actions_mod,
                "link_locals_for_interface",
                return_value=[IPv6Address("fe80::2")],
            ),
            mock.patch.object(actions_mod, "DEPRECATION_BURST_GAP_S", 0.0),
        ):
            await self.actions.ensure_failover()
        for path in self.dropins.values():
            self.assertIn("IPv6SendRA=no", path.read_text())
        apply_nd.assert_called_once_with(("vlan69", "vlan70", "br-k8"))
        # 3 bursts x 3 interfaces x 1 link-local source
        self.assertEqual(send.call_count, 9)
        self.assertEqual(self.track.read_text(), "1\n")

    async def test_deprecate_within_reaches_the_prefix_lookup(self) -> None:
        """The guard is only useful if the setting is actually threaded
        through to prefixes_for_interface on every burst and interface."""
        allowed = (IPv6Network("2601:240::/26"),)
        actions = Actions(
            make_settings(
                track_file=self.track,
                dropin_root=self.settings.dropin_root,
                deprecate_within=allowed,
            )
        )
        with (
            mock.patch.object(actions_mod, "apply_networkd"),
            mock.patch.object(actions_mod, "send_ra_packet"),
            mock.patch.object(
                actions_mod, "prefixes_for_interface", return_value=[]
            ) as prefixes,
            mock.patch.object(
                actions_mod,
                "link_locals_for_interface",
                return_value=[IPv6Address("fe80::3")],
            ),
            mock.patch.object(actions_mod, "DEPRECATION_BURST_GAP_S", 0.0),
        ):
            await actions.ensure_failover()
        self.assertTrue(prefixes.call_args_list)
        for call in prefixes.call_args_list:
            self.assertEqual(call.kwargs["within"], allowed)

    async def test_failover_already_applied_is_quiet(self) -> None:
        for path in self.dropins.values():
            path.write_text(DROPIN_BODY)
        write_track_file(self.track, 1)
        with (
            mock.patch.object(actions_mod, "apply_networkd") as apply_nd,
            mock.patch.object(actions_mod, "send_ra_packet") as send,
        ):
            await self.actions.ensure_failover()
        # No churn: networkd is not poked and no RAs are re-sent every tick.
        apply_nd.assert_not_called()
        send.assert_not_called()

    async def test_fallback_removes_dropins(self) -> None:
        for path in self.dropins.values():
            path.write_text(DROPIN_BODY)
        with mock.patch.object(actions_mod, "apply_networkd") as apply_nd:
            await self.actions.ensure_fallback()
        for path in self.dropins.values():
            self.assertFalse(path.exists())
        # Removing the file is inert until networkd re-reads it.
        apply_nd.assert_called_once_with(("vlan69", "vlan70", "br-k8"))
        self.assertEqual(self.track.read_text(), "0\n")

    async def test_fallback_retries_if_networkd_fails(self) -> None:
        for path in self.dropins.values():
            path.write_text(DROPIN_BODY)
        with (
            mock.patch.object(
                actions_mod, "apply_networkd", side_effect=NetworkdError("denied")
            ),
            self.assertRaises(NetworkdError),
        ):
            await self.actions.ensure_fallback()
        for path in self.dropins.values():
            self.assertTrue(path.exists())
        with mock.patch.object(actions_mod, "apply_networkd") as apply_nd:
            await self.actions.ensure_fallback()
        apply_nd.assert_called_once()
        self.assertEqual(self.track.read_text(), "0\n")

    async def test_fallback_nothing_present(self) -> None:
        with mock.patch.object(actions_mod, "apply_networkd") as apply_nd:
            await self.actions.ensure_fallback()
        apply_nd.assert_not_called()
        self.assertEqual(self.track.read_text(), "0\n")


class StandbyActionsTest(unittest.IsolatedAsyncioTestCase):
    """ensure_standby: burst on mode change, single refresh on steady state."""

    def setUp(self) -> None:
        self._dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._dir.cleanup)
        self.track = Path(self._dir.name) / "att_weight"
        self.proc = Path(self._dir.name) / "if_inet6"
        # One own-ISP /64 on vlan69 (home2's real PD-derived shape:
        # 2601:241:8500:7d21::69), plus on-link noise that must not leak in.
        # Hex here is the raw 16-byte address.
        self.proc.write_text(
            "\n".join(
                [
                    "2601024185007d210000000000000069 05 40 00 80 vlan69",
                    "fd000001000000000000000000000002 05 40 00 80 vlan69",
                    "fe800000000000000000000000000003 05 40 20 80 vlan69",
                    "",
                ]
            )
        )
        self.settings = make_settings(
            standby_deprecate=True,
            deprecate_within=(IPv6Network("2601:240::/26"),),
            track_file=self.track,
        )
        self.actions = Actions(self.settings)

    def _patch_net(self) -> Any:
        from wan_healthcheck.ra import link_locals_for_interface as real_ll
        from wan_healthcheck.ra import prefixes_for_interface as real_prefixes

        proc = self.proc
        prefixes = mock.patch.object(
            actions_mod,
            "prefixes_for_interface",
            side_effect=lambda interface, proc_path=None, within=(): real_prefixes(
                interface, proc, within
            ),
        )
        link_locals = mock.patch.object(
            actions_mod,
            "link_locals_for_interface",
            side_effect=lambda interface, proc_path=None: real_ll(interface, proc),
        )
        combo = mock.patch.object(actions_mod, "send_ra_packet")
        prefixes.start()
        self.addCleanup(prefixes.stop)
        link_locals.start()
        self.addCleanup(link_locals.stop)
        send = combo.start()
        self.addCleanup(combo.stop)
        return send

    def _packet_prefixes(self, packet: bytes) -> list[str]:
        from scapy.layers.inet6 import ICMPv6NDOptPrefixInfo, ICMPv6ND_RA

        seen: list[str] = []
        layer = ICMPv6ND_RA(packet).getlayer(ICMPv6NDOptPrefixInfo)
        while layer is not None:
            seen.append(f"{layer.prefix}/{layer.prefixlen}")
            layer = layer.payload.getlayer(ICMPv6NDOptPrefixInfo)
        return seen

    async def test_standby_burst_then_refresh(self) -> None:
        from scapy.layers.inet6 import ICMPv6ND_RA

        send = self._patch_net()
        with mock.patch.object(actions_mod, "DEPRECATION_BURST_GAP_S", 0.0):
            await self.actions.ensure_standby(promoted=False)
        # Full deprecation burst: 3 bursts x only vlan69 has a source.
        self.assertEqual(send.call_count, 3)
        packet = send.call_args[0][0]
        parsed = ICMPv6ND_RA(packet)
        # Still a router: 0 here would withdraw networkd's own advert.
        self.assertEqual(parsed.routerlifetime, 30)
        self.assertEqual(parsed.prf, 3)  # Low
        self.assertEqual(self._packet_prefixes(packet), ["2601:241:8500:7d21::/64"])
        # Steady state: one refresh pass, not another burst.
        send.reset_mock()
        await self.actions.ensure_standby(promoted=False)
        self.assertEqual(send.call_count, 1)
        self.assertEqual(ICMPv6ND_RA(send.call_args[0][0]).routerlifetime, 30)

    async def test_standby_is_a_router_only_from_networkds_source(self) -> None:
        # A live lifetime from the second link-local would give clients a
        # duplicate default router for the same box.
        from scapy.layers.inet6 import ICMPv6ND_RA

        with self.proc.open("a") as proc:
            proc.write("fe800000000000003a0525fffe3bf420 05 40 20 80 vlan69\n")
        send = self._patch_net()
        with mock.patch.object(actions_mod, "DEPRECATION_BURST_GAP_S", 0.0):
            await self.actions.ensure_standby(promoted=False)
        lifetimes = {
            str(call[0][2]): ICMPv6ND_RA(call[0][0]).routerlifetime
            for call in send.call_args_list
        }
        self.assertEqual(lifetimes, {"fe80::3": 30, "fe80::3a05:25ff:fe3b:f420": 0})

    async def test_failover_withdraws_the_router(self) -> None:
        # The same box with a dead WAN: every advert must carry lifetime 0.
        from scapy.layers.inet6 import ICMPv6ND_RA

        tmpdir = Path(self._dir.name) / "failover-dropins"
        tmpdir.mkdir()
        send = self._patch_net()
        with (
            mock.patch.object(actions_mod, "DEPRECATION_BURST_GAP_S", 0.0),
            mock.patch.object(actions_mod, "apply_networkd"),
            mock.patch.object(
                actions_mod,
                "dropin_path",
                side_effect=lambda iface, root: tmpdir / f"{iface}.conf",
            ),
        ):
            await self.actions.ensure_failover()
        self.assertEqual(send.call_count, 3)
        for call in send.call_args_list:
            self.assertEqual(ICMPv6ND_RA(call[0][0]).routerlifetime, 0)

    async def test_promotion_burst_prefers_prefix(self) -> None:
        from scapy.layers.inet6 import ICMPv6NDOptPrefixInfo, ICMPv6ND_RA

        send = self._patch_net()
        with mock.patch.object(actions_mod, "PROMOTION_BURST_GAP_S", 0.0):
            await self.actions.ensure_standby(promoted=True)
        self.assertEqual(send.call_count, 5)
        packet = send.call_args[0][0]
        parsed = ICMPv6ND_RA(packet)
        self.assertEqual(parsed.routerlifetime, 30)
        self.assertEqual(parsed.prf, 0)  # Medium
        layer = parsed.getlayer(ICMPv6NDOptPrefixInfo)
        assert layer is not None
        self.assertEqual(layer.preferredlifetime, 300)
        self.assertEqual(layer.validlifetime, 7200)

    async def test_each_interface_carries_only_its_own_prefix(self) -> None:
        # A second own-ISP /64 on vlan70 (home2's real shape: one SubnetId
        # per LAN). Each link's packet must carry only its own prefix - a
        # client hearing an off-link PIO treats it as on-link for this link.
        self.proc.write_text(
            "\n".join(
                [
                    "2601024185007d210000000000000069 05 40 00 80 vlan69",
                    "2601024185007d220000000000000069 05 40 00 80 vlan70",
                    "fe800000000000000000000000000003 05 40 20 80 vlan69",
                    "fe800000000000000000000000000003 06 40 20 80 vlan70",
                    "",
                ]
            )
        )
        send = self._patch_net()
        with mock.patch.object(actions_mod, "DEPRECATION_BURST_GAP_S", 0.0):
            await self.actions.ensure_standby(promoted=False)
        by_iface: dict[str, list[str]] = {}
        for call in send.call_args_list:
            iface = call[0][1]
            by_iface.setdefault(iface, []).append(
                ",".join(self._packet_prefixes(call[0][0]))
            )
        self.assertEqual(by_iface["vlan69"][0], "2601:241:8500:7d21::/64")
        self.assertEqual(by_iface["vlan70"][0], "2601:241:8500:7d22::/64")
        for prefixes in by_iface.values():
            for entry in prefixes:
                self.assertEqual(len(entry.split(",")), 1)

    async def test_no_prefixes_sends_nothing(self) -> None:
        self.proc.write_text("fe800000000000000000000000000003 05 40 20 80 vlan69\n")
        send = self._patch_net()
        with self.assertLogs(actions_mod.LOG, level="WARNING"):
            await self.actions.ensure_standby(promoted=False)
        send.assert_not_called()

    async def test_no_prefixes_skips_burst_but_records_drained(self) -> None:
        # Standby with no own-ISP prefix yet (pre-PD-lease): the failover
        # path still drains the router via networkd; it just has no prefix
        # information to send. Must not raise. Uses this class's temp
        # dropin_root via dropin_path patching (no dropin dirs exist here).
        tmpdir = Path(self._dir.name) / "dropins"
        tmpdir.mkdir()
        with (
            mock.patch.object(actions_mod, "apply_networkd"),
            mock.patch.object(actions_mod, "send_ra_packet") as send,
            mock.patch.object(actions_mod, "prefixes_for_interface", return_value=[]),
            mock.patch.object(
                actions_mod,
                "link_locals_for_interface",
                return_value=[IPv6Address("fe80::3")],
            ),
            mock.patch.object(
                actions_mod,
                "dropin_path",
                side_effect=lambda iface, root: tmpdir / f"{iface}.conf",
            ),
        ):
            await self.actions.ensure_failover()
        send.assert_not_called()
        for iface in ("vlan69", "vlan70", "br-k8"):
            self.assertIn("IPv6SendRA=no", (tmpdir / f"{iface}.conf").read_text())

    async def test_failover_rolls_back_dropins_if_networkd_fails(self) -> None:
        # Leaving the files behind would make the next tick see nothing
        # missing and skip the work, so networkd would never read them:
        # IPv4 fails over while IPv6 silently does not.
        with (
            mock.patch.object(
                actions_mod, "apply_networkd", side_effect=NetworkdError("denied")
            ),
            mock.patch.object(actions_mod, "send_ra_packet"),
            # StandbyActionsTest has no dropin dirs; give failover a live
            # (empty) prefix lookup so it reaches the failing apply step.
            mock.patch.object(actions_mod, "prefixes_for_interface", return_value=[]),
            mock.patch.object(
                actions_mod,
                "dropin_path",
                side_effect=lambda iface, root: Path(tempfile.gettempdir())
                / f"whc-test-{iface}.conf",
            ),
        ):
            with self.assertRaises(NetworkdError):
                await self.actions.ensure_failover()
        # And the failover must not be recorded as done.
        self.assertFalse(self.track.exists())
