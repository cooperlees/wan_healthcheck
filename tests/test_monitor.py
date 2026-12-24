import asyncio
import unittest
from typing import Any
from unittest import mock
from wan_healthcheck import monitor as monitor_mod
from wan_healthcheck.metrics import Metrics
from wan_healthcheck.monitor import Monitor
from wan_healthcheck.state import HealthState
from .helpers import make_settings


class PeerGateTest(unittest.IsolatedAsyncioTestCase):
    """Failing over to a backup that has no internet makes an outage worse."""

    def _monitor(self, **overrides: Any) -> Monitor:
        settings = make_settings(fall=2, rise=2, **overrides)
        actions = mock.MagicMock()
        actions.ensure_failover = mock.AsyncMock()
        actions.ensure_fallback = mock.AsyncMock()
        return Monitor(settings, HealthState(), Metrics(), actions)

    @staticmethod
    def _results(ok: bool) -> dict[str, bool]:
        return dict.fromkeys(("1.1.1.1", "8.8.8.8", "2606::1", "2001::8"), ok)

    def test_no_peer_configured_is_transparent(self) -> None:
        state = HealthState(healthy=False)
        self.assertTrue(state.failed_over)
        self.assertFalse(state.failover_suppressed)

    def test_unhealthy_peer_blocks_failover(self) -> None:
        state = HealthState(healthy=False, peer_healthy=False)
        self.assertFalse(state.failed_over)
        self.assertTrue(state.failover_suppressed)

    def test_forced_bypasses_the_gate(self) -> None:
        state = HealthState(healthy=False, peer_healthy=False, forced_failover=True)
        self.assertTrue(state.failed_over)

    def test_healthy_peer_allows_failover(self) -> None:
        state = HealthState(healthy=False, peer_healthy=True)
        self.assertTrue(state.failed_over)

    async def test_degraded_wan_with_dead_peer_holds_position(self) -> None:
        monitor = self._monitor(peer_url="http://[fd00:1::3]:42")
        with mock.patch.object(
            monitor_mod,
            "api_request",
            new=mock.AsyncMock(return_value={"healthy": False}),
        ):
            await monitor.tick(self._results(False))
            await monitor.tick(self._results(False))
        self.assertFalse(monitor.state.healthy)
        self.assertTrue(monitor.state.failover_suppressed)
        monitor.actions.ensure_failover.assert_not_awaited()
        get = monitor.metrics.registry.get_sample_value
        self.assertEqual(get("wan_healthcheck_failover_suppressed"), 1)
        self.assertEqual(get("wan_healthcheck_failed_over"), 0)

    async def test_degraded_wan_with_live_peer_fails_over(self) -> None:
        monitor = self._monitor(peer_url="http://[fd00:1::3]:42")
        with mock.patch.object(
            monitor_mod,
            "api_request",
            new=mock.AsyncMock(return_value={"healthy": True}),
        ):
            await monitor.tick(self._results(False))
            await monitor.tick(self._results(False))
        monitor.actions.ensure_failover.assert_awaited()
        self.assertEqual(
            monitor.metrics.registry.get_sample_value("wan_healthcheck_failed_over"),
            1,
        )

    async def test_peer_unreachable_tolerated_then_marked_down(self) -> None:
        monitor = self._monitor(peer_url="http://[fd00:1::3]:42")
        with mock.patch.object(
            monitor_mod, "api_request", new=mock.AsyncMock(return_value=None)
        ):
            await monitor.tick(self._results(True))
            # One blip must not disqualify the peer (fall=2 here).
            self.assertTrue(monitor.state.peer_healthy)
            self.assertFalse(monitor.state.peer_reachable)
            await monitor.tick(self._results(True))
        self.assertFalse(monitor.state.peer_healthy)
        self.assertEqual(
            monitor.metrics.registry.get_sample_value("wan_healthcheck_peer_reachable"),
            0,
        )

    async def test_peer_that_has_itself_failed_over_is_still_viable(self) -> None:
        # A peer reporting failed_over moved traffic somewhere; that does not
        # mean it lacks internet.
        monitor = self._monitor(peer_url="http://[fd00:1::3]:42")
        with mock.patch.object(
            monitor_mod,
            "api_request",
            new=mock.AsyncMock(return_value={"healthy": True, "failed_over": True}),
        ):
            await monitor.tick(self._results(False))
            await monitor.tick(self._results(False))
        monitor.actions.ensure_failover.assert_awaited()

    async def test_peer_polled_at_its_own_url(self) -> None:
        monitor = self._monitor(peer_url="http://[fd00:1::3]:42")
        api = mock.AsyncMock(return_value={"healthy": True})
        with mock.patch.object(monitor_mod, "api_request", new=api):
            await monitor.tick(self._results(True))
        self.assertEqual(api.await_args[0][1:], ("GET", "/api/v1/status"))
        self.assertEqual(api.await_args[1]["base"], "http://[fd00:1::3]:42")


class MonitorTickTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self.settings = make_settings(fall=2, rise=2)
        self.state = HealthState()
        self.metrics = Metrics()
        self.actions = mock.MagicMock()
        self.actions.ensure_failover = mock.AsyncMock()
        self.actions.ensure_fallback = mock.AsyncMock()
        self.monitor = Monitor(self.settings, self.state, self.metrics, self.actions)

    @staticmethod
    def _results(ok: bool) -> dict[str, bool]:
        return dict.fromkeys(("1.1.1.1", "8.8.8.8", "2606::1", "2001::8"), ok)

    async def test_fall_then_rise(self) -> None:
        get = self.metrics.registry.get_sample_value
        await self.monitor.tick(self._results(False))
        self.assertTrue(self.state.healthy)
        self.actions.ensure_fallback.assert_awaited()
        await self.monitor.tick(self._results(False))
        self.assertFalse(self.state.healthy)
        self.actions.ensure_failover.assert_awaited()
        self.assertEqual(get("wan_healthcheck_failovers_total"), 1)
        self.assertEqual(get("wan_healthcheck_healthy"), 0)
        await self.monitor.tick(self._results(True))
        await self.monitor.tick(self._results(True))
        self.assertTrue(self.state.healthy)
        self.assertEqual(get("wan_healthcheck_fallbacks_total"), 1)
        self.assertEqual(
            get("wan_healthcheck_rounds_total", {"result": "unhealthy"}), 2
        )
        self.assertEqual(get("wan_healthcheck_rounds_total", {"result": "healthy"}), 2)

    async def test_heartbeat_is_rate_limited(self) -> None:
        with self.assertLogs(monitor_mod.LOG, level="INFO") as logs:
            for _ in range(5):
                await self.monitor.tick(self._results(True))
        beats = [r for r in logs.records if "heartbeat:" in r.getMessage()]
        self.assertEqual(len(beats), 1, "one beat, not one per tick")
        self.assertIn("att HEALTHY (armed)", beats[0].getMessage())
        self.assertIn("ipv4=0%failing", beats[0].getMessage())

    async def test_heartbeat_repeats_after_interval(self) -> None:
        self.monitor.settings = make_settings(heartbeat_s=0.001)
        with self.assertLogs(monitor_mod.LOG, level="INFO") as logs:
            await self.monitor.tick(self._results(True))
            await asyncio.sleep(0.002)
            await self.monitor.tick(self._results(True))
        beats = [r for r in logs.records if "heartbeat:" in r.getMessage()]
        self.assertEqual(len(beats), 2)

    async def test_heartbeat_disabled_by_zero(self) -> None:
        self.monitor.settings = make_settings(heartbeat_s=0)
        with self.assertLogs(monitor_mod.LOG, level="INFO") as logs:
            await self.monitor.tick(self._results(True))
            LOG_MARKER = "marker so assertLogs has a record"
            monitor_mod.LOG.info(LOG_MARKER)
        self.assertEqual(
            [r for r in logs.records if "heartbeat:" in r.getMessage()], []
        )

    async def test_heartbeat_reports_degraded_and_dry_run(self) -> None:
        self.monitor.settings = make_settings(dry_run=True, fall=1)
        with self.assertLogs(monitor_mod.LOG, level="INFO") as logs:
            await self.monitor.tick(self._results(False))
        beat = next(r for r in logs.records if "heartbeat:" in r.getMessage())
        self.assertIn("att DEGRADED (report-only)", beat.getMessage())
        self.assertIn("ipv4=100%failing", beat.getMessage())

    async def test_forced_state_wins_over_healthy_probes(self) -> None:
        self.state.forced_failover = True
        await self.monitor.tick(self._results(True))
        self.actions.ensure_failover.assert_awaited()
        self.actions.ensure_fallback.assert_not_awaited()


class StandbyPromotionTest(unittest.IsolatedAsyncioTestCase):
    """The backup router's prefix lifecycle: deprecated while the primary
    is healthy, promoted while it reports failed over, damped on return."""

    def _monitor(self, **overrides: Any) -> Monitor:
        settings = make_settings(
            fall=2,
            rise=3,
            standby_deprecate=True,
            promote_on_peer_failover_url="http://[fd00:1::2]:42",
            **overrides,
        )
        actions = mock.MagicMock()
        actions.ensure_failover = mock.AsyncMock()
        actions.ensure_fallback = mock.AsyncMock()
        actions.ensure_standby = mock.AsyncMock()
        return Monitor(settings, HealthState(), Metrics(), actions)

    @staticmethod
    def _results(ok: bool) -> dict[str, bool]:
        return dict.fromkeys(("1.1.1.1", "8.8.8.8", "2606::1", "2001::8"), ok)

    async def test_own_wan_recovery_undoes_the_failover(self) -> None:
        # Regression: the standby branch never called ensure_fallback, so
        # drop-ins and the track file outlived the outage.
        monitor = self._monitor()
        calls = mock.MagicMock()
        calls.attach_mock(monitor.actions.ensure_failover, "failover")
        calls.attach_mock(monitor.actions.ensure_fallback, "fallback")
        calls.attach_mock(monitor.actions.ensure_standby, "standby")
        with mock.patch.object(
            monitor_mod, "api_request", new=mock.AsyncMock(return_value={})
        ):
            for ok in (True, False, False):  # fall=2
                await monitor.tick(self._results(ok))
            self.assertTrue(monitor.state.failed_over)
            calls.reset_mock()
            for _ in range(3):  # rise=3
                await monitor.tick(self._results(True))
        self.assertFalse(monitor.state.failed_over)
        # On the very tick it recovers, and undo comes before standby.
        self.assertEqual(
            [c[0] for c in calls.mock_calls],
            ["failover", "failover", "fallback", "standby"],
        )

    async def test_healthy_peer_means_standby(self) -> None:
        monitor = self._monitor()
        with mock.patch.object(
            monitor_mod, "api_request", new=mock.AsyncMock(return_value={})
        ):
            await monitor.tick(self._results(True))
        monitor.actions.ensure_standby.assert_awaited_once_with(promoted=False)
        self.assertEqual(monitor.state.prefix_mode, "standby")

    async def test_failed_over_peer_promotes_after_fall(self) -> None:
        monitor = self._monitor()
        with mock.patch.object(
            monitor_mod,
            "api_request",
            new=mock.AsyncMock(return_value={"failed_over": True}),
        ):
            await monitor.tick(self._results(True))
            monitor.actions.ensure_standby.assert_awaited_once_with(promoted=False)
            await monitor.tick(self._results(True))
        monitor.actions.ensure_standby.assert_awaited_with(promoted=True)
        self.assertEqual(monitor.state.prefix_mode, "promoted")
        self.assertEqual(
            monitor.metrics.registry.get_sample_value(
                "wan_healthcheck_prefix_promoted"
            ),
            1,
        )

    async def test_demotion_waits_for_rise(self) -> None:
        # rise=3: two healthy polls after a promotion must NOT demote yet -
        # that hold is what keeps a flapping primary from flapping flows.
        monitor = self._monitor()
        failed = mock.AsyncMock(return_value={"failed_over": True})
        healthy = mock.AsyncMock(return_value={"failed_over": False})
        with mock.patch.object(monitor_mod, "api_request", new=failed):
            await monitor.tick(self._results(True))
            await monitor.tick(self._results(True))
        self.assertEqual(monitor.state.prefix_mode, "promoted")
        with mock.patch.object(monitor_mod, "api_request", new=healthy):
            await monitor.tick(self._results(True))
            await monitor.tick(self._results(True))
            self.assertEqual(monitor.state.prefix_mode, "promoted")
            await monitor.tick(self._results(True))
        self.assertEqual(monitor.state.prefix_mode, "standby")
        monitor.actions.ensure_standby.assert_awaited_with(promoted=False)

    async def test_unreachable_peer_damps_to_standby(self) -> None:
        monitor = self._monitor()
        monitor.state.peer_failed_over = True
        monitor.state.prefix_mode = "promoted"
        with mock.patch.object(
            monitor_mod, "api_request", new=mock.AsyncMock(return_value=None)
        ):
            await monitor.tick(self._results(True))
            await monitor.tick(self._results(True))
            self.assertEqual(monitor.state.prefix_mode, "promoted")
            await monitor.tick(self._results(True))
        self.assertEqual(monitor.state.prefix_mode, "standby")

    async def test_own_degraded_wan_wins_over_promotion(self) -> None:
        # A dead own-WAN must drain via the failover path, never promote -
        # checked on the degraded ticks, where failed_over is already true
        # (fall=2) and the standby path must not run.
        monitor = self._monitor()
        with mock.patch.object(
            monitor_mod,
            "api_request",
            new=mock.AsyncMock(return_value={"failed_over": True}),
        ):
            await monitor.tick(self._results(False))
            monitor.actions.ensure_standby.assert_awaited_once_with(promoted=False)
            await monitor.tick(self._results(False))
        monitor.actions.ensure_failover.assert_awaited()
        # No promotion happened on either tick: first was standby, second
        # was the failover drain.
        for call in monitor.actions.ensure_standby.await_args_list:
            self.assertEqual(call.kwargs, {"promoted": False})

    async def test_no_watch_url_never_standbys(self) -> None:
        # standby_deprecate without a watch URL: standby deprecation still
        # runs (it is the steady state), but nothing can ever promote.
        settings = make_settings(fall=2, rise=3, standby_deprecate=True)
        actions = mock.MagicMock()
        actions.ensure_failover = mock.AsyncMock()
        actions.ensure_fallback = mock.AsyncMock()
        actions.ensure_standby = mock.AsyncMock()
        monitor = Monitor(settings, HealthState(), Metrics(), actions)
        with mock.patch.object(
            monitor_mod, "api_request", new=mock.AsyncMock(return_value={})
        ):
            await monitor.tick(self._results(True))
        monitor.actions.ensure_standby.assert_awaited_once_with(promoted=False)
        # Clears any failover a previous run left behind.
        monitor.actions.ensure_fallback.assert_awaited_once_with()

    async def test_advertise_cadence(self) -> None:
        monitor = self._monitor()
        monitor.actions.ensure_standby.reset_mock()
        with mock.patch.object(
            monitor_mod, "api_request", new=mock.AsyncMock(return_value={})
        ):
            await monitor.tick(self._results(True))
            # Same mode, within the cadence: no re-send.
            await monitor.tick(self._results(True))
        self.assertEqual(monitor.actions.ensure_standby.await_count, 1)
