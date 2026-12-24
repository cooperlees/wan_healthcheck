"""The health verdict, its hysteresis, and the peer gate."""

import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Literal

from .probe import family_failing_pct, family_results, group_by_family

# What standby RAs currently say about this router's own prefixes.
type PrefixMode = Literal["standby", "promoted"]


@dataclass(slots=True)
class HealthState:
    healthy: bool = True
    forced_failover: bool = False
    consecutive_successes: int = 0
    consecutive_failures: int = 0
    last_change: float = field(default_factory=time.time)
    probe_results: dict[str, bool] = field(default_factory=dict)
    # Track file mtime, refreshed each tick - durable across daemon restarts.
    state_since: float = field(default_factory=time.time)
    # Peer (backup router) health. Defaults True so that with no peer
    # configured the gate is transparent and behaviour is unchanged.
    peer_healthy: bool = True
    peer_reachable: bool = True
    peer_checked: bool = False
    consecutive_peer_failures: int = 0
    # Promotion watch (the standby router's view of the primary): whether
    # the watched peer currently reports failed_over, i.e. traffic belongs
    # here. Damped with the same fall/rise cadence as the WAN verdict so a
    # flapping primary does not flap every client's source address with it.
    peer_failed_over: bool = False
    consecutive_peer_failed_over: int = 0
    consecutive_peer_not_failed_over: int = 0
    # Last prefix-advert mode applied on the wire by ensure_standby.
    prefix_mode: PrefixMode = "standby"

    @property
    def failed_over(self) -> bool:
        """Whether traffic should be on the backup router.

        Gated on the peer: failing over to a backup that has no working
        internet makes an outage worse, not better - it just moves everyone
        onto a second dead path. A forced failover bypasses the gate, since
        that is an operator saying "do it anyway".
        """
        if self.forced_failover:
            return True
        return not self.healthy and self.peer_healthy

    @property
    def failover_suppressed(self) -> bool:
        """WAN is degraded but we are staying put because the peer is no
        better. Worth surfacing - it looks identical to "healthy" otherwise."""
        return not self.healthy and not self.peer_healthy

    def record_peer_failover(self, failed_over: bool, fall: int, rise: int) -> bool:
        """Fold one peer-failover poll into the damped counters.

        Mirrors record_round's asymmetry: promote fast (fall), demote slow
        (rise) - a recovering primary must look stable for ~rise ticks
        before clients are moved back, or a flapping WAN flaps every flow
        with it. Returns True on a peer_failed_over transition."""
        if failed_over:
            self.consecutive_peer_failed_over += 1
            self.consecutive_peer_not_failed_over = 0
        else:
            self.consecutive_peer_not_failed_over += 1
            self.consecutive_peer_failed_over = 0
        if not self.peer_failed_over and self.consecutive_peer_failed_over >= fall:
            self.peer_failed_over = True
            return True
        if self.peer_failed_over and self.consecutive_peer_not_failed_over >= rise:
            self.peer_failed_over = False
            return True
        return False

    def record_round(self, round_ok: bool, fall: int, rise: int) -> bool:
        """Fold one probe round into the hysteresis counters; True on a
        verdict transition."""
        if round_ok:
            self.consecutive_successes += 1
            self.consecutive_failures = 0
        else:
            self.consecutive_failures += 1
            self.consecutive_successes = 0
        if self.healthy and self.consecutive_failures >= fall:
            self.healthy = False
            self.last_change = time.time()
            return True
        if not self.healthy and self.consecutive_successes >= rise:
            self.healthy = True
            self.last_change = time.time()
            return True
        return False

    def snapshot(self, family_fail_pct: float) -> dict[str, Any]:
        return {
            "healthy": self.healthy,
            "forced_failover": self.forced_failover,
            "failed_over": self.failed_over,
            "consecutive_successes": self.consecutive_successes,
            "consecutive_failures": self.consecutive_failures,
            "last_change": self.last_change,
            "last_change_iso": datetime.fromtimestamp(self.last_change).isoformat(),
            "probe_results": dict(self.probe_results),
            "family_results": family_results(self.probe_results, family_fail_pct),
            "family_failing_pct": {
                family: family_failing_pct(oks)
                for family, oks in group_by_family(self.probe_results).items()
            },
            "family_fail_pct": family_fail_pct,
            "peer_healthy": self.peer_healthy,
            "peer_reachable": self.peer_reachable,
            "peer_checked": self.peer_checked,
            "peer_failed_over": self.peer_failed_over,
            "prefix_mode": self.prefix_mode,
            "failover_suppressed": self.failover_suppressed,
            "state_since": self.state_since,
            "state_since_iso": datetime.fromtimestamp(self.state_since).isoformat(),
        }
