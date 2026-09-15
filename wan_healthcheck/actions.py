"""The three switches a failover flips, and their reversal."""

import asyncio
from ipaddress import IPv6Network
from pathlib import Path

from .config import Settings
from .keepalived import write_track_file
from .log import LOG
from .networkd import (
    DROPIN_BODY,
    NetworkdError,
    apply_networkd,
    dropin_path,
)
from .ra import (
    DEPRECATION_BURSTS,
    DEPRECATION_BURST_GAP_S,
    PROMOTION_BURST_GAP_S,
    PROMOTION_BURSTS,
    ROUTER_PREF_LOW,
    ROUTER_PREF_MEDIUM,
    build_router_advert,
    link_locals_for_interface,
    prefixes_for_interface,
    send_ra_packet,
)


class Actions:
    """Applies/reverses the failover side effects, idempotently.

    RA suppression is done by dropping a `IPv6SendRA=no` file into networkd's
    drop-in directory rather than by firewalling the packets. Blocking them in
    nftables' OUTPUT hook returns EPERM to networkd, which makes sd-radv stop
    its RA timer permanently and silently - it never resumes, so IPv6 could
    not fail back. Letting networkd stop on purpose also gets its own graceful
    RFC 4861 shutdown advert (router lifetime 0) for free.

    A standby-mode router (one whose own prefixes should stay out of the
    source-selection running while the primary is healthy) instead keeps its
    prefixes deprecated with daemon-sent RAs - router lifetime 0, preferred
    lifetime 0 - and promotes them (preferred 300, router Medium) while the
    primary reports failed over. Those packets never make this box a
    default router; only prefix information rides along.

    In dry-run nothing is executed - every action is logged as "would ...".
    """

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        # Dry-run has no state to diff against, so intent is tracked here to
        # keep the monitor loop from logging the same line every tick.
        self._last_dry_intent: str | None = None
        # Last standby/promotion mode actually advertised on the wire, so
        # steady state is an occasional refresh rather than a burst per tick.
        # None = nothing sent yet this process lifetime.
        self._last_advertised_mode: str | None = None

    def _dropins(self) -> list[Path]:
        return [
            dropin_path(interface, self._settings.dropin_root)
            for interface in self._settings.ra_interfaces
        ]

    def _prefix_packet(
        self, *, promoted: bool
    ) -> tuple[dict[str, list[str]], bytes] | None:
        """One vehicle packet per mode; None when there is nothing to say.

        Prefixes are read per call (not cached) so a DHCPv6-PD renumber
        takes effect on the next send without a restart. Returns the
        per-interface prefixes alongside the packet for logging.
        """
        s = self._settings
        by_interface: dict[str, list[str]] = {}
        all_prefixes: list[str] = []
        for interface in s.ra_interfaces:
            prefixes = prefixes_for_interface(interface, within=s.deprecate_within)
            by_interface[interface] = [str(p) for p in prefixes]
            for prefix in prefixes:
                if str(prefix) not in all_prefixes:
                    all_prefixes.append(str(prefix))
        if not all_prefixes:
            # No own-ISP prefix on any RA interface (before the first PD
            # lease, or after a renumber out of deprecate_within): nothing
            # to deprecate or promote, and an empty RA would be pointless.
            return None
        # The union is sent on every interface: clients roam between LAN
        # segments, and a prefix missing from a link's advert keeps whatever
        # lifetime the client last heard - exactly the staleness this exists
        # to prevent.
        networks = [IPv6Network(p) for p in all_prefixes]
        if promoted:
            packet = build_router_advert(
                networks,
                valid_lifetime=s.promote_valid_lifetime,
                preferred_lifetime=s.promote_preferred_lifetime,
                router_lifetime=30,
                router_preference=ROUTER_PREF_MEDIUM,
            )
        else:
            packet = build_router_advert(
                networks,
                router_preference=ROUTER_PREF_LOW,
            )
        return by_interface, packet

    async def _burst_prefix_adverts(self, *, promoted: bool) -> None:
        """Send a full burst of standby-deprecation or promotion RAs.

        Restricted to `deprecate_within` when set, so a router that also holds
        an address in its peer's ISP space cannot touch the peer's healthy
        prefix.
        """
        built = self._prefix_packet(promoted=promoted)
        if built is None:
            LOG.warning(
                "No own-ISP prefixes on %s; skipping %s RAs",
                ",".join(self._settings.ra_interfaces),
                "promotion" if promoted else "standby-deprecation",
            )
            return
        by_interface, packet = built
        bursts = PROMOTION_BURSTS if promoted else DEPRECATION_BURSTS
        gap = PROMOTION_BURST_GAP_S if promoted else DEPRECATION_BURST_GAP_S
        kind = "promotion" if promoted else "standby-deprecation"
        for burst in range(bursts):
            for interface in self._settings.ra_interfaces:
                for source in link_locals_for_interface(interface):
                    try:
                        send_ra_packet(packet, interface, source)
                    except OSError as exc:
                        LOG.error(
                            "Failed to send %s RA on %s from %s: %s",
                            kind,
                            interface,
                            source,
                            exc,
                        )
                LOG.info(
                    "Sent %s RA burst %d/%d on %s (%s)",
                    kind,
                    burst + 1,
                    bursts,
                    interface,
                    ",".join(by_interface[interface]) or "no prefixes",
                )
            if burst + 1 < bursts:
                await asyncio.sleep(gap)

    async def _send_deprecation_ras(self) -> None:
        """Deprecate the advertised prefixes (preferred lifetime 0).

        networkd's own shutdown advert withdraws this box as a *router* but
        carries no prefix information, so clients keep the WAN-derived prefix
        as preferred. Only rule 3 of RFC 6724 (avoid deprecated addresses) is
        mandatory in every stack; rule 5.5 (prefer the next hop's prefix) is
        optional and, measured, macOS implements it while Linux does not. So
        this is what makes every client move off the dead prefix uniformly.

        Sent *after* networkd has gone quiet - otherwise its next scheduled
        advert would re-advertise the prefix at its normal lifetime and undo
        the deprecation within seconds.

        Restricted to `deprecate_within` when set, so a router that also holds
        an address in its peer's ISP space cannot deprecate the peer's healthy
        prefix across the LAN.
        """
        await self._burst_prefix_adverts(promoted=False)

    async def ensure_failover(self) -> None:
        s = self._settings
        if s.dry_run:
            if self._last_dry_intent != "failover":
                LOG.warning(
                    "DRY-RUN: would stop RAs on %s via networkd drop-ins, "
                    "send deprecation RAs, and write 1 to %s",
                    ",".join(s.ra_interfaces),
                    s.track_file,
                )
                self._last_dry_intent = "failover"
            return
        missing = [path for path in self._dropins() if not path.exists()]
        if missing:
            for path in missing:
                path.write_text(DROPIN_BODY)
            try:
                apply_networkd(s.ra_interfaces)
            except NetworkdError:
                # Roll the files back, or the next tick sees nothing missing
                # and assumes the job is done - leaving drop-ins on disk that
                # networkd never read, so IPv4 fails over and IPv6 does not.
                for path in missing:
                    path.unlink(missing_ok=True)
                raise
            LOG.warning(
                "Stopped RAs on %s (networkd sent its lifetime-0 withdrawal)",
                ",".join(s.ra_interfaces),
            )
            await self._send_deprecation_ras()
        if write_track_file(s.track_file, 1):
            LOG.warning("Wrote 1 to %s (keepalived VRRP priority drops)", s.track_file)

    async def ensure_fallback(self) -> None:
        s = self._settings
        if s.dry_run:
            if self._last_dry_intent != "fallback":
                LOG.info(
                    "DRY-RUN: would remove networkd drop-ins on %s and write "
                    "0 to %s",
                    ",".join(s.ra_interfaces),
                    s.track_file,
                )
                self._last_dry_intent = "fallback"
            return
        present = [path for path in self._dropins() if path.exists()]
        if present:
            for path in present:
                path.unlink()
            apply_networkd(s.ra_interfaces)
            LOG.warning("Resumed RAs on %s", ",".join(s.ra_interfaces))
        if write_track_file(s.track_file, 0):
            LOG.warning(
                "Wrote 0 to %s (keepalived VRRP priority restored)", s.track_file
            )

    async def ensure_standby(self, *, promoted: bool) -> None:
        """Keep own prefixes deprecated (or promoted) while staying a peer.

        No networkd drop-ins, no track-file write: this box keeps routing
        and advertising as a router at low preference. Only the prefix
        information option lifetimes move, so clients pick the primary's
        source (standby) or this one (promoted). Idempotent: a mode change
        sends a full burst, steady state only refreshes.
        """
        s = self._settings
        mode = "promoted" if promoted else "standby"
        if s.dry_run:
            if self._last_dry_intent != mode:
                LOG.info(
                    "DRY-RUN: would send %s RAs on %s",
                    mode,
                    ",".join(s.ra_interfaces),
                )
                self._last_dry_intent = mode
            return
        if self._last_advertised_mode != mode:
            await self._burst_prefix_adverts(promoted=promoted)
            self._last_advertised_mode = mode
            return
        # Steady state: refresh the last advertised lifetimes before
        # clients can age them out. A single burst pass, not the full
        # multi-burst, keeps the wire quiet while healthy.
        built = self._prefix_packet(promoted=promoted)
        if built is None:
            return
        _, packet = built
        for interface in s.ra_interfaces:
            for source in link_locals_for_interface(interface):
                try:
                    send_ra_packet(packet, interface, source)
                except OSError as exc:
                    LOG.error(
                        "Failed to refresh %s RA on %s from %s: %s",
                        mode,
                        interface,
                        source,
                        exc,
                    )
