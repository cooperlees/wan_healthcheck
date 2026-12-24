"""The three switches a failover flips, and their reversal."""

import asyncio
from ipaddress import IPv6Address
from pathlib import Path
from typing import Final, Literal, NamedTuple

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
    LIVE_ROUTER_LIFETIME,
    PROMOTION_BURST_GAP_S,
    PROMOTION_BURSTS,
    ROUTER_PREF_LOW,
    ROUTER_PREF_MEDIUM,
    build_router_advert,
    link_locals_for_interface,
    prefixes_for_interface,
    send_ra_packet,
)
from .state import PrefixMode

type AdvertMode = Literal["failover"] | PrefixMode

ADVERT_KIND: Final[dict[AdvertMode, str]] = {
    "failover": "failover-deprecation",
    "standby": "standby-deprecation",
    "promoted": "promotion",
}


class PrefixAdvert(NamedTuple):
    """One RA to send, and the prefixes it carries (for logging)."""

    interface: str
    source: IPv6Address
    names: list[str]
    packet: bytes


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
    prefixes deprecated with daemon-sent RAs - preferred lifetime 0 - and
    promotes them (preferred 300, router Medium) while the primary reports
    failed over. It is still a router the whole time, so standby RAs carry a
    live router lifetime at Low preference; only a failover sends 0.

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
        self._last_advertised_mode: AdvertMode | None = None

    def _dropins(self) -> list[Path]:
        return [
            dropin_path(interface, self._settings.dropin_root)
            for interface in self._settings.ra_interfaces
        ]

    def _prefix_adverts(self, mode: AdvertMode) -> list[PrefixAdvert]:
        """Every RA one pass sends; empty when there is nothing to say.

        Each interface's packet carries only that interface's own prefixes:
        a client that hears a PIO for an off-link prefix treats it as
        on-link information for *this* link and can mis-source or install a
        bogus on-link route, so the union must not be sprayed everywhere.
        Prefixes are re-read per call (not cached) so a DHCPv6-PD renumber
        takes effect on the next send without a restart.

        Router lifetime depends on the mode:
        - failover: 0. This box is no longer a router.
        - standby: LIVE_ROUTER_LIFETIME at Low preference from the first
          link-local, which is networkd's source (see
          link_locals_for_interface). 0 there would withdraw a router
          networkd is still advertising. Other link-locals send 0: clients
          have no router entry for them, except one left by a promotion.
        - promoted: LIVE_ROUTER_LIFETIME at Medium.
        """
        s = self._settings
        adverts: list[PrefixAdvert] = []
        for interface in s.ra_interfaces:
            prefixes = prefixes_for_interface(interface, within=s.deprecate_within)
            if not prefixes:
                # No own-ISP prefix here (before the first PD lease, or after
                # a renumber out of deprecate_within).
                continue
            names = [str(p) for p in prefixes]
            for index, source in enumerate(link_locals_for_interface(interface)):
                if mode == "promoted":
                    packet = build_router_advert(
                        prefixes,
                        valid_lifetime=s.promote_valid_lifetime,
                        preferred_lifetime=s.promote_preferred_lifetime,
                        router_lifetime=LIVE_ROUTER_LIFETIME,
                        router_preference=ROUTER_PREF_MEDIUM,
                    )
                else:
                    still_router = mode == "standby" and index == 0
                    packet = build_router_advert(
                        prefixes,
                        router_lifetime=LIVE_ROUTER_LIFETIME if still_router else 0,
                        router_preference=ROUTER_PREF_LOW,
                    )
                adverts.append(PrefixAdvert(interface, source, names, packet))
        return adverts

    async def _burst_prefix_adverts(self, mode: AdvertMode) -> None:
        """Send a full burst of failover, standby or promotion RAs.

        Restricted to `deprecate_within` when set, so a router that also holds
        an address in its peer's ISP space cannot touch the peer's healthy
        prefix.
        """
        adverts = self._prefix_adverts(mode)
        kind = ADVERT_KIND[mode]
        if not adverts:
            LOG.warning(
                "No own-ISP prefixes on %s; skipping %s RAs",
                ",".join(self._settings.ra_interfaces),
                kind,
            )
            return
        promoted = mode == "promoted"
        bursts = PROMOTION_BURSTS if promoted else DEPRECATION_BURSTS
        gap = PROMOTION_BURST_GAP_S if promoted else DEPRECATION_BURST_GAP_S
        names = {advert.interface: advert.names for advert in adverts}
        for burst in range(bursts):
            for advert in adverts:
                try:
                    send_ra_packet(advert.packet, advert.interface, advert.source)
                except OSError as exc:
                    LOG.error(
                        "Failed to send %s RA on %s from %s: %s",
                        kind,
                        advert.interface,
                        advert.source,
                        exc,
                    )
            for interface, prefixes in names.items():
                LOG.info(
                    "Sent %s RA burst %d/%d on %s (%s)",
                    kind,
                    burst + 1,
                    bursts,
                    interface,
                    ",".join(prefixes),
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
        await self._burst_prefix_adverts("failover")

    async def ensure_failover(self) -> None:
        s = self._settings
        # Whatever standby/promotion RAs said before is void once this box is
        # drained, so recovery must start with a full burst.
        self._last_advertised_mode = None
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
            try:
                apply_networkd(s.ra_interfaces)
            except NetworkdError:
                # Put them back, or the next pass sees nothing present and
                # never retries - leaving networkd silent for good.
                for path in present:
                    path.write_text(DROPIN_BODY)
                raise
            LOG.warning("Resumed RAs on %s", ",".join(s.ra_interfaces))
        if write_track_file(s.track_file, 0):
            LOG.warning(
                "Wrote 0 to %s (keepalived VRRP priority restored)", s.track_file
            )

    async def ensure_standby(self, *, promoted: bool) -> None:
        """Keep own prefixes deprecated (or promoted) while staying a peer.

        No networkd drop-ins, no track-file write (the monitor runs
        ensure_fallback first for those): this box keeps routing
        and advertising as a router at low preference. Only the prefix
        information option lifetimes move, so clients pick the primary's
        source (standby) or this one (promoted). Idempotent: a mode change
        sends a full burst, steady state only refreshes.
        """
        s = self._settings
        mode: AdvertMode = "promoted" if promoted else "standby"
        if s.dry_run:
            # Not _last_dry_intent: ensure_fallback runs in the same pass and
            # the two would log over each other forever.
            if self._last_advertised_mode != mode:
                LOG.info(
                    "DRY-RUN: would send %s RAs on %s",
                    mode,
                    ",".join(s.ra_interfaces),
                )
                self._last_advertised_mode = mode
            return
        if self._last_advertised_mode != mode:
            await self._burst_prefix_adverts(mode)
            self._last_advertised_mode = mode
            return
        # Steady state: refresh the last advertised lifetimes before
        # clients can age them out. A single burst pass, not the full
        # multi-burst, keeps the wire quiet while healthy.
        for advert in self._prefix_adverts(mode):
            try:
                send_ra_packet(advert.packet, advert.interface, advert.source)
            except OSError as exc:
                LOG.error(
                    "Failed to refresh %s RA on %s from %s: %s",
                    mode,
                    advert.interface,
                    advert.source,
                    exc,
                )
