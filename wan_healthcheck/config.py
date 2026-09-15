"""Every tunable, populated from the CLI."""

from dataclasses import dataclass
from ipaddress import IPv6Network
from pathlib import Path
from typing import Final

DEFAULT_DROPIN_ROOT: Final[Path] = Path("/run/systemd/network")


@dataclass(frozen=True)
class Settings:
    """All tunables; populated from the click group options."""

    interface: str
    targets_v4: tuple[str, ...]
    targets_v6: tuple[str, ...]
    interval_s: float
    fall: int
    rise: int
    family_fail_pct: float
    heartbeat_s: float
    ra_interfaces: tuple[str, ...]
    # Only prefixes inside these networks may be deprecated. Empty means
    # every global prefix on the link, which is what a single-WAN router
    # wants. A router that can hold an address in its peer's ISP space -
    # via SLAAC off the peer's own RAs - must set this, or a failover
    # deprecates the peer's healthy prefix across the whole LAN.
    deprecate_within: tuple[IPv6Network, ...]
    # Standby deprecation: while healthy, keep advertising the own-ISP
    # prefixes with preferred lifetime 0 (router lifetime stays 0 - the
    # daemon's packets never make this box a router, they only carry prefix
    # information), so clients prefer the primary's WAN and only source
    # from this prefix when promoted. Off by default; the primary has no
    # reason to deprecate a prefix nothing should avoid.
    standby_deprecate: bool
    # Backup-promotion watch: poll this peer's /api/v1/status every tick
    # and promote the standby-deprecated prefixes (preferred 300, router
    # Medium) while the peer reports failed_over. Deliberately separate
    # from peer_url: that gate asks "is the peer usable", this asks "has
    # the peer moved traffic here". Empty disables the watch.
    promote_on_peer_failover_url: str
    # Prefix preferred/valid lifetimes for the promotion RAs, and the
    # re-advert cadence (seconds between refresh sends) while promoted.
    promote_preferred_lifetime: int
    promote_valid_lifetime: int
    advertise_interval_s: float
    track_file: Path
    dropin_root: Path
    port: int
    api_url: str
    peer_url: str
    dry_run: bool

    @property
    def targets(self) -> tuple[str, ...]:
        return self.targets_v4 + self.targets_v6

    @property
    def watches_peer_failover(self) -> bool:
        return self.standby_deprecate and bool(self.promote_on_peer_failover_url)
