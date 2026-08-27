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
    track_file: Path
    dropin_root: Path
    port: int
    api_url: str
    peer_url: str
    dry_run: bool

    @property
    def targets(self) -> tuple[str, ...]:
        return self.targets_v4 + self.targets_v6
