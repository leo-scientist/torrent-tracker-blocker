"""The settings of the flow analysis, shared by its firewall rules and its daemon."""

from dataclasses import dataclass
from enum import StrEnum

from torrent_tracker_blocker.measures import ConfigError, Scope

MAX_QUEUE = 65535
# Not one of the first queues, which Suricata, Snort and the examples of most NFQUEUE programs use.
DEFAULT_QUEUE = 6881
MAX_MARK = 2**32 - 1
DEFAULT_MARK_MASK = 0x0F000000
# The mark bits that the rules and the daemon use: the lowest ones of the mask.
MARK_BITS = 3
# The daemon keeps up to peer_threshold + 1 remote addresses of each client in memory, so this bounds its
# memory too: see MAX_CLIENTS in flow/peers.py.
MAX_PEER_THRESHOLD = 500


class Mode(StrEnum):
    """What happens to the connections found to be BitTorrent."""

    # Counted, never dropped.
    OBSERVE = "observe"
    # Counted, and dropped by the filter rules.
    DROP = "drop"


@dataclass(frozen=True)
class Marks:
    """The packet and connection mark bits of the flow analysis."""

    # On a packet: the daemon has judged it, so the queue rule must let it pass when it comes back.
    seen: int
    # On a packet and its connection: the verdict is final and the connection is not queued again.
    decided: int
    # Together with decided: the connection is BitTorrent.
    bittorrent: int


def _is_whole_number(value: object, lowest: int, highest: int) -> bool:
    # bool is an int in Python, but "queue = true" is a mistake.
    return isinstance(value, int) and not isinstance(value, bool) and lowest <= value <= highest


def _lowest_bits(mask: int, count: int) -> list[int]:
    return [bit for bit in (1 << position for position in range(mask.bit_length())) if mask & bit][:count]


@dataclass(frozen=True)
class FlowAnalysis:
    """The [flow_analysis] section; invalid values are rejected."""

    scope: Scope = Scope.OFF
    mode: Mode = Mode.OBSERVE
    # The heuristic that recognises the encrypted BitTorrent handshake (MSE) by its sizes and randomness.
    encrypted_handshakes: bool = False
    # The heuristic that takes a client talking to many remote addresses at once for a BitTorrent client.
    peer_behavior: bool = False
    # No default: how many addresses are too many depends on what the clients do, so whoever enables
    # peer_behavior sets it.
    peer_threshold: int | None = None
    # The NFQUEUE number that the rules send packets to and the daemon reads them from.
    queue: int = DEFAULT_QUEUE
    # The packet and connection mark bits that belong to the flow analysis; other programs may use the rest.
    mark_mask: int = DEFAULT_MARK_MASK
    # Whether the daemon logs the addresses of every connection it decides on.
    log_flows: bool = False

    def __post_init__(self) -> None:
        # Checked at run time: the values may come straight from a configuration file.
        if not _is_whole_number(self.queue, 0, MAX_QUEUE):
            raise ConfigError(f"queue must be a whole number from 0 to {MAX_QUEUE}, not {self.queue!r}")

        if not _is_whole_number(self.mark_mask, 1, MAX_MARK) or self.mark_mask.bit_count() < MARK_BITS:
            raise ConfigError(
                f"mark_mask must be a 32-bit number with at least {MARK_BITS} bits set, such as "
                f"{DEFAULT_MARK_MASK:#010x}, not {self.mark_mask!r}"
            )

        for name in ("encrypted_handshakes", "peer_behavior", "log_flows"):
            if not isinstance(getattr(self, name), bool):
                raise ConfigError(f"{name} must be true or false, not {getattr(self, name)!r}")

        if self.peer_threshold is None:
            if self.peer_behavior:
                raise ConfigError(
                    "peer_behavior needs peer_threshold: to how many remote addresses a client may talk at once"
                )

        elif not _is_whole_number(self.peer_threshold, 1, MAX_PEER_THRESHOLD):
            raise ConfigError(
                f"peer_threshold must be a whole number from 1 to {MAX_PEER_THRESHOLD}, not {self.peer_threshold!r}"
            )

        if self.scope is not Scope.OFF and not (self.encrypted_handshakes or self.peer_behavior):
            raise ConfigError(
                "flow_analysis needs a heuristic: set encrypted_handshakes = true, peer_behavior = true or both"
            )

    @property
    def marks(self) -> Marks:
        """The mark bits, taken from the lowest bits of mark_mask."""
        seen, decided, bittorrent = _lowest_bits(self.mark_mask, MARK_BITS)

        return Marks(seen, decided, bittorrent)


NO_FLOW_ANALYSIS = FlowAnalysis()
