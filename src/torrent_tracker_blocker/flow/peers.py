"""The peer_behavior heuristic: a client that talks to many remote addresses at once runs BitTorrent.

A BitTorrent client opens connections to dozens of peers a minute, each at
an address of its own, on high ports, over protocols that are neither TLS nor
QUIC nor anything else the classifier knows. A browser talks to a handful of
servers, almost all of them on port 443. The addresses stay in memory.
"""

import math
from dataclasses import dataclass

from torrent_tracker_blocker.flow.state import FlowTable

# Seconds over which the distinct remote addresses of a client are counted.
PEER_WINDOW = 60.0
# Seconds a client stays flagged after it was last counted above the threshold.
FLAG_TIME = 600.0
# Clients followed at once: with the largest peer_threshold, about 100 MB at most (measured). A client
# that falls out of the table, the least recently counted first, loses its flag.
MAX_CLIENTS = 1024


@dataclass(frozen=True)
class _Client:
    # The remote addresses of the last PEER_WINDOW seconds: no more than one above the threshold is needed.
    # Mutable, like the flow table, and for the same reason.
    remotes: FlowTable[bytes, None]
    # The time until which the client is flagged; in the past while it is not.
    flagged_until: float


class PeerBehavior:
    """The remote addresses that each client talks to, and which clients talk to too many."""

    def __init__(self, threshold: int, max_clients: int = MAX_CLIENTS) -> None:
        self._threshold = threshold
        # A client is forgotten once its flag has run out and its window is empty.
        self._clients: FlowTable[bytes, _Client] = FlowTable(max_clients, FLAG_TIME)

    def is_flagged(self, client: bytes, now: float) -> bool:
        """Whether the client has talked to more remote addresses than the threshold within the flag time."""
        entry = self._clients.get(client)

        return entry is not None and entry.flagged_until > now

    def count(self, client: bytes, remote: bytes, now: float) -> bool:
        """Count a connection from the client to the remote address; return whether the client is flagged."""
        entry = self._clients.get(client)
        remotes = FlowTable[bytes, None](self._threshold + 1, PEER_WINDOW) if entry is None else entry.remotes
        remotes.expire(now)
        remotes.put(remote, None, now)
        flagged_until = -math.inf if entry is None else entry.flagged_until

        if len(remotes) > self._threshold:
            flagged_until = now + FLAG_TIME

        self._clients.put(client, _Client(remotes, flagged_until), now)

        return flagged_until > now

    def flagged(self, now: float) -> int:
        """How many clients are flagged."""
        return sum(entry.flagged_until > now for entry in self._clients.values())

    def expire(self, now: float) -> None:
        """Forget the clients not counted for longer than the flag time."""
        self._clients.expire(now)
