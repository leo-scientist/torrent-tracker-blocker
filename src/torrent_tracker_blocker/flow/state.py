"""The flows that the daemon follows, in a table that is bounded in size and in time."""

from collections import OrderedDict
from collections.abc import Hashable
from typing import Generic, TypeVar

from torrent_tracker_blocker.flow.classify import Segment

# About 40 MB of flows at most (measured, IPv6). A flow that falls out of the table early only starts to be
# judged afresh.
MAX_FLOWS = 65536
# Seconds without a packet after which a flow is forgotten. The handshake takes a round trip or two,
# and the rules stop sending a connection's packets after its first few anyway.
FLOW_TTL = 60.0

# Protocol, then both ends (address, port), the lower one first.
FlowKey = tuple[int, bytes, int, bytes, int]
Key = TypeVar("Key", bound=Hashable)
Value = TypeVar("Value")


def flow_key(segment: Segment) -> tuple[FlowKey, int]:
    """The key of the segment's flow, the same in both directions, and the side (0 or 1) that sent it."""
    source = (segment.source, segment.source_port)
    destination = (segment.destination, segment.destination_port)

    if source <= destination:
        return (segment.protocol, *source, *destination), 0

    return (segment.protocol, *destination, *source), 1


class FlowTable(Generic[Key, Value]):
    """A value per flow, or per other key such as an address, the least recently seen dropped first."""

    def __init__(self, max_flows: int = MAX_FLOWS, ttl: float = FLOW_TTL) -> None:
        self._max_flows = max_flows
        self._ttl = ttl
        # Mutable, unlike everything else: copying a table of this size for every packet would cost far
        # more than judging the packet. Ordered by the time each flow was last seen.
        self._flows: OrderedDict[Key, tuple[float, Value]] = OrderedDict()

    def __len__(self) -> int:
        return len(self._flows)

    def get(self, key: Key) -> Value | None:
        """The value of a flow; None if it is not in the table."""
        entry = self._flows.get(key)

        return None if entry is None else entry[1]

    def put(self, key: Key, value: Value, now: float) -> list[Value]:
        """Store the value of a flow seen at ``now``; return the values that had to make room for it."""
        self._flows[key] = (now, value)
        self._flows.move_to_end(key)
        evicted: list[Value] = []

        while len(self._flows) > self._max_flows:
            evicted.append(self._flows.popitem(last=False)[1][1])

        return evicted

    def values(self) -> list[Value]:
        """Every value in the table, the least recently seen first."""
        return [value for _, value in self._flows.values()]

    def expire(self, now: float) -> list[Value]:
        """Forget the flows not seen for longer than the TTL; return their values."""
        expired: list[Value] = []

        while self._flows:
            key, (seen, value) = next(iter(self._flows.items()))

            if now - seen <= self._ttl:
                break

            del self._flows[key]
            expired.append(value)

        return expired
