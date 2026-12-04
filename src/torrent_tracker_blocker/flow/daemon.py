"""The flow analysis daemon: judge the packets that the NFQUEUE rules send it and count what it finds.

Every packet goes back to the kernel with NF_REPEAT and the "seen" mark bit,
plus the verdict bits once its flow is decided; the rules then keep the
verdict in the connection mark. A BitTorrent verdict carries the "drop" bit
too when what found it is in drop mode, and the filter rules drop only the
connections with that bit. Client addresses stay in memory unless log_flows
is on: the stats file only has the modes and counters.
"""

import ipaddress
import json
import logging
import signal
import threading
import time
from contextlib import closing
from dataclasses import asdict, dataclass, fields
from pathlib import Path
from typing import TextIO

from torrent_tracker_blocker.flow.classify import (
    NEW_FLOW,
    TCP,
    Detection,
    Flow,
    Segment,
    Verdict,
    advance,
    is_known_protocol,
    parse_packet,
)
from torrent_tracker_blocker.flow.netlink import NF_REPEAT, NfQueue, open_socket, remark
from torrent_tracker_blocker.flow.peers import FLAG_TIME, PEER_WINDOW, PeerBehavior
from torrent_tracker_blocker.flow.settings import FlowAnalysis, Mode
from torrent_tracker_blocker.flow.state import FlowKey, FlowTable, flow_key
from torrent_tracker_blocker.measures import Scope
from torrent_tracker_blocker.rules import replace_file

logger = logging.getLogger(__name__)

STATS_FILE = Path("/run/torrent-tracker-blocker/flow-stats.json")
# Seconds between two writes of the stats file.
STATS_INTERVAL = 5.0
# A stats file older than this was left by a daemon that no longer runs: a running one writes it every
# STATS_INTERVAL, give or take a receive timeout, and three intervals leave room for a slow write.
STATS_STALE_AFTER = 3 * STATS_INTERVAL
# Seconds a receive waits, so that a stop request is noticed soon even when no packet comes.
RECEIVE_TIMEOUT = 1.0
# How much of each packet the kernel copies: the largest IPv4 and TCP headers (60 bytes each, with
# options) and the largest payload of the encrypted handshake (608 bytes).
COPY_RANGE = 60 + 60 + 608
STOP_SIGNALS = (signal.SIGTERM, signal.SIGINT)
# peer_behavior only counts connections to this port and above: servers listen on the ports below,
# BitTorrent peers above.
FIRST_PEER_PORT = 1024


@dataclass
class Stats:
    """The stats file: the modes of the heuristics, which status shows, and the counters."""

    encrypted_handshakes: Mode = Mode.OFF
    peer_behavior: Mode = Mode.OFF
    # Mutable, unlike everything else: the counters change with every packet.
    packets: int = 0
    flows_clean: int = 0
    flows_bittorrent: int = 0
    # Flows that left the table, after a payload, without a verdict.
    flows_undecided: int = 0
    # Packets that could not be judged and went through unjudged, and messages from the kernel that went wrong.
    errors: int = 0
    # Receives that found the socket overflowed: the kernel let the packets it could not hand over through.
    overflows: int = 0
    # flows_bittorrent by what gave them away.
    bittorrent_by_plaintext: int = 0
    bittorrent_by_handshake: int = 0
    bittorrent_by_peer_behavior: int = 0
    # How often peer_behavior flagged a client, and how many clients are flagged now.
    clients_flagged: int = 0
    clients_flagged_now: int = 0


@dataclass(frozen=True, slots=True)
class Connection:
    """A flow in the daemon's table: what the classifier knows of it and which side opened it."""

    flow: Flow
    # The side (0 or 1) of the first packet seen. For TCP that is the acknowledgement that completes the
    # handshake, since SYN and SYN-ACK are not queued; for UDP the first datagram. Both come from the side
    # that opened the connection.
    client: int
    # The first payload is the one peer_behavior judges.
    has_payload: bool = False
    # Whether peer_behavior had the client flagged by then.
    is_flagged: bool = False


def _describe(segment: Segment, flow: Flow) -> str:
    protocol = "tcp" if segment.protocol == TCP else "udp"
    source = ipaddress.ip_address(segment.source)
    destination = ipaddress.ip_address(segment.destination)
    detection = f" by {flow.detection}" if flow.detection else ""

    return (
        f"{protocol} {source}:{segment.source_port} - {destination}:{segment.destination_port}: "
        f"{flow.verdict.value}{detection}"
    )


class Analyzer:
    """The flow table, the clients of peer_behavior and the counters, and how one packet changes them."""

    def __init__(self, flow_analysis: FlowAnalysis) -> None:
        self.stats = Stats(flow_analysis.encrypted_handshakes, flow_analysis.peer_behavior)
        self._log_flows = flow_analysis.log_flows
        self._encrypted_handshakes = flow_analysis.encrypted_handshakes is not Mode.OFF
        threshold = flow_analysis.peer_threshold
        is_peer_behavior_on = flow_analysis.peer_behavior is not Mode.OFF
        self._peers = PeerBehavior(threshold) if is_peer_behavior_on and threshold is not None else None
        # A flagged client's connection that is halfway through what looks like the handshake waits for its
        # verdict, when that verdict would drop what peer_behavior would only count.
        self._waits_for_handshake = (
            flow_analysis.encrypted_handshakes is Mode.DROP and flow_analysis.peer_behavior is Mode.OBSERVE
        )
        self._table: FlowTable[FlowKey, Connection] = FlowTable()

    def _forget(self, connections: list[Connection]) -> None:
        self.stats.flows_undecided += sum(
            connection.has_payload and connection.flow.verdict is Verdict.UNDECIDED for connection in connections
        )

    def _count_peer(self, peers: PeerBehavior, client: bytes, remote: bytes, now: float) -> bool:
        """Count a connection of the client to the remote address; return whether the client is flagged."""
        was_flagged = peers.is_flagged(client, now)
        is_flagged = peers.count(client, remote, now)

        if is_flagged and not was_flagged:
            self.stats.clients_flagged += 1

            if self._log_flows:
                logger.info(
                    "%s talked to more remote addresses than peer_threshold within %d seconds: flagged for %d seconds",
                    ipaddress.ip_address(client),
                    PEER_WINDOW,
                    FLAG_TIME,
                )

        return is_flagged

    def _is_flagged(self, segment: Segment, is_from_client: bool, now: float) -> bool:
        """Count the first payload of a connection for peer_behavior; return whether its client is flagged."""
        if self._peers is None:
            return False

        if is_from_client:
            client, remote, remote_port = segment.source, segment.destination, segment.destination_port
        else:
            client, remote, remote_port = segment.destination, segment.source, segment.source_port

        if remote_port < FIRST_PEER_PORT or is_known_protocol(segment):
            return False

        return self._count_peer(self._peers, client, remote, now)

    def _advance(self, connection: Connection, side: int, segment: Segment, now: float) -> Connection:
        if segment.length == 0:
            return connection

        flow = advance(connection.flow, side, segment, self._encrypted_handshakes)
        is_flagged = connection.is_flagged

        if not connection.has_payload:
            is_flagged = self._is_flagged(segment, side == connection.client, now)

        # The classifier's payload count is only above zero while the handshake may still be completed.
        is_waiting = self._waits_for_handshake and flow.verdict is Verdict.UNDECIDED and flow.payloads > 0

        if is_flagged and flow.verdict is not Verdict.BITTORRENT and not is_waiting:
            flow = Flow(Verdict.BITTORRENT, Detection.PEER_BEHAVIOR)

        return Connection(flow, connection.client, has_payload=True, is_flagged=is_flagged)

    def _count(self, flow: Flow) -> None:
        if flow.verdict is Verdict.CLEAN:
            self.stats.flows_clean += 1

            return

        self.stats.flows_bittorrent += 1

        if flow.detection is Detection.HANDSHAKE:
            self.stats.bittorrent_by_handshake += 1
        elif flow.detection is Detection.PEER_BEHAVIOR:
            self.stats.bittorrent_by_peer_behavior += 1
        else:
            self.stats.bittorrent_by_plaintext += 1

    def _judge(self, data: bytes, now: float) -> Flow | None:
        segment = parse_packet(data)

        if segment is None:
            return None

        key, side = flow_key(segment)
        # Kept even without a payload: the first packet tells which side opened the connection.
        connection = self._table.get(key) or Connection(NEW_FLOW, client=side)
        advanced = self._advance(connection, side, segment, now)
        self._forget(self._table.put(key, advanced, now))

        # Only the packet that decides a flow carries the verdict: the rules count it and keep it in the
        # connection mark, and that connection is not queued again.
        if advanced.flow.verdict is connection.flow.verdict:
            return None

        self._count(advanced.flow)

        if self._log_flows:
            logger.info("%s", _describe(segment, advanced.flow))

        return advanced.flow

    def judge(self, data: bytes, now: float) -> Flow | None:
        """The flow of a packet once that packet decides it; None when it decides nothing new."""
        self.stats.packets += 1

        try:
            return self._judge(data, now)

        # A packet that breaks the analysis must not break the network: it goes through unjudged.
        except Exception:
            self.stats.errors += 1

            if self.stats.errors == 1:
                logger.exception("Could not judge a packet; it and others like it go through unjudged")

            return None

    def expire(self, now: float) -> None:
        """Forget the flows and clients that have been quiet for too long."""
        self._forget(self._table.expire(now))

        if self._peers is not None:
            self._peers.expire(now)
            self.stats.clients_flagged_now = self._peers.flagged(now)


def write_stats(path: Path, stats: Stats) -> None:
    """Replace the stats file in one step."""

    def write(file: TextIO) -> None:
        json.dump(asdict(stats), file, indent=2)
        file.write("\n")

    path.parent.mkdir(parents=True, exist_ok=True)
    replace_file(path, write)


def _read_mode(document: dict[str, object], name: str) -> Mode:
    value = document.get(name)

    if not isinstance(value, str) or value not in list(Mode):
        raise ValueError(f"{name} is not a mode: {value!r}")

    return Mode(value)


def read_stats(path: Path) -> Stats:
    """The modes and counters of a stats file; raises ValueError if it is not one the daemon writes."""
    document: object = json.loads(path.read_text())

    if not isinstance(document, dict):
        raise ValueError("not a JSON object")

    modes = {name: _read_mode(document, name) for name in ("encrypted_handshakes", "peer_behavior")}
    counters: dict[str, int] = {}

    for field in fields(Stats):
        if field.name in modes:
            continue

        value: object = document.get(field.name)

        # bool is an int in Python, but true is no counter.
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise ValueError(f"{field.name} is not a counter: {value!r}")

        counters[field.name] = value

    return Stats(modes["encrypted_handshakes"], modes["peer_behavior"], **counters)


def _is_dropped(flow_analysis: FlowAnalysis, detection: Detection | None) -> bool:
    """Whether a BitTorrent connection is dropped: by the mode of what found it.

    Unencrypted BitTorrent has no mode of its own: it is dropped as soon as a
    heuristic drops.
    """
    if detection is Detection.HANDSHAKE:
        return flow_analysis.encrypted_handshakes is Mode.DROP

    if detection is Detection.PEER_BEHAVIOR:
        return flow_analysis.peer_behavior is Mode.DROP

    return flow_analysis.drops


def _mark_bits(flow_analysis: FlowAnalysis, flow: Flow | None) -> int:
    marks = flow_analysis.marks

    if flow is None:
        return marks.seen

    if flow.verdict is Verdict.CLEAN:
        return marks.seen | marks.decided

    bittorrent = marks.seen | marks.decided | marks.bittorrent

    return bittorrent | marks.drop if _is_dropped(flow_analysis, flow.detection) else bittorrent


def _count_overflow(stats: Stats) -> None:
    stats.overflows += 1

    if stats.overflows == 1:
        logger.warning("The queue overflowed: the kernel let packets through unjudged; the stats file counts it")


def _serve_once(queue: NfQueue, analyzer: Analyzer, flow_analysis: FlowAnalysis) -> None:
    received = queue.receive()
    now = time.monotonic()

    if received.overflowed:
        _count_overflow(analyzer.stats)

    for message in received.errors:
        analyzer.stats.errors += 1
        logger.warning("NFQUEUE %d: %s", queue.number, message)

    answers: list[tuple[int, int, int]] = []

    for packet in received.packets:
        bits = _mark_bits(flow_analysis, analyzer.judge(packet.data, now))
        answers.append((packet.packet_id, NF_REPEAT, remark(packet.mark, flow_analysis.mark_mask, bits)))

    queue.verdicts(answers)


def serve(queue: NfQueue, flow_analysis: FlowAnalysis, stop: threading.Event, stats_path: Path) -> Stats:
    """Judge the packets of a bound queue until ``stop`` is set; return the final counters."""
    analyzer = Analyzer(flow_analysis)
    # Fails early if the file cannot be written at all.
    write_stats(stats_path, analyzer.stats)
    next_write = time.monotonic() + STATS_INTERVAL

    while not stop.is_set():
        _serve_once(queue, analyzer, flow_analysis)
        now = time.monotonic()

        if now >= next_write:
            analyzer.expire(now)
            write_stats(stats_path, analyzer.stats)
            next_write = now + STATS_INTERVAL

    write_stats(stats_path, analyzer.stats)

    return analyzer.stats


def run(flow_analysis: FlowAnalysis, stats_path: Path = STATS_FILE) -> int:
    """Run the daemon in the foreground until SIGTERM or SIGINT; return the exit code."""
    if flow_analysis.scope is Scope.OFF:
        logger.info("Flow analysis is off in the configuration file: nothing to analyse")

        return 0

    stop = threading.Event()
    previous = {number: signal.signal(number, lambda *_: stop.set()) for number in STOP_SIGNALS}

    try:
        with closing(open_socket(RECEIVE_TIMEOUT)) as sock:
            queue = NfQueue(sock, flow_analysis.queue)
            queue.bind(COPY_RANGE)
            logger.info(
                "Analysing NFQUEUE %d: encrypted_handshakes %s, peer_behavior %s",
                flow_analysis.queue,
                flow_analysis.encrypted_handshakes,
                flow_analysis.peer_behavior,
            )

            try:
                stats = serve(queue, flow_analysis, stop, stats_path)
            finally:
                queue.unbind()

    finally:
        for number, handler in previous.items():
            signal.signal(number, handler)

    logger.info("Stopped: %s", json.dumps(asdict(stats)))

    return 0
