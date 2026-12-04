"""The flow analysis daemon: judge the packets that the NFQUEUE rules send it and count what it finds.

Every packet goes back to the kernel with NF_REPEAT and the "seen" mark bit,
plus the verdict bits once its flow is decided; the rules then keep the
verdict in the connection mark. In observe mode nothing is dropped. Client
addresses stay in memory unless log_flows is on: the stats file only has
counters.
"""

import errno
import ipaddress
import json
import logging
import signal
import threading
import time
from contextlib import closing
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import TextIO

from torrent_tracker_blocker.flow.classify import NEW_FLOW, TCP, Flow, Segment, Verdict, advance, parse_packet
from torrent_tracker_blocker.flow.netlink import NF_REPEAT, NfQueue, Received, open_socket, remark
from torrent_tracker_blocker.flow.settings import FlowAnalysis
from torrent_tracker_blocker.flow.state import FlowTable, flow_key
from torrent_tracker_blocker.measures import Scope
from torrent_tracker_blocker.rules import replace_file

logger = logging.getLogger(__name__)

STATS_FILE = Path("/run/torrent-tracker-blocker/flow-stats.json")
# Seconds between two writes of the stats file.
STATS_INTERVAL = 5.0
# Seconds a receive waits, so that a stop request is noticed soon even when no packet comes.
RECEIVE_TIMEOUT = 1.0
# How much of each packet the kernel copies: the largest IPv4 and TCP headers (60 bytes each, with
# options) and the largest payload of the encrypted handshake (608 bytes).
COPY_RANGE = 60 + 60 + 608
STOP_SIGNALS = (signal.SIGTERM, signal.SIGINT)


@dataclass
class Stats:
    """The counters of the stats file."""

    # Mutable, unlike everything else: they change with every packet.
    packets: int = 0
    flows_clean: int = 0
    flows_bittorrent: int = 0
    # Flows that left the table, after a payload, without a verdict.
    flows_undecided: int = 0
    # Packets that could not be judged and went through unjudged, and messages from the kernel that went wrong.
    errors: int = 0
    # Receives that found the socket overflowed: the kernel let the packets it could not hand over through.
    overflows: int = 0


def _describe(segment: Segment, verdict: Verdict) -> str:
    protocol = "tcp" if segment.protocol == TCP else "udp"
    source = ipaddress.ip_address(segment.source)
    destination = ipaddress.ip_address(segment.destination)

    return f"{protocol} {source}:{segment.source_port} - {destination}:{segment.destination_port}: {verdict.value}"


class Analyzer:
    """The flow table and the counters, and how one packet changes them."""

    def __init__(self, flow_analysis: FlowAnalysis) -> None:
        self.stats = Stats()
        self._log_flows = flow_analysis.log_flows
        self._table: FlowTable[Flow] = FlowTable()

    def _forget(self, flows: list[Flow]) -> None:
        self.stats.flows_undecided += sum(flow.verdict is Verdict.UNDECIDED for flow in flows)

    def _judge(self, data: bytes, now: float) -> Verdict:
        segment = parse_packet(data)

        if segment is None or segment.length == 0:
            return Verdict.UNDECIDED

        key, side = flow_key(segment)
        flow = self._table.get(key) or NEW_FLOW
        advanced = advance(flow, side, segment)
        self._forget(self._table.put(key, advanced, now))

        # Only the packet that decides a flow carries the verdict: the rules count it and keep it in the
        # connection mark, and that connection is not queued again.
        if advanced.verdict is flow.verdict:
            return Verdict.UNDECIDED

        if advanced.verdict is Verdict.BITTORRENT:
            self.stats.flows_bittorrent += 1
        else:
            self.stats.flows_clean += 1

        if self._log_flows:
            logger.info("%s", _describe(segment, advanced.verdict))

        return advanced.verdict

    def judge(self, data: bytes, now: float) -> Verdict:
        """What one packet adds to the verdict of its flow; UNDECIDED when it decides nothing new."""
        self.stats.packets += 1

        try:
            return self._judge(data, now)

        # A packet that breaks the analysis must not break the network: it goes through unjudged.
        except Exception:
            self.stats.errors += 1

            if self.stats.errors == 1:
                logger.exception("Could not judge a packet; it and others like it go through unjudged")

            return Verdict.UNDECIDED

    def expire(self, now: float) -> None:
        """Forget the flows that have been quiet for too long."""
        self._forget(self._table.expire(now))


def write_stats(path: Path, stats: Stats) -> None:
    """Replace the stats file in one step."""

    def write(file: TextIO) -> None:
        json.dump(asdict(stats), file, indent=2)
        file.write("\n")

    path.parent.mkdir(parents=True, exist_ok=True)
    replace_file(path, write)


def _mark_bits(flow_analysis: FlowAnalysis, verdict: Verdict) -> int:
    marks = flow_analysis.marks

    if verdict is Verdict.BITTORRENT:
        return marks.seen | marks.decided | marks.bittorrent

    if verdict is Verdict.CLEAN:
        return marks.seen | marks.decided

    return marks.seen


def _receive(queue: NfQueue, stats: Stats) -> Received:
    try:
        return queue.receive()
    except TimeoutError:
        return Received()
    except OSError as error:
        if error.errno != errno.ENOBUFS:
            raise

        stats.overflows += 1

        if stats.overflows == 1:
            logger.warning("The queue overflowed: the kernel let packets through unjudged; the stats file counts it")

        return Received()


def _serve_once(queue: NfQueue, analyzer: Analyzer, flow_analysis: FlowAnalysis) -> None:
    received = _receive(queue, analyzer.stats)
    now = time.monotonic()

    for message in received.errors:
        analyzer.stats.errors += 1
        logger.warning("NFQUEUE %d: %s", queue.number, message)

    for packet in received.packets:
        bits = _mark_bits(flow_analysis, analyzer.judge(packet.data, now))
        queue.verdict(packet.packet_id, NF_REPEAT, remark(packet.mark, flow_analysis.mark_mask, bits))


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
            logger.info("Analysing NFQUEUE %d in %s mode", flow_analysis.queue, flow_analysis.mode)

            try:
                stats = serve(queue, flow_analysis, stop, stats_path)
            finally:
                queue.unbind()

    finally:
        for number, handler in previous.items():
            signal.signal(number, handler)

    logger.info("Stopped: %s", json.dumps(asdict(stats)))

    return 0
