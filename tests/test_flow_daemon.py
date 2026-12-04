import errno
import json
import logging
import signal
import socket
import threading
from dataclasses import asdict
from itertools import product
from pathlib import Path

import pytest
from packets import MSE_FLOWS, UDP, ack, build, build_flow, packet_message, read_payload

from torrent_tracker_blocker.flow import daemon
from torrent_tracker_blocker.flow.classify import Detection, Flow, Verdict
from torrent_tracker_blocker.flow.daemon import Analyzer, Stats, serve
from torrent_tracker_blocker.flow.netlink import NF_REPEAT, Packet, Received
from torrent_tracker_blocker.flow.settings import DEFAULT_MARK_MASK, FlowAnalysis, Mode
from torrent_tracker_blocker.measures import Scope

FLOW_ANALYSIS = FlowAnalysis(scope=Scope.FORWARD, encrypted_handshakes=Mode.OBSERVE)
PEERS = FlowAnalysis(Scope.FORWARD, peer_behavior=Mode.OBSERVE, peer_threshold=100)
SEEN, DECIDED, BITTORRENT, DROP = 0x01000000, 0x02000000, 0x04000000, 0x08000000
# Bits that other programs set, outside the default mark_mask.
FOREIGN = 0xF0000ABC
MSE = build_flow("mse-libtorrent-to-transmission.flow")
TLS = build_flow("tls-clienthello-curl.flow", client_port=40000)
DHT_QUERY = build(read_payload("dht-query-libtorrent.bin"), UDP)
# Neither BitTorrent nor any protocol the classifier knows.
UNKNOWN = bytes(range(1, 33))
PEER_THRESHOLD = 3


class FakeQueue:
    """Hands out the given receives, then sets the stop event; records the verdicts, and how they were sent."""

    number = 6881

    def __init__(self, stop: threading.Event, *receives: list[bytes] | Received | Exception) -> None:
        self.stop = stop
        self.receives = list(receives)
        self.answered: list[tuple[int, int, int]] = []
        self.sends: list[int] = []
        self.packet_ids = iter(range(1, 1000))

    def receive(self) -> Received:
        if not self.receives:
            self.stop.set()
            return Received()

        answer = self.receives.pop(0)

        if isinstance(answer, Exception):
            raise answer

        if isinstance(answer, Received):
            return answer

        return Received(tuple(Packet(next(self.packet_ids), 2, FOREIGN, data) for data in answer))

    def verdicts(self, answers: list[tuple[int, int, int]]) -> None:
        self.answered.extend(answers)
        self.sends.append(len(answers))


def run_queue(
    tmp_path: Path, *receives: list[bytes] | Received | Exception, flow: FlowAnalysis = FLOW_ANALYSIS
) -> FakeQueue:
    stop = threading.Event()
    queue = FakeQueue(stop, *receives)
    serve(queue, flow, stop, tmp_path / "stats.json")  # type: ignore[arg-type]
    return queue


def read_stats(tmp_path: Path) -> dict[str, object]:
    stats: dict[str, object] = json.loads((tmp_path / "stats.json").read_text())
    return stats


def test_the_analyzer_returns_a_verdict_only_with_the_packet_that_decides() -> None:
    analyzer = Analyzer(FLOW_ANALYSIS)

    assert [analyzer.judge(packet, 0.0) for packet in MSE] == [
        None,
        None,
        Flow(Verdict.BITTORRENT, Detection.HANDSHAKE),
        None,
    ]
    assert [analyzer.judge(packet, 0.0) for packet in TLS] == [Flow(Verdict.CLEAN), None]
    assert analyzer.stats == Stats(
        encrypted_handshakes=Mode.OBSERVE, packets=6, flows_clean=1, flows_bittorrent=1, bittorrent_by_handshake=1
    )


@pytest.mark.parametrize("name", MSE_FLOWS)
def test_without_encrypted_handshakes_the_analyzer_finds_the_handshake_clean(name: str) -> None:
    analyzer = Analyzer(PEERS)

    assert [analyzer.judge(packet, 0.0) for packet in build_flow(name)][0] == Flow(Verdict.CLEAN)
    assert analyzer.stats == Stats(peer_behavior=Mode.OBSERVE, packets=4, flows_clean=1)


def test_without_encrypted_handshakes_plaintext_bittorrent_is_still_found() -> None:
    analyzer = Analyzer(PEERS)
    plaintext = Flow(Verdict.BITTORRENT, Detection.PLAINTEXT)

    assert analyzer.judge(build_flow("plain-aria2-to-libtorrent.flow")[0], 0.0) == plaintext
    assert analyzer.judge(build(read_payload("utp-syn-libtorrent.bin"), UDP), 0.0) == plaintext
    assert analyzer.stats == Stats(peer_behavior=Mode.OBSERVE, packets=2, flows_bittorrent=2, bittorrent_by_plaintext=2)


def test_the_analyzer_counts_flows_that_leave_undecided() -> None:
    analyzer = Analyzer(FLOW_ANALYSIS)
    analyzer.judge(MSE[0], 0.0)
    analyzer.judge(TLS[0], 0.0)
    analyzer.judge(build(b""), 0.0)

    analyzer.expire(1000.0)

    assert analyzer.stats == Stats(encrypted_handshakes=Mode.OBSERVE, packets=3, flows_clean=1, flows_undecided=1)


def test_a_packet_that_breaks_the_analysis_goes_through_and_is_counted(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    def advance(*args: object) -> None:
        raise IndexError("a bug")

    monkeypatch.setattr(daemon, "advance", advance)
    analyzer = Analyzer(FLOW_ANALYSIS)

    assert [analyzer.judge(packet, 0.0) for packet in MSE] == [None] * 4
    assert analyzer.stats == Stats(encrypted_handshakes=Mode.OBSERVE, packets=4, errors=4)
    # Logged once, not for every packet.
    assert caplog.text.count("Could not judge a packet") == 1


def test_every_packet_goes_back_with_repeat_and_keeps_the_marks_of_others(tmp_path: Path) -> None:
    queue = run_queue(tmp_path, MSE[:2], MSE[2:] + TLS, [b"not a packet"])

    assert queue.answered == [
        (1, NF_REPEAT, FOREIGN | SEEN),
        (2, NF_REPEAT, FOREIGN | SEEN),
        (3, NF_REPEAT, FOREIGN | SEEN | DECIDED | BITTORRENT),
        (4, NF_REPEAT, FOREIGN | SEEN),
        (5, NF_REPEAT, FOREIGN | SEEN | DECIDED),
        (6, NF_REPEAT, FOREIGN | SEEN),
        (7, NF_REPEAT, FOREIGN | SEEN),
    ]
    # One send per receive.
    assert queue.sends == [2, 4, 1, 0]
    assert read_stats(tmp_path) == {
        "encrypted_handshakes": "observe",
        "peer_behavior": "off",
        "packets": 7,
        "flows_clean": 1,
        "flows_bittorrent": 1,
        "flows_undecided": 0,
        "errors": 0,
        "overflows": 0,
        "bittorrent_by_plaintext": 0,
        "bittorrent_by_handshake": 1,
        "bittorrent_by_peer_behavior": 0,
        "clients_flagged": 0,
        "clients_flagged_now": 0,
    }


def test_the_marks_follow_the_mark_mask(tmp_path: Path) -> None:
    flow = FlowAnalysis(scope=Scope.ALL, encrypted_handshakes=Mode.DROP, mark_mask=0x00F0_0100)
    queue = run_queue(tmp_path, [DHT_QUERY], flow=flow)

    assert queue.answered == [(1, NF_REPEAT, (FOREIGN & ~0x00F00100) | 0x00700100)]


def own_bits(queue: FakeQueue) -> list[int]:
    return [mark & DEFAULT_MARK_MASK for _, _, mark in queue.answered]


def found(is_dropped: bool) -> int:
    """The bits of the packet that decides a BitTorrent connection."""
    return SEEN | DECIDED | BITTORRENT | (DROP if is_dropped else 0)


# All but both off, which is no flow analysis.
@pytest.mark.parametrize(("encrypted_handshakes", "peer_behavior"), list(product(Mode, Mode))[1:])
def test_the_drop_bit_follows_the_mode_of_what_found_the_connection(
    tmp_path: Path, encrypted_handshakes: Mode, peer_behavior: Mode
) -> None:
    flow = FlowAnalysis(Scope.FORWARD, encrypted_handshakes, peer_behavior, peer_threshold=100)

    queue = run_queue(tmp_path, MSE + [DHT_QUERY], flow=flow)

    if encrypted_handshakes is Mode.OFF:
        handshake = [SEEN | DECIDED, SEEN, SEEN, SEEN]
    else:
        handshake = [SEEN, SEEN, found(encrypted_handshakes is Mode.DROP), SEEN]

    # Unencrypted BitTorrent is dropped as soon as one of the heuristics drops.
    assert own_bits(queue) == [*handshake, found(Mode.DROP in (encrypted_handshakes, peer_behavior))]


@pytest.mark.parametrize(("encrypted_handshakes", "peer_behavior"), list(product(Mode, (Mode.OBSERVE, Mode.DROP))))
def test_the_drop_bit_follows_the_mode_of_peer_behavior(
    tmp_path: Path, encrypted_handshakes: Mode, peer_behavior: Mode
) -> None:
    flow = FlowAnalysis(Scope.FORWARD, encrypted_handshakes, peer_behavior, peer_threshold=PEER_THRESHOLD)
    datagrams = [build(UNKNOWN, UDP, destination=(f"10.88.0.{index}", 40000)) for index in range(PEER_THRESHOLD + 2)]

    queue = run_queue(tmp_path, datagrams, flow=flow)

    assert own_bits(queue) == [SEEN] * PEER_THRESHOLD + [found(peer_behavior is Mode.DROP)] * 2


def test_overflows_and_kernel_errors_are_counted_and_the_daemon_goes_on(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    overflow = Received(overflowed=True)
    refused = Received(errors=("the kernel refused a verdict: No such file or directory",))

    queue = run_queue(tmp_path, overflow, Received(), overflow, refused, TLS[:1])

    assert queue.answered == [(1, NF_REPEAT, FOREIGN | SEEN | DECIDED)]
    assert (read_stats(tmp_path)["overflows"], read_stats(tmp_path)["errors"]) == (2, 1)
    assert caplog.text.count("overflowed") == 1


def test_other_receive_errors_stop_the_daemon(tmp_path: Path) -> None:
    with pytest.raises(OSError, match="Bad file descriptor"):
        run_queue(tmp_path, OSError(errno.EBADF, "Bad file descriptor"))


def test_addresses_are_only_logged_with_log_flows(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO)
    run_queue(tmp_path, MSE + TLS)
    assert "10.77.0" not in caplog.text

    run_queue(tmp_path, MSE + TLS, flow=FlowAnalysis(Scope.FORWARD, encrypted_handshakes=Mode.DROP, log_flows=True))
    assert "tcp 10.77.0.3:51413 - 10.77.0.2:6881: bittorrent by handshake" in caplog.text
    assert "tcp 10.77.0.3:40000 - 10.77.0.2:6881: clean" in caplog.text
    assert len(caplog.records) == 2


def test_run_does_nothing_while_flow_analysis_is_off(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO)

    assert daemon.run(FlowAnalysis(), tmp_path / "stats.json") == 0
    assert "Flow analysis is off" in caplog.text
    assert not (tmp_path / "stats.json").exists()


class SignallingSocket:
    """Acknowledges every request; the first receive after the bind brings MSE packets and a SIGTERM."""

    def __init__(self) -> None:
        self.sent: list[bytes] = []
        self.is_closed = False
        self.receives = 0

    def send(self, data: bytes, /) -> int:
        self.sent.append(data)
        return len(data)

    def recv(self, size: int, flags: int = 0, /) -> bytes:
        if flags & socket.MSG_DONTWAIT:
            raise BlockingIOError(errno.EAGAIN, "Resource temporarily unavailable")

        self.receives += 1
        sequence = int.from_bytes(self.sent[-1][8:12], "little")

        if self.receives == 2:
            signal.raise_signal(signal.SIGTERM)
            return packet_message(1, 0, MSE[0])

        return ack(sequence)

    def close(self) -> None:
        self.is_closed = True


def test_run_binds_judges_and_unbinds_on_sigterm(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    sock = SignallingSocket()
    monkeypatch.setattr(daemon, "open_socket", lambda timeout: sock)
    handler = signal.getsignal(signal.SIGTERM)

    assert daemon.run(FLOW_ANALYSIS, tmp_path / "stats.json") == 0

    # Bind, the verdict on the packet, unbind.
    assert [int.from_bytes(message[4:6], "little") & 0xFF for message in sock.sent] == [2, 1, 2]
    assert sock.is_closed
    assert read_stats(tmp_path)["packets"] == 1
    assert signal.getsignal(signal.SIGTERM) is handler


def test_read_stats_gives_back_what_write_stats_wrote(tmp_path: Path) -> None:
    stats = Stats(
        Mode.DROP,
        Mode.OBSERVE,
        packets=10,
        flows_bittorrent=2,
        bittorrent_by_handshake=1,
        bittorrent_by_peer_behavior=1,
    )
    daemon.write_stats(tmp_path / "stats.json", stats)

    assert daemon.read_stats(tmp_path / "stats.json") == stats


def test_read_stats_ignores_counters_it_does_not_know(tmp_path: Path) -> None:
    (tmp_path / "stats.json").write_text(json.dumps({**asdict(Stats(packets=3)), "from_a_newer_version": 1}))

    assert daemon.read_stats(tmp_path / "stats.json") == Stats(packets=3)


@pytest.mark.parametrize(
    "content",
    [
        "",
        "{",
        "[]",
        "null",
        "\xff",
        json.dumps({**asdict(Stats()), "errors": -1}),
        json.dumps({**asdict(Stats()), "errors": True}),
        json.dumps({**asdict(Stats()), "errors": 1.5}),
        json.dumps({**asdict(Stats()), "errors": "1"}),
        json.dumps({key: value for key, value in asdict(Stats()).items() if key != "overflows"}),
        json.dumps({key: value for key, value in asdict(Stats()).items() if key != "peer_behavior"}),
        json.dumps({**asdict(Stats()), "encrypted_handshakes": "on"}),
        json.dumps({**asdict(Stats()), "encrypted_handshakes": True}),
        json.dumps({**asdict(Stats()), "peer_behavior": 2}),
    ],
)
def test_read_stats_refuses_a_file_the_daemon_did_not_write(tmp_path: Path, content: str) -> None:
    (tmp_path / "stats.json").write_text(content, encoding="latin-1")

    with pytest.raises(ValueError):
        daemon.read_stats(tmp_path / "stats.json")
