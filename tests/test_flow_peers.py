"""The peer_behavior heuristic: its table of clients, and what the daemon makes of its flag."""

import ipaddress
import logging

import pytest
from packets import CLEAN_PAYLOADS, CLIENT, TCP, TLS_FLOWS, UDP, build, read_flow, read_payload

from torrent_tracker_blocker.flow.classify import Detection, Flow, Verdict
from torrent_tracker_blocker.flow.daemon import Analyzer, Stats
from torrent_tracker_blocker.flow.peers import FLAG_TIME, PEER_WINDOW, PeerBehavior
from torrent_tracker_blocker.flow.settings import FlowAnalysis, Mode
from torrent_tracker_blocker.measures import Scope

THRESHOLD = 3
PEERS = FlowAnalysis(Scope.FORWARD, peer_behavior=Mode.OBSERVE, peer_threshold=THRESHOLD)
CLIENT_ADDRESS = ipaddress.ip_address(CLIENT[4]).packed
PEER_PORT = 40000
# Neither BitTorrent nor any protocol the classifier knows.
UNKNOWN = bytes(range(1, 33))
TCP_ACK = b""
client_ports = iter(range(20000, 30000))


def address(index: int) -> bytes:
    return bytes([10, 88, index // 256, index % 256])


def remote(index: int) -> str:
    return str(ipaddress.ip_address(address(index)))


def connection(
    payload: bytes, index: int, port: int = PEER_PORT, protocol: int = TCP, source: str = CLIENT[4]
) -> list[bytes]:
    """A new connection from the source to a remote address: for TCP, the acknowledgement that the daemon sees
    first, then the first payload."""
    client, server = (source, next(client_ports)), (remote(index), port)
    first = [build(payload, protocol, source=client, destination=server)]

    return [build(TCP_ACK, TCP, source=client, destination=server), *first] if protocol == TCP else first


def verdict(flow: Flow | None) -> Verdict:
    """The verdict that a packet carries back to the kernel."""
    return Verdict.UNDECIDED if flow is None else flow.verdict


def judge(analyzer: Analyzer, packets: list[bytes], now: float = 0.0) -> Verdict:
    """The last verdict on the packets of one connection."""
    return [verdict(analyzer.judge(packet, now)) for packet in packets][-1]


def flag(analyzer: Analyzer, now: float = 0.0) -> list[Verdict]:
    """Have the client talk to one more remote address than the threshold, over UDP."""
    return [judge(analyzer, connection(UNKNOWN, index, protocol=UDP), now) for index in range(THRESHOLD + 1)]


def test_a_client_is_flagged_above_the_threshold() -> None:
    peers = PeerBehavior(THRESHOLD)

    assert [peers.count(CLIENT_ADDRESS, address(index), 0.0) for index in range(THRESHOLD)] == [False] * THRESHOLD
    assert not peers.is_flagged(CLIENT_ADDRESS, 0.0)
    assert peers.count(CLIENT_ADDRESS, address(THRESHOLD), 0.0)
    assert peers.is_flagged(CLIENT_ADDRESS, 0.0)
    assert not peers.is_flagged(address(0), 0.0)
    assert peers.flagged(0.0) == 1


def test_an_address_counts_once() -> None:
    peers = PeerBehavior(THRESHOLD)

    assert not any(peers.count(CLIENT_ADDRESS, address(1), float(second)) for second in range(100))


def test_addresses_older_than_the_window_do_not_count() -> None:
    peers = PeerBehavior(THRESHOLD)

    for index in range(THRESHOLD):
        peers.count(CLIENT_ADDRESS, address(index), 0.0)

    assert not peers.count(CLIENT_ADDRESS, address(THRESHOLD), PEER_WINDOW + 1)
    # Seen again within the window, so it counts.
    assert not peers.count(CLIENT_ADDRESS, address(0), PEER_WINDOW + 2)
    assert not peers.count(CLIENT_ADDRESS, address(1), PEER_WINDOW + 3)
    assert peers.count(CLIENT_ADDRESS, address(2), PEER_WINDOW + 4)


def test_the_flag_runs_out_unless_the_client_stays_above_the_threshold() -> None:
    peers = PeerBehavior(THRESHOLD)

    for index in range(THRESHOLD + 1):
        peers.count(CLIENT_ADDRESS, address(index), 0.0)

    # Below the threshold again, which does not lift the flag.
    assert peers.count(CLIENT_ADDRESS, address(100), FLAG_TIME - 1)
    assert not peers.is_flagged(CLIENT_ADDRESS, FLAG_TIME + 1)
    assert peers.flagged(FLAG_TIME + 1) == 0

    for index in range(THRESHOLD + 1):
        peers.count(CLIENT_ADDRESS, address(index), 1000.0)

    # Still above the threshold, which renews the flag.
    peers.count(CLIENT_ADDRESS, address(200), 1030.0)
    assert peers.is_flagged(CLIENT_ADDRESS, 1030.0 + FLAG_TIME - 1)


def test_quiet_clients_are_forgotten() -> None:
    peers = PeerBehavior(THRESHOLD)

    for index in range(THRESHOLD + 1):
        peers.count(CLIENT_ADDRESS, address(index), 0.0)

    peers.expire(FLAG_TIME + 1)

    assert peers.flagged(0.0) == 0
    assert not peers.count(CLIENT_ADDRESS, address(0), 0.0)


def test_the_table_is_bounded() -> None:
    peers = PeerBehavior(THRESHOLD, max_clients=2)

    for client in range(3):
        for index in range(THRESHOLD + 1):
            peers.count(address(1000 + client), address(index), 0.0)

    # The first client made room for the third, and lost its flag.
    assert [peers.is_flagged(address(1000 + client), 0.0) for client in range(3)] == [False, True, True]
    assert peers.flagged(0.0) == 2


def test_a_client_keeps_one_address_more_than_the_threshold() -> None:
    peers = PeerBehavior(THRESHOLD)

    for index in range(500):
        peers.count(CLIENT_ADDRESS, address(index), 0.0)

    entry = peers._clients.get(CLIENT_ADDRESS)
    assert entry is not None
    assert len(entry.remotes) == THRESHOLD + 1


def test_the_flagged_client_has_its_unknown_connections_taken_for_bittorrent() -> None:
    analyzer = Analyzer(PEERS)

    # The connection that crosses the threshold is the first one taken for BitTorrent.
    assert flag(analyzer) == [Verdict.UNDECIDED] * THRESHOLD + [Verdict.BITTORRENT]
    assert judge(analyzer, connection(UNKNOWN, 100)) is Verdict.BITTORRENT
    assert judge(analyzer, connection(UNKNOWN, 101, protocol=UDP)) is Verdict.BITTORRENT
    assert analyzer.stats == Stats(
        peer_behavior=Mode.OBSERVE,
        packets=THRESHOLD + 4,
        flows_bittorrent=3,
        bittorrent_by_peer_behavior=3,
        clients_flagged=1,
    )


def test_the_flag_never_covers_known_protocols_or_low_ports() -> None:
    analyzer = Analyzer(PEERS)
    flag(analyzer)
    tls = [payload for side, payload in read_flow(TLS_FLOWS[0]) if side == ">"][0]

    assert judge(analyzer, connection(tls, 100)) is Verdict.CLEAN

    for index, (name, protocol, port) in enumerate(CLEAN_PAYLOADS):
        assert judge(analyzer, connection(read_payload(name), 200 + index, port, protocol)) is Verdict.CLEAN

    # Recognised by its content, on any port.
    assert judge(analyzer, connection(read_payload("quic-initial-curl.bin"), 299, protocol=UDP)) is Verdict.CLEAN

    assert judge(analyzer, connection(UNKNOWN, 300, port=1023)) is Verdict.CLEAN
    assert judge(analyzer, connection(UNKNOWN, 301, port=500, protocol=UDP)) is Verdict.UNDECIDED
    assert analyzer.stats.bittorrent_by_peer_behavior == 1


def test_known_protocols_and_low_ports_do_not_count() -> None:
    analyzer = Analyzer(PEERS)
    tls = [payload for side, payload in read_flow(TLS_FLOWS[0]) if side == ">"][0]
    quic = read_payload("quic-initial-curl.bin")

    for index in range(10):
        judge(analyzer, connection(tls, index))
        judge(analyzer, connection(quic, 100 + index, port=443, protocol=UDP))
        judge(analyzer, connection(UNKNOWN, 200 + index, port=123, protocol=UDP))

    assert judge(analyzer, connection(UNKNOWN, 300, protocol=UDP)) is Verdict.UNDECIDED
    assert analyzer.stats.clients_flagged == 0


def test_the_side_that_opened_the_connection_is_the_client() -> None:
    analyzer = Analyzer(PEERS)

    # Remote addresses connect to the client's port, and the client speaks first.
    for index in range(THRESHOLD + 1):
        ours, theirs = (CLIENT[4], PEER_PORT), (remote(index), next(client_ports))
        analyzer.judge(build(TCP_ACK, TCP, source=theirs, destination=ours), 0.0)
        assert judge(analyzer, [build(UNKNOWN, TCP, source=ours, destination=theirs)]) is Verdict.CLEAN

    assert judge(analyzer, connection(UNKNOWN, 100, protocol=UDP)) is Verdict.UNDECIDED
    assert analyzer.stats.clients_flagged == 0


def test_only_the_first_payload_of_a_connection_counts() -> None:
    analyzer = Analyzer(PEERS)
    packets = connection(UNKNOWN, 0, protocol=UDP)

    for _ in range(THRESHOLD + 1):
        assert judge(analyzer, packets) is Verdict.UNDECIDED

    assert analyzer.stats.clients_flagged == 0


MSE_PAYLOADS = read_flow("mse-libtorrent-to-transmission.flow")


@pytest.mark.parametrize(
    ("encrypted_handshakes", "peer_behavior"),
    [(Mode.OBSERVE, Mode.OBSERVE), (Mode.DROP, Mode.DROP), (Mode.OBSERVE, Mode.DROP)],
)
def test_the_flag_comes_before_the_handshake(encrypted_handshakes: Mode, peer_behavior: Mode) -> None:
    analyzer = Analyzer(FlowAnalysis(Scope.FORWARD, encrypted_handshakes, peer_behavior, peer_threshold=THRESHOLD))
    flag(analyzer)

    assert judge(analyzer, connection(MSE_PAYLOADS[0][1], 100)) is Verdict.BITTORRENT
    assert analyzer.stats.bittorrent_by_peer_behavior == 2


def exchange(index: int, payloads: list[tuple[str, bytes]]) -> list[bytes]:
    """A TCP connection from the client to a remote address: the acknowledgement, then the payloads."""
    client, server = (CLIENT[4], next(client_ports)), (remote(index), PEER_PORT)
    ends = {">": (client, server), "<": (server, client)}

    return [build(TCP_ACK, TCP, source=client, destination=server)] + [
        build(payload, TCP, source=ends[side][0], destination=ends[side][1]) for side, payload in payloads
    ]


def test_a_handshake_that_drops_goes_before_a_flag_that_only_counts() -> None:
    analyzer = Analyzer(FlowAnalysis(Scope.FORWARD, Mode.DROP, Mode.OBSERVE, peer_threshold=THRESHOLD))
    flag(analyzer)

    # The encrypted handshake of a flagged client is found by what drops it.
    assert [analyzer.judge(packet, 0.0) for packet in exchange(100, MSE_PAYLOADS)] == [
        None,
        None,
        None,
        Flow(Verdict.BITTORRENT, Detection.HANDSHAKE),
        None,
    ]
    # What starts like the handshake and ends otherwise is peer_behavior's, once the classifier calls it clean.
    started = exchange(101, [MSE_PAYLOADS[0], ("<", b"HTTP/1.1 400 Bad Request\r\n\r\n")])
    assert [verdict(analyzer.judge(packet, 0.0)) for packet in started] == [
        Verdict.UNDECIDED,
        Verdict.UNDECIDED,
        Verdict.BITTORRENT,
    ]
    assert judge(analyzer, connection(UNKNOWN, 102)) is Verdict.BITTORRENT
    assert (analyzer.stats.bittorrent_by_handshake, analyzer.stats.bittorrent_by_peer_behavior) == (1, 3)


def test_plaintext_bittorrent_counts_and_keeps_its_detection() -> None:
    analyzer = Analyzer(PEERS)
    dht = read_payload("dht-query-libtorrent.bin")

    assert [judge(analyzer, connection(dht, index, protocol=UDP)) for index in range(THRESHOLD + 2)] == [
        Verdict.BITTORRENT
    ] * (THRESHOLD + 2)
    assert (analyzer.stats.bittorrent_by_plaintext, analyzer.stats.clients_flagged) == (THRESHOLD + 2, 1)


def test_without_peer_behavior_nothing_is_counted() -> None:
    analyzer = Analyzer(FlowAnalysis(Scope.FORWARD, encrypted_handshakes=Mode.OBSERVE, peer_threshold=THRESHOLD))

    assert flag(analyzer) == [Verdict.UNDECIDED] * (THRESHOLD + 1)
    assert analyzer.stats.clients_flagged == 0


def test_flagged_clients_are_counted_now_and_then() -> None:
    analyzer = Analyzer(PEERS)
    flag(analyzer)
    analyzer.expire(1.0)
    assert (analyzer.stats.clients_flagged, analyzer.stats.clients_flagged_now) == (1, 1)

    # Flagged again once the first flag has run out.
    flag(analyzer, FLAG_TIME + 10)
    analyzer.expire(FLAG_TIME + 11)
    assert (analyzer.stats.clients_flagged, analyzer.stats.clients_flagged_now) == (2, 1)

    analyzer.expire(3 * FLAG_TIME)
    assert (analyzer.stats.clients_flagged, analyzer.stats.clients_flagged_now) == (2, 0)


def test_connections_without_a_payload_do_not_count_as_undecided() -> None:
    analyzer = Analyzer(PEERS)
    analyzer.judge(connection(UNKNOWN, 0)[0], 0.0)

    analyzer.expire(1000.0)

    assert analyzer.stats.flows_undecided == 0


@pytest.mark.parametrize("log_flows", [False, True])
def test_the_flagged_address_is_only_logged_with_log_flows(log_flows: bool, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO)
    analyzer = Analyzer(
        FlowAnalysis(Scope.FORWARD, peer_behavior=Mode.OBSERVE, peer_threshold=THRESHOLD, log_flows=log_flows)
    )

    flag(analyzer)

    assert (CLIENT[4] in caplog.text) is log_flows
    assert ("talked to more remote addresses than peer_threshold" in caplog.text) is log_flows
    assert (f"{remote(THRESHOLD)}:{PEER_PORT}: bittorrent by {Detection.PEER_BEHAVIOR}" in caplog.text) is log_flows
