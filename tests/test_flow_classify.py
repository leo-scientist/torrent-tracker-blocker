"""What the flow analysis makes of the packets captured from real programs (see tests/data/README.md)."""

import random
import struct
from ipaddress import ip_address

import pytest
from packets import (
    BITTORRENT_PAYLOADS,
    CLEAN_PAYLOADS,
    CLIENT,
    CLIENT_PORT,
    MSE_FLOWS,
    SERVER,
    SERVER_PORT,
    TCP,
    TLS_FLOWS,
    UDP,
    build,
    build_flow,
    read_flow,
    read_payload,
)

from torrent_tracker_blocker.flow.classify import (
    MSE_KEY_MAX,
    MSE_KEY_MIN,
    MSE_THIRD_MIN,
    NEW_FLOW,
    Detection,
    Flow,
    Segment,
    Verdict,
    advance,
    is_known_protocol,
    looks_random,
    parse_packet,
)
from torrent_tracker_blocker.flow.state import flow_key

IP_VERSIONS = [4, 6]
# Seeded, so that a failure can be reproduced; nothing here needs to be unpredictable.
RANDOM = random.Random(20261204)  # noqa: S311
SHADOWSOCKS = read_payload("shadowsocks-first-packet.bin")
ALL_PACKETS = [
    *(packet for name in [*MSE_FLOWS, *TLS_FLOWS, "plain-aria2-to-libtorrent.flow"] for packet in build_flow(name)),
    *(build(read_payload(name), protocol) for name, protocol in BITTORRENT_PAYLOADS),
    *(build(read_payload(name), protocol) for name, protocol, _ in CLEAN_PAYLOADS),
]


def random_bytes(size: int) -> bytes:
    return RANDOM.randbytes(size)


def flows(packets: list[bytes], encrypted_handshakes: bool = True) -> list[Flow]:
    """What is known about the flow after each packet."""
    flow = NEW_FLOW
    found = []

    for packet in packets:
        segment = parse_packet(packet)
        assert segment is not None
        _, side = flow_key(segment)
        flow = advance(flow, side, segment, encrypted_handshakes)
        found.append(flow)

    return found


def verdicts(packets: list[bytes], encrypted_handshakes: bool = True) -> list[Verdict]:
    """The verdict on the flow after each packet."""
    return [flow.verdict for flow in flows(packets, encrypted_handshakes)]


def segment_of(packet: bytes) -> Segment:
    segment = parse_packet(packet)
    assert segment is not None
    return segment


def stream(*payloads: tuple[str, bytes], ip_version: int = 4) -> list[bytes]:
    """TCP packets between the client (">") and the server ("<")."""
    client = (CLIENT[ip_version], CLIENT_PORT)
    server = (SERVER[ip_version], 443)

    return [
        build(payload, TCP, ip_version, *((client, server) if side == ">" else (server, client)))
        for side, payload in payloads
    ]


@pytest.mark.parametrize("ip_version", IP_VERSIONS)
@pytest.mark.parametrize("name", MSE_FLOWS)
def test_encrypted_handshakes_are_bittorrent_after_three_payloads(name: str, ip_version: int) -> None:
    found = verdicts(build_flow(name, ip_version))

    assert found[:3] == [Verdict.UNDECIDED, Verdict.UNDECIDED, Verdict.BITTORRENT]
    assert found[3:] == [Verdict.BITTORRENT] * (len(found) - 3)


@pytest.mark.parametrize("name", MSE_FLOWS)
def test_encrypted_handshakes_are_told_by_the_handshake(name: str) -> None:
    assert flows(build_flow(name))[2].detection is Detection.HANDSHAKE


@pytest.mark.parametrize("ip_version", IP_VERSIONS)
@pytest.mark.parametrize("name", MSE_FLOWS)
def test_encrypted_handshakes_are_clean_without_their_heuristic(name: str, ip_version: int) -> None:
    assert verdicts(build_flow(name, ip_version), encrypted_handshakes=False)[0] is Verdict.CLEAN


def test_the_known_false_positive_is_clean_without_the_heuristic() -> None:
    packets = stream((">", SHADOWSOCKS), ("<", random_bytes(300)), (">", random_bytes(80)))

    assert verdicts(packets, encrypted_handshakes=False) == [Verdict.CLEAN] * 3


@pytest.mark.parametrize("encrypted_handshakes", [True, False])
@pytest.mark.parametrize("ip_version", IP_VERSIONS)
def test_a_plaintext_peer_handshake_is_bittorrent_at_once(ip_version: int, encrypted_handshakes: bool) -> None:
    [first, *_] = flows(build_flow("plain-aria2-to-libtorrent.flow", ip_version), encrypted_handshakes)

    assert (first.verdict, first.detection) == (Verdict.BITTORRENT, Detection.PLAINTEXT)


@pytest.mark.parametrize("encrypted_handshakes", [True, False])
@pytest.mark.parametrize(("name", "protocol"), BITTORRENT_PAYLOADS)
def test_bittorrent_packets_are_bittorrent_with_or_without_the_heuristic(
    name: str, protocol: int, encrypted_handshakes: bool
) -> None:
    [flow] = flows([build(read_payload(name), protocol)], encrypted_handshakes)

    assert (flow.verdict, flow.detection) == (Verdict.BITTORRENT, Detection.PLAINTEXT)


@pytest.mark.parametrize("name", TLS_FLOWS)
def test_tls_is_clean_without_the_heuristic(name: str) -> None:
    assert verdicts(build_flow(name), encrypted_handshakes=False)[0] is Verdict.CLEAN


@pytest.mark.parametrize(("name", "protocol", "port"), CLEAN_PAYLOADS)
def test_other_protocols_are_clean_without_the_heuristic(name: str, protocol: int, port: int) -> None:
    packet = build(read_payload(name), protocol, destination=(SERVER[4], port))

    assert verdicts([packet], encrypted_handshakes=False) == [Verdict.CLEAN]


@pytest.mark.parametrize("ip_version", IP_VERSIONS)
def test_known_protocols_are_known(ip_version: int) -> None:
    server = SERVER[ip_version]
    packets = [build_flow(name, ip_version)[0] for name in TLS_FLOWS]
    packets += [
        build(read_payload(name), protocol, ip_version, destination=(server, port))
        for name, protocol, port in CLEAN_PAYLOADS
    ]

    assert all(is_known_protocol(segment_of(packet)) for packet in packets)


@pytest.mark.parametrize("ip_version", IP_VERSIONS)
def test_bittorrent_and_random_payloads_are_not_known_protocols(ip_version: int) -> None:
    packets = [packet for name in MSE_FLOWS for packet in build_flow(name, ip_version)]
    # Announces to HTTP trackers are HTTP, and BitTorrent by their parameter.
    packets += [build(read_payload(name), UDP, ip_version) for name, protocol in BITTORRENT_PAYLOADS if protocol == UDP]
    packets += [build(SHADOWSOCKS, TCP, ip_version), build(random_bytes(100), UDP, ip_version)]

    assert not any(is_known_protocol(segment_of(packet)) for packet in packets)


@pytest.mark.parametrize("ip_version", IP_VERSIONS)
@pytest.mark.parametrize(("name", "protocol"), BITTORRENT_PAYLOADS)
def test_bittorrent_packets_are_bittorrent(name: str, protocol: int, ip_version: int) -> None:
    assert verdicts([build(read_payload(name), protocol, ip_version)]) == [Verdict.BITTORRENT]


@pytest.mark.parametrize("ip_version", IP_VERSIONS)
@pytest.mark.parametrize("name", TLS_FLOWS)
def test_tls_is_clean_at_the_first_segment(name: str, ip_version: int) -> None:
    assert verdicts(build_flow(name, ip_version))[0] is Verdict.CLEAN


@pytest.mark.parametrize("ip_version", IP_VERSIONS)
@pytest.mark.parametrize(("name", "protocol", "port"), CLEAN_PAYLOADS)
def test_other_protocols_are_clean(name: str, protocol: int, port: int, ip_version: int) -> None:
    packet = build(read_payload(name), protocol, ip_version, destination=(SERVER[ip_version], port))

    assert verdicts([packet]) == [Verdict.CLEAN]


def test_the_first_shadowsocks_packet_looks_like_the_start_of_an_encrypted_handshake() -> None:
    assert verdicts(stream((">", SHADOWSOCKS))) == [Verdict.UNDECIDED]


def test_shadowsocks_is_clean_when_the_server_answers_with_more_than_a_handshake_packet() -> None:
    # Such as a web page coming back through the proxy.
    assert verdicts(stream((">", SHADOWSOCKS), ("<", random_bytes(1448))))[-1] is Verdict.CLEAN


def test_shadowsocks_is_taken_for_bittorrent_when_its_packets_fit_the_handshake() -> None:
    """The known false positive: random payloads in turn, with the sizes of an encrypted handshake."""
    packets = stream((">", SHADOWSOCKS), ("<", random_bytes(300)), (">", random_bytes(80)))

    assert verdicts(packets)[-1] is Verdict.BITTORRENT


@pytest.mark.parametrize(
    "payloads",
    [
        # The opener does not wait for the other side.
        [(">", random_bytes(200)), (">", random_bytes(200))],
        [(">", random_bytes(200)), ("<", random_bytes(200)), ("<", random_bytes(100))],
        # Too small or too large for the handshake.
        [(">", random_bytes(MSE_KEY_MIN - 1))],
        [(">", random_bytes(MSE_KEY_MAX + 1))],
        [(">", random_bytes(200)), ("<", random_bytes(MSE_KEY_MIN - 1))],
        [(">", random_bytes(200)), ("<", random_bytes(MSE_KEY_MAX + 1))],
        [(">", random_bytes(200)), ("<", random_bytes(200)), (">", random_bytes(MSE_THIRD_MIN - 1))],
        # Not random.
        [(">", b"x" * 200)],
        [(">", random_bytes(200)), ("<", bytes(200))],
        [(">", random_bytes(200)), ("<", random_bytes(200)), (">", b"hello, world! " * 8)],
        # A known protocol in the middle.
        [(">", random_bytes(200)), ("<", b"SSH-2.0-OpenSSH_10.0\r\n" + random_bytes(150))],
        [(">", random_bytes(200)), ("<", b"\x16\x03\x03" + random_bytes(200))],
        # Known protocols that fit the sizes.
        [(">", b"\x16\x03\x01\x00\xc0" + random_bytes(195))],
        [(">", b"GET / HTTP/1.1\r\n" + random_bytes(200))],
    ],
)
def test_streams_that_break_the_handshake_are_clean(payloads: list[tuple[str, bytes]]) -> None:
    assert verdicts(stream(*payloads))[-1] is Verdict.CLEAN


def test_a_retransmitted_payload_is_not_a_new_one() -> None:
    first, second = random_bytes(200), random_bytes(300)
    packets = stream((">", first), (">", first), ("<", second), ("<", second), (">", random_bytes(100)))

    assert verdicts(packets) == [Verdict.UNDECIDED] * 4 + [Verdict.BITTORRENT]


def test_packets_without_a_payload_change_nothing() -> None:
    packets = stream(
        (">", random_bytes(200)), ("<", b""), (">", b""), ("<", random_bytes(200)), (">", random_bytes(60))
    )

    assert verdicts(packets) == [Verdict.UNDECIDED] * 4 + [Verdict.BITTORRENT]


def test_a_decided_flow_stays_decided() -> None:
    packets = [*build_flow("tls-clienthello-curl.flow"), *build_flow("mse-transmission-to-aria2.flow")]

    assert set(verdicts(packets)) == {Verdict.CLEAN}


def test_udp_is_judged_per_datagram_until_one_decides() -> None:
    unknown = build(random_bytes(100), UDP)
    dht = build(read_payload("dht-query-libtorrent.bin"), UDP)

    assert verdicts([unknown, unknown, dht, unknown]) == [Verdict.UNDECIDED] * 2 + [Verdict.BITTORRENT] * 2


def test_a_utp_packet_other_than_a_connection_request_decides_nothing() -> None:
    syn = read_payload("utp-syn-libtorrent.bin")

    # ST_STATE, the answer to a request, and a request with one more byte.
    assert verdicts([build(b"\x21" + syn[1:], UDP), build(syn + b"\x00", UDP)]) == [Verdict.UNDECIDED] * 2


@pytest.mark.parametrize("size", [56, 96, 124, 200, 400, 608, 1448])
def test_random_bytes_look_random(size: int) -> None:
    assert sum(looks_random(random_bytes(size)) for _ in range(200)) >= 198


@pytest.mark.parametrize(
    "data",
    [
        b"",
        bytes(200),
        b"hello, world! " * 20,
        bytes(range(256)) * 2,
        read_payload("http-tracker-announce-libtorrent.bin"),
        read_payload("dht-response-aria2.bin"),
        read_flow("plain-aria2-to-libtorrent.flow")[1][1],
    ],
)
def test_structured_bytes_do_not_look_random(data: bytes) -> None:
    assert not looks_random(data)


@pytest.mark.parametrize("ip_version", IP_VERSIONS)
@pytest.mark.parametrize("protocol", [TCP, UDP])
def test_parse_packet_reads_the_headers(ip_version: int, protocol: int) -> None:
    segment = parse_packet(build(b"payload", protocol, ip_version))

    client, server = ip_address(CLIENT[ip_version]).packed, ip_address(SERVER[ip_version]).packed
    assert segment == Segment(protocol, client, CLIENT_PORT, server, SERVER_PORT, b"payload", 7)


def test_parse_packet_takes_the_length_from_the_header_when_the_capture_is_cut() -> None:
    packet = build(random_bytes(600))

    segment = parse_packet(packet[:300])

    assert segment is not None
    assert (len(segment.payload), segment.length) == (300 - 20 - 32, 600)


def with_ipv4_fields(packet: bytes, **fields: int) -> bytes:
    offsets = {"version_length": (0, "!B"), "total": (2, "!H"), "fragment": (6, "!H"), "protocol": (9, "!B")}
    data = bytearray(packet)

    for name, value in fields.items():
        offset, layout = offsets[name]
        struct.pack_into(layout, data, offset, value)

    return bytes(data)


@pytest.mark.parametrize(
    "packet",
    [
        b"",
        b"\x45",
        bytes(19),
        # A fragment, the first one and a later one.
        with_ipv4_fields(build(b"x" * 50), fragment=0x2000),
        with_ipv4_fields(build(b"x" * 50), fragment=0x0010),
        # Header length below the minimum, or beyond the packet.
        with_ipv4_fields(build(b"x" * 50), version_length=0x44),
        with_ipv4_fields(build(b""), version_length=0x4F),
        # Total length shorter than the headers.
        with_ipv4_fields(build(b"x" * 50), total=30),
        # Neither TCP nor UDP.
        with_ipv4_fields(build(b"x" * 50), protocol=1),
        # An IPv6 extension header in front of TCP.
        build(b"x" * 50, ip_version=6)[:6] + b"\x00" + build(b"x" * 50, ip_version=6)[7:],
        # Neither IPv4 nor IPv6.
        b"\x55" + build(b"x" * 50)[1:],
    ],
)
def test_parse_packet_gives_up_on_what_it_cannot_judge(packet: bytes) -> None:
    assert parse_packet(packet) is None


def test_a_tcp_header_that_claims_more_than_the_packet_has_is_not_parsed() -> None:
    packet = bytearray(build(b""))
    packet[20 + 12] = 0xF0

    assert parse_packet(bytes(packet)) is None


@pytest.mark.parametrize("packet", ALL_PACKETS)
def test_every_cut_of_a_real_packet_is_judged_without_error(packet: bytes) -> None:
    for end in range(len(packet) + 1):
        segment = parse_packet(packet[:end])

        if segment is not None:
            advance(Flow(), 0, segment, True)


@pytest.mark.parametrize("version", [0x45, 0x60, 0x4F, None])
def test_random_bytes_are_judged_without_error(version: int | None) -> None:
    for _ in range(3000):
        data = random_bytes(RANDOM.randrange(0, 800))

        if version is not None and data:
            data = bytes([version]) + data[1:]

        segment = parse_packet(data)

        if segment is not None:
            flow = advance(NEW_FLOW, 0, segment, True)
            advance(advance(flow, 1, segment, True), 0, segment, True)


def test_random_payloads_in_real_headers_are_judged_without_error() -> None:
    for _ in range(3000):
        protocol = RANDOM.choice([TCP, UDP])
        packet = build(random_bytes(RANDOM.randrange(0, 700)), protocol, RANDOM.choice(IP_VERSIONS))
        segment = parse_packet(packet)

        assert segment is not None
        advance(advance(NEW_FLOW, 0, segment, True), 1, segment, True)
