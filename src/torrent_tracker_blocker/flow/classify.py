"""Tell BitTorrent from other traffic by the first packets of a flow.

Pure functions over the bytes of a packet, from its IP header on. The packets
are untrusted: every offset is checked, and whatever cannot be parsed is left
undecided, which lets it through. The sizes come from the captures described
in tests/data/README.md.
"""

import math
from dataclasses import dataclass, replace
from enum import Enum, StrEnum

TCP = 6
UDP = 17
IPV4_HEADER_LENGTH = 20
IPV6_HEADER_LENGTH = 40
TCP_HEADER_LENGTH = 20
UDP_HEADER_LENGTH = 8
# The "more fragments" flag and the fragment offset of IPv4.
IPV4_FRAGMENT_BITS = 0x3FFF
# Header lengths are counted in 32-bit words.
WORD = 4

# The encrypted handshake (MSE): the first payload of each side is a 96-byte Diffie-Hellman key and up
# to 512 bytes of random padding; the opener's second payload is at least 56 bytes of hashes and ciphertext.
MSE_KEY_MIN = 96
MSE_KEY_MAX = 608
MSE_THIRD_MIN = 56

# Randomness: n random bytes take about 256 * (1 - (255/256)^n) distinct values. Text and protocol headers
# repeat bytes and take far fewer, while byte entropy needs far more than the 56 to 608 bytes there are to
# tell anything. A payload passes when its number of distinct values is within this many standard
# deviations of that: one random payload in about 10,000 fails (measured). Too many distinct values, as in
# a counter, are no more random than too few.
BYTE_VALUES = 256
RANDOMNESS_DEVIATIONS = 4
# Fewer bytes than this tell too little; it is the smallest payload the handshake needs.
RANDOMNESS_MIN = MSE_THIRD_MIN
# Only the start of a longer payload is tested; it is the largest size the handshake needs.
RANDOMNESS_SAMPLE = MSE_KEY_MAX

# Plaintext BitTorrent.
BITTORRENT_HANDSHAKE = b"\x13BitTorrent protocol"
ANNOUNCE_PARAMETER = b"info_hash="
DHT_QUERY = b"d1:ad2:id20:"
DHT_RESPONSE = b"1:rd2:id20:"
# libtorrent puts a BEP 42 "ip" key of up to 18 bytes in front of the response key: d2:ip18:<18 bytes>.
DHT_RESPONSE_END = 40
# A uTP connection request: 20 bytes, type 4 and version 1, no extension.
UTP_SYN_LENGTH = 20
UTP_SYN_START = b"\x41\x00"
# The magic number of the UDP tracker protocol and the "connect" action.
TRACKER_CONNECT = bytes.fromhex("000004172710198000000000")

# Protocols that are clean as soon as they are recognised.
DNS_PORTS = frozenset({53, 5353})
TEXT_PROTOCOLS = (
    b"GET ",
    b"POST ",
    b"HEAD ",
    b"PUT ",
    b"DELETE ",
    b"OPTIONS ",
    b"CONNECT ",
    b"PATCH ",
    b"TRACE ",
    b"HTTP/",
    b"PRI * HTTP/2.0",
    b"SSH-",
)
# TLS records: content type 20-23 (change cipher spec, alert, handshake, data), version 3.0 to 3.4.
TLS_CONTENT_TYPES = range(20, 24)
TLS_MAJOR_VERSION = 3
TLS_MINOR_VERSION_MAX = 4
TLS_HEADER_LENGTH = 5
# DTLS records: content type 20-25, version 1.0, 1.2 or 1.3 (stored inverted).
DTLS_CONTENT_TYPES = range(20, 26)
DTLS_VERSIONS = (b"\xfe\xff", b"\xfe\xfd", b"\xfe\xfc")
DTLS_HEADER_LENGTH = 13
# QUIC long header: the two top bits set, then version 1, version 2 or a draft.
QUIC_LONG_HEADER = 0xC0
QUIC_VERSIONS = frozenset({0x00000001, 0x6B3343CF})
QUIC_DRAFT_PREFIX = 0xFF0000
QUIC_HEADER_LENGTH = 5
# STUN: two zero bits, a length that covers the rest of the message and the magic cookie.
STUN_HEADER_LENGTH = 20
STUN_COOKIE = bytes.fromhex("2112a442")
STUN_TYPE_BITS = 0xC0
# WireGuard: the message type, three zero bytes and a size fixed by the type.
WIREGUARD_SIZES = {1: 148, 2: 92, 3: 64}
WIREGUARD_DATA = 4
WIREGUARD_DATA_MIN = 32
WIREGUARD_BLOCK = 16
WIREGUARD_RESERVED = b"\x00\x00\x00"
# OpenVPN: the hard reset that opens a session (P_CONTROL_HARD_RESET_CLIENT_V2 and V3, key id 0), over
# UDP at the start of the datagram and over TCP behind a two-byte length.
OPENVPN_RESETS = frozenset({0x38, 0x50})
OPENVPN_DATAGRAM_MIN = 14
OPENVPN_LENGTH_PREFIX = 2


class Verdict(Enum):
    """What a flow is, as far as the classifier can tell."""

    UNDECIDED = "undecided"
    CLEAN = "clean"
    BITTORRENT = "bittorrent"


class Detection(StrEnum):
    """What gave a BitTorrent flow away."""

    # Unencrypted BitTorrent: a peer handshake, a DHT message, a tracker request or a uTP request.
    PLAINTEXT = "plaintext"
    # The encrypted handshake (MSE).
    HANDSHAKE = "handshake"
    # A client that talks to too many remote addresses at once; decided by the daemon, not here.
    PEER_BEHAVIOR = "peer_behavior"


@dataclass(frozen=True, slots=True)
class Segment:
    """The transport header fields and the payload of a TCP segment or UDP datagram."""

    protocol: int
    source: bytes
    source_port: int
    destination: bytes
    destination_port: int
    # As much of the payload as was captured.
    payload: bytes
    # The whole length of the payload, as the IP header gives it.
    length: int


@dataclass(frozen=True, slots=True)
class Flow:
    """What the classifier knows about a flow after the packets it has seen."""

    verdict: Verdict = Verdict.UNDECIDED
    # Set with a BITTORRENT verdict.
    detection: Detection | None = None
    # The side (0 or 1) that sent the first payload, and how many payloads of the handshake came in turn:
    # the opener's key, then the other side's key, then the opener's third payload decides.
    opener: int = 0
    payloads: int = 0
    # The side and hash of the last payload: a retransmission is not a new payload.
    previous: tuple[int, int] | None = None


NEW_FLOW = Flow()
PLAINTEXT_BITTORRENT = Flow(Verdict.BITTORRENT, Detection.PLAINTEXT)


def _transport(protocol: int, source: bytes, destination: bytes, data: bytes, length: int) -> Segment | None:
    """``data`` is what was captured from the transport header on, ``length`` its size per the IP header."""
    if protocol == TCP:
        minimum = TCP_HEADER_LENGTH
        header_length = (data[12] >> 4) * WORD if len(data) >= minimum else 0
    elif protocol == UDP:
        minimum = header_length = UDP_HEADER_LENGTH
    else:
        return None

    if header_length < minimum or len(data) < header_length or length < header_length:
        return None

    source_port = int.from_bytes(data[0:2])
    destination_port = int.from_bytes(data[2:4])

    return Segment(
        protocol, source, source_port, destination, destination_port, data[header_length:length], length - header_length
    )


def _ipv4(packet: bytes) -> Segment | None:
    header_length = (packet[0] & 0x0F) * WORD
    total_length = int.from_bytes(packet[2:4])

    if header_length < IPV4_HEADER_LENGTH or len(packet) < header_length or total_length < header_length:
        return None

    # Fragments carry no transport header, or only part of the payload.
    if int.from_bytes(packet[6:8]) & IPV4_FRAGMENT_BITS:
        return None

    return _transport(packet[9], packet[12:16], packet[16:20], packet[header_length:], total_length - header_length)


def _ipv6(packet: bytes) -> Segment | None:
    # Extension headers are not followed: the next header has to be TCP or UDP.
    return _transport(packet[6], packet[8:24], packet[24:40], packet[40:], int.from_bytes(packet[4:6]))


def parse_packet(packet: bytes) -> Segment | None:
    """The segment in an IP packet; None for anything but unfragmented TCP and UDP over IPv4 or IPv6."""
    version = packet[0] >> 4 if packet else 0

    if version == 4 and len(packet) >= IPV4_HEADER_LENGTH:
        return _ipv4(packet)

    if version == 6 and len(packet) >= IPV6_HEADER_LENGTH:
        return _ipv6(packet)

    return None


def _distinct_range(size: int) -> tuple[float, float]:
    """How many distinct values ``size`` random bytes take, give or take RANDOMNESS_DEVIATIONS."""
    unseen = (1 - 1 / BYTE_VALUES) ** size
    expected = BYTE_VALUES * (1 - unseen)
    variance = (
        BYTE_VALUES * (BYTE_VALUES - 1) * (1 - 2 / BYTE_VALUES) ** size
        + BYTE_VALUES * unseen
        - (BYTE_VALUES * unseen) ** 2
    )
    deviation = RANDOMNESS_DEVIATIONS * math.sqrt(max(variance, 0.0))

    return expected - deviation, expected + deviation


DISTINCT_RANGES = tuple(_distinct_range(size) for size in range(RANDOMNESS_SAMPLE + 1))


def looks_random(data: bytes) -> bool:
    """Whether the bytes take as many distinct values as random bytes would; see RANDOMNESS_DEVIATIONS."""
    sample = data[:RANDOMNESS_SAMPLE]
    lowest, highest = DISTINCT_RANGES[len(sample)]

    return len(sample) >= RANDOMNESS_MIN and lowest <= len(set(sample)) <= highest


def _is_tls_record(payload: bytes) -> bool:
    return (
        len(payload) >= TLS_HEADER_LENGTH
        and payload[0] in TLS_CONTENT_TYPES
        and payload[1] == TLS_MAJOR_VERSION
        and payload[2] <= TLS_MINOR_VERSION_MAX
    )


def _is_openvpn_stream(segment: Segment) -> bool:
    payload = segment.payload

    return (
        len(payload) > OPENVPN_LENGTH_PREFIX
        and int.from_bytes(payload[:OPENVPN_LENGTH_PREFIX]) == segment.length - OPENVPN_LENGTH_PREFIX
        and payload[OPENVPN_LENGTH_PREFIX] in OPENVPN_RESETS
    )


def _is_known_stream(segment: Segment) -> bool:
    return (
        segment.source_port in DNS_PORTS
        or segment.destination_port in DNS_PORTS
        or segment.payload.startswith(TEXT_PROTOCOLS)
        or _is_tls_record(segment.payload)
        or _is_openvpn_stream(segment)
    )


def _is_quic(payload: bytes) -> bool:
    if len(payload) < QUIC_HEADER_LENGTH or payload[0] & QUIC_LONG_HEADER != QUIC_LONG_HEADER:
        return False

    version = int.from_bytes(payload[1:5])

    return version in QUIC_VERSIONS or version >> 8 == QUIC_DRAFT_PREFIX


def _is_stun(segment: Segment) -> bool:
    payload = segment.payload

    return (
        len(payload) >= STUN_HEADER_LENGTH
        and not payload[0] & STUN_TYPE_BITS
        and int.from_bytes(payload[2:4]) == segment.length - STUN_HEADER_LENGTH
        and payload[4:8] == STUN_COOKIE
    )


def _is_wireguard(segment: Segment) -> bool:
    payload = segment.payload

    if len(payload) < WIREGUARD_DATA_MIN or payload[1:4] != WIREGUARD_RESERVED:
        return False

    if payload[0] == WIREGUARD_DATA:
        return (segment.length - WIREGUARD_DATA_MIN) % WIREGUARD_BLOCK == 0

    return WIREGUARD_SIZES.get(payload[0]) == segment.length


def _is_dtls(payload: bytes) -> bool:
    return len(payload) >= DTLS_HEADER_LENGTH and payload[0] in DTLS_CONTENT_TYPES and payload[1:3] in DTLS_VERSIONS


def _is_known_datagram(segment: Segment) -> bool:
    payload = segment.payload

    return (
        segment.source_port in DNS_PORTS
        or segment.destination_port in DNS_PORTS
        or _is_quic(payload)
        or _is_stun(segment)
        or _is_wireguard(segment)
        or _is_dtls(payload)
        or (len(payload) >= OPENVPN_DATAGRAM_MIN and payload[0] in OPENVPN_RESETS)
    )


def _is_bittorrent_datagram(segment: Segment) -> bool:
    payload = segment.payload

    return (
        payload.startswith(DHT_QUERY)
        or (payload.startswith(b"d") and DHT_RESPONSE in payload[:DHT_RESPONSE_END])
        or (segment.length == UTP_SYN_LENGTH and payload.startswith(UTP_SYN_START))
        or payload.startswith(TRACKER_CONNECT)
    )


def _is_bittorrent_stream(payload: bytes) -> bool:
    is_announce = payload.startswith(b"GET ") and ANNOUNCE_PARAMETER in payload.split(b"\r\n", 1)[0]

    return is_announce or payload.startswith(BITTORRENT_HANDSHAKE)


def _is_mse_key(segment: Segment) -> bool:
    return (
        MSE_KEY_MIN <= segment.length <= MSE_KEY_MAX and not _is_known_stream(segment) and looks_random(segment.payload)
    )


def is_known_protocol(segment: Segment) -> bool:
    """Whether the payload belongs to one of the protocols that make a flow clean as soon as they are seen."""
    return _is_known_datagram(segment) if segment.protocol == UDP else _is_known_stream(segment)


def _datagram(flow: Flow, segment: Segment) -> Flow:
    # uTP, the DHT and the UDP tracker client share one socket, so every datagram is judged on its own.
    # uTP connections are recognised by their request, whose header is plaintext even when MSE runs inside.
    if _is_bittorrent_datagram(segment):
        return PLAINTEXT_BITTORRENT

    if _is_known_datagram(segment):
        return Flow(Verdict.CLEAN)

    return flow


def _stream(flow: Flow, side: int, segment: Segment, encrypted_handshakes: bool) -> Flow:
    fingerprint = (side, hash(segment.payload))

    if fingerprint == flow.previous:
        return flow

    is_opener = side == flow.opener

    if flow.payloads == 0 and _is_bittorrent_stream(segment.payload):
        return PLAINTEXT_BITTORRENT

    if not encrypted_handshakes:
        return Flow(Verdict.CLEAN)

    # Each side waits for the other's payload before it sends its next one: a payload out of turn, or one
    # that does not fit its place in the handshake, ends the suspicion.
    if flow.payloads == 0 and _is_mse_key(segment):
        return Flow(opener=side, payloads=1, previous=fingerprint)

    if flow.payloads == 1 and not is_opener and _is_mse_key(segment):
        return replace(flow, payloads=2, previous=fingerprint)

    if flow.payloads == 2 and is_opener and segment.length >= MSE_THIRD_MIN and looks_random(segment.payload):
        return Flow(Verdict.BITTORRENT, Detection.HANDSHAKE)

    return Flow(Verdict.CLEAN)


def advance(flow: Flow, side: int, segment: Segment, encrypted_handshakes: bool) -> Flow:
    """What is known about a flow after one more of its segments, sent by ``side`` (0 or 1).

    Without ``encrypted_handshakes`` a TCP flow is decided on its first
    payload: BitTorrent if it is unencrypted BitTorrent, clean otherwise.
    """
    if flow.verdict is not Verdict.UNDECIDED or segment.length == 0:
        return flow

    if segment.protocol == UDP:
        return _datagram(flow, segment)

    return _stream(flow, side, segment, encrypted_handshakes)
