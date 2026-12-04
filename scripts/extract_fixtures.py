"""Extract the payload fixtures in tests/data from the captures of scripts/capture-fixtures.sh.

A ``.bin`` fixture is the payload of one packet. A ``.flow`` fixture is the start of a connection,
one payload per line: ``>`` and the payload in hex for the side that opened it, ``<`` for the other.

Usage: python3 extract_fixtures.py WORK_DIR OUTPUT_DIR
"""

import ipaddress
import struct
import sys
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path

# Addresses, ports and names used by scripts/capture-fixtures.sh.
QBITTORRENT = ("10.77.0.10", "2001:db8:77::10")
TRANSMISSION = ("10.77.0.11", "2001:db8:77::11")
ARIA2 = ("10.77.0.12", "2001:db8:77::12")
CLIENT = ("10.77.0.21", "2001:db8:77::21")
TRACKER_PORT = 6969
TRANSMISSION_PORT = 51413
QBITTORRENT_PORT = 6881
ARIA2_PORT = 6883
CHROMIUM_PORT = 8443
SERVER_NAME = b"tracker.example.org"

PCAP_HEADER_SIZE = 24
RECORD_HEADER_SIZE = 16
ETHERNET_HEADER_SIZE = 14
ETHERTYPE_IPV4, ETHERTYPE_IPV6 = 0x0800, 0x86DD
IPV6_HEADER_SIZE = 40
TCP, UDP = 6, 17
TCP_SYN, TCP_ACK = 0x02, 0x10
TLS_RECORD_HEADER_SIZE = 5
UTP_SYN = 0x41
UDP_TRACKER_MAGIC = bytes.fromhex("0000041727101980")
FLOW_PACKETS = 4

Address = tuple[str, int]
Flow = list[tuple[str, bytes]]


@dataclass(frozen=True)
class Packet:
    protocol: int
    source: Address
    destination: Address
    payload: bytes
    is_syn: bool


def read_packets(path: Path) -> Iterator[Packet]:
    """Every TCP or UDP packet of an Ethernet pcap file, in order."""
    data = path.read_bytes()
    offset = PCAP_HEADER_SIZE

    while offset + RECORD_HEADER_SIZE <= len(data):
        length = struct.unpack_from("<I", data, offset + 8)[0]
        frame = data[offset + RECORD_HEADER_SIZE : offset + RECORD_HEADER_SIZE + length]
        offset += RECORD_HEADER_SIZE + length
        packet = parse_frame(frame)

        if packet is not None:
            yield packet


def parse_frame(frame: bytes) -> Packet | None:
    ethertype = struct.unpack_from("!H", frame, 12)[0]
    ip = frame[ETHERNET_HEADER_SIZE:]

    if ethertype == ETHERTYPE_IPV4:
        end = struct.unpack_from("!H", ip, 2)[0]
        protocol, sources, segment = ip[9], (ip[12:16], ip[16:20]), ip[(ip[0] & 0x0F) * 4 : end]
    elif ethertype == ETHERTYPE_IPV6:
        end = IPV6_HEADER_SIZE + struct.unpack_from("!H", ip, 4)[0]
        protocol, sources, segment = ip[6], (ip[8:24], ip[24:40]), ip[IPV6_HEADER_SIZE:end]
    else:
        return None

    if protocol == TCP:
        payload, is_syn = segment[(segment[12] >> 4) * 4 :], segment[13] & (TCP_SYN | TCP_ACK) == TCP_SYN
    elif protocol == UDP:
        payload, is_syn = segment[8:], False
    else:
        return None

    source, destination = (str(ipaddress.ip_address(address)) for address in sources)
    source_port, destination_port = struct.unpack_from("!HH", segment)

    return Packet(protocol, (source, source_port), (destination, destination_port), payload, is_syn)


def first_payload(path: Path, matches: Callable[[Packet], bool]) -> bytes:
    for packet in read_packets(path):
        if packet.payload and matches(packet):
            return packet.payload

    raise LookupError(f"no matching packet in {path.name}")


def tcp_flows(path: Path) -> Iterator[tuple[Address, Address, Flow]]:
    """Opener, other side and payloads of every TCP connection that starts in the capture."""
    flows: dict[frozenset[Address], tuple[Address, Address, Flow]] = {}

    for packet in read_packets(path):
        key = frozenset((packet.source, packet.destination))

        if packet.is_syn:
            flows[key] = (packet.source, packet.destination, [])
        elif packet.payload and key in flows:
            opener, _, payloads = flows[key]
            payloads.append((">" if packet.source == opener else "<", packet.payload))

    return iter(flows.values())


def first_flow(path: Path, opener: tuple[str, ...], port: int, starts: bytes = b"") -> Flow:
    for source, destination, payloads in tcp_flows(path):
        if source[0] in opener and destination[1] == port and payloads and payloads[0][1].startswith(starts):
            return payloads[:FLOW_PACKETS]

    raise LookupError(f"no matching connection in {path.name}")


def udp_from(
    source: tuple[str, ...], *, port: int | None = None, starts: bytes = b"", ends: bytes = b""
) -> Callable[[Packet], bool]:
    return lambda packet: (
        packet.protocol == UDP
        and packet.source[0] in source
        and port in (None, packet.destination[1])
        and packet.payload.startswith(starts)
        and packet.payload.endswith(ends)
    )


def tcp_from(source: tuple[str, ...], port: int, starts: bytes = b"") -> Callable[[Packet], bool]:
    return lambda packet: (
        packet.protocol == TCP
        and packet.source[0] in source
        and packet.destination[1] == port
        and packet.payload.startswith(starts)
    )


def client_hello(payloads: Flow) -> Flow:
    """The segments that carry the first TLS record sent by the client."""
    segments = [payload for direction, payload in payloads if direction == ">"]
    size = TLS_RECORD_HEADER_SIZE + struct.unpack_from("!H", segments[0], 3)[0]
    taken: Flow = []

    while sum(len(payload) for _, payload in taken) < size:
        taken.append((">", segments[len(taken)]))

    return taken


def server_name_place(hello: Flow) -> str:
    """Which segment of a two-segment ClientHello holds the length-prefixed server name."""
    first = len(hello[0][1])
    start = b"".join(payload for _, payload in hello).index(len(SERVER_NAME).to_bytes(2, "big") + SERVER_NAME)
    end = start + 2 + len(SERVER_NAME)

    if end <= first:
        return "first"

    return "second" if start >= first else "split"


def chromium_hello(path: Path, place: str) -> Flow:
    """The first Chromium ClientHello whose server name is in the given place."""
    for source, destination, payloads in tcp_flows(path):
        if source[0] in CLIENT and destination[1] == CHROMIUM_PORT and payloads:
            hello = client_hello(payloads)

            if server_name_place(hello) == place:
                return hello

    raise LookupError(f"no ClientHello with the server name in the {place} segment in {path.name}")


DHT_QUERY, DHT_RESPONSE_END = b"d1:ad2:id20:", b"1:y1:re"
ANNOUNCE = b"GET /announce?"
# Fixture name, capture and the first packet to take from it.
PACKETS: tuple[tuple[str, str, Callable[[Packet], bool]], ...] = (
    ("dht-query-libtorrent.bin", "mse-tcp-qbittorrent", udp_from(QBITTORRENT, starts=DHT_QUERY)),
    ("dht-query-transmission.bin", "mse-tcp-transmission", udp_from(TRANSMISSION, starts=DHT_QUERY)),
    ("dht-query-aria2.bin", "mse-tcp-aria2", udp_from(ARIA2, starts=DHT_QUERY)),
    (
        "dht-response-libtorrent.bin",
        "mse-tcp-qbittorrent",
        udp_from(QBITTORRENT[:1], starts=b"d", ends=DHT_RESPONSE_END),
    ),
    (
        "dht-response-libtorrent-ipv6.bin",
        "plain-qbittorrent",
        udp_from(QBITTORRENT[1:], starts=b"d", ends=DHT_RESPONSE_END),
    ),
    (
        "dht-response-transmission.bin",
        "mse-tcp-transmission",
        udp_from(TRANSMISSION, starts=b"d", ends=DHT_RESPONSE_END),
    ),
    ("dht-response-aria2.bin", "mse-tcp-aria2", udp_from(ARIA2, starts=b"d", ends=DHT_RESPONSE_END)),
    ("utp-syn-libtorrent.bin", "utp-qbittorrent", udp_from(QBITTORRENT, starts=bytes([UTP_SYN]))),
    ("utp-syn-transmission.bin", "utp-transmission", udp_from(TRANSMISSION, starts=bytes([UTP_SYN]))),
    (
        "udp-tracker-connect.bin",
        "mse-tcp-qbittorrent",
        udp_from(QBITTORRENT, port=TRACKER_PORT, starts=UDP_TRACKER_MAGIC),
    ),
    ("http-tracker-announce-libtorrent.bin", "mse-tcp-qbittorrent", tcp_from(QBITTORRENT, TRACKER_PORT, ANNOUNCE)),
    (
        "http-tracker-announce-transmission.bin",
        "mse-tcp-transmission",
        tcp_from(TRANSMISSION, TRACKER_PORT, ANNOUNCE),
    ),
    ("http-tracker-announce-aria2.bin", "mse-tcp-aria2", tcp_from(ARIA2, TRACKER_PORT, ANNOUNCE)),
    ("quic-initial-curl.bin", "negatives-client", udp_from(CLIENT, port=443)),
    ("wireguard-handshake-initiation.bin", "negatives-client", udp_from(CLIENT, port=51820)),
    ("ssh-client-banner.bin", "negatives-client", tcp_from(CLIENT, 22)),
    ("stun-binding-request.bin", "negatives-client", udp_from(CLIENT, port=3478)),
    ("dns-query.bin", "negatives-client", udp_from(CLIENT, port=53)),
    ("shadowsocks-first-packet.bin", "negatives-client", tcp_from(CLIENT, 8388)),
)
# Fixture name, capture, side that opens the connection, port it connects to, start of its first payload.
FLOWS: tuple[tuple[str, str, tuple[str, ...], int, bytes], ...] = (
    ("mse-libtorrent-to-transmission.flow", "mse-tcp-qbittorrent", QBITTORRENT, TRANSMISSION_PORT, b""),
    ("mse-transmission-to-libtorrent.flow", "mse-tcp-transmission", TRANSMISSION, QBITTORRENT_PORT, b""),
    ("mse-transmission-to-aria2.flow", "mse-tcp-transmission", TRANSMISSION, ARIA2_PORT, b""),
    ("mse-aria2-to-libtorrent.flow", "mse-tcp-aria2", ARIA2, QBITTORRENT_PORT, b""),
    ("mse-aria2-to-transmission.flow", "mse-tcp-aria2", ARIA2, TRANSMISSION_PORT, b""),
    ("plain-aria2-to-libtorrent.flow", "plain-aria2", ARIA2, QBITTORRENT_PORT, b"\x13BitTorrent protocol"),
)
# Chromium also splits the name between the segments, but too rarely to rely on it in one run.
CHROMIUM_PLACES = ("first", "second")


def packet_fixture(capture: str, matches: Callable[[Packet], bool]) -> Callable[[Path], bytes]:
    return lambda work: first_payload(work / f"{capture}.pcap", matches)


def flow_fixture(capture: str, opener: tuple[str, ...], port: int, starts: bytes) -> Callable[[Path], Flow]:
    return lambda work: first_flow(work / f"{capture}.pcap", opener, port, starts)


def chromium_fixture(place: str) -> Callable[[Path], Flow]:
    return lambda work: chromium_hello(work / "negatives-client.pcap", place)


def extractors() -> dict[str, Callable[[Path], bytes | Flow]]:
    """How to get each fixture from the work directory."""
    result: dict[str, Callable[[Path], bytes | Flow]] = {
        name: packet_fixture(capture, matches) for name, capture, matches in PACKETS
    }
    result |= {name: flow_fixture(capture, opener, port, starts) for name, capture, opener, port, starts in FLOWS}
    result["tls-clienthello-curl.flow"] = lambda work: client_hello(
        first_flow(work / "negatives-client.pcap", CLIENT, 443)
    )
    result |= {f"tls-clienthello-chromium-sni-{place}.flow": chromium_fixture(place) for place in CHROMIUM_PLACES}

    return result


def main() -> None:
    work, output = Path(sys.argv[1]), Path(sys.argv[2])
    missing = 0

    for name, extract in extractors().items():
        try:
            fixture = extract(work)
        except LookupError as error:
            # Which connections a swarm opens, and where Chromium puts the server name, vary between runs.
            print(f"{name} not extracted: {error}", file=sys.stderr)
            missing += 1
            continue

        if isinstance(fixture, bytes):
            (output / name).write_bytes(fixture)
        else:
            (output / name).write_text("".join(f"{direction} {payload.hex()}\n" for direction, payload in fixture))

    sys.exit(1 if missing else 0)


if __name__ == "__main__":
    main()
