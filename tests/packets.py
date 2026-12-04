"""IP packets around the captured payloads of tests/data, and the netlink messages that queue them."""

import ipaddress
import socket
import struct
from pathlib import Path

from torrent_tracker_blocker.flow.netlink import attribute

DATA = Path(__file__).parent / "data"
TCP = 6
UDP = 17
CLIENT = {4: "10.77.0.3", 6: "2001:db8:77::3"}
SERVER = {4: "10.77.0.2", 6: "2001:db8:77::2"}
CLIENT_PORT = 51413
SERVER_PORT = 6881
# The timestamp option that every captured TCP segment carries, padded to 12 bytes.
TCP_OPTIONS = bytes.fromhex("0101080a0000000100000002")
# Every MSE and TLS fixture, and what the flow analysis must make of it.
MSE_FLOWS = [
    "mse-libtorrent-to-transmission.flow",
    "mse-transmission-to-libtorrent.flow",
    "mse-transmission-to-aria2.flow",
    "mse-aria2-to-libtorrent.flow",
    "mse-aria2-to-transmission.flow",
]
TLS_FLOWS = [
    "tls-clienthello-curl.flow",
    "tls-clienthello-chromium-sni-first.flow",
    "tls-clienthello-chromium-sni-second.flow",
]
# BitTorrent payloads of a single packet, with their transport.
BITTORRENT_PAYLOADS = [
    ("dht-query-libtorrent.bin", UDP),
    ("dht-query-transmission.bin", UDP),
    ("dht-query-aria2.bin", UDP),
    ("dht-response-libtorrent.bin", UDP),
    ("dht-response-libtorrent-ipv6.bin", UDP),
    ("dht-response-transmission.bin", UDP),
    ("dht-response-aria2.bin", UDP),
    ("utp-syn-libtorrent.bin", UDP),
    ("utp-syn-transmission.bin", UDP),
    ("udp-tracker-connect.bin", UDP),
    ("http-tracker-announce-libtorrent.bin", TCP),
    ("http-tracker-announce-transmission.bin", TCP),
    ("http-tracker-announce-aria2.bin", TCP),
]
# Other protocols, which must be clean, with their transport and server port.
CLEAN_PAYLOADS = [
    ("quic-initial-curl.bin", UDP, 443),
    ("wireguard-handshake-initiation.bin", UDP, 51820),
    ("ssh-client-banner.bin", TCP, 22),
    ("stun-binding-request.bin", UDP, 3478),
    ("dns-query.bin", UDP, 53),
]

Endpoint = tuple[str, int]


def read_payload(name: str) -> bytes:
    return (DATA / name).read_bytes()


def read_flow(name: str) -> list[tuple[str, bytes]]:
    """The payloads of a .flow fixture: ">" for the side that opened the connection, "<" for the other."""
    return [(line[0], bytes.fromhex(line[2:])) for line in (DATA / name).read_text().splitlines()]


def _transport(protocol: int, source_port: int, destination_port: int, payload: bytes) -> bytes:
    if protocol == UDP:
        return struct.pack("!HHHH", source_port, destination_port, 8 + len(payload), 0) + payload

    offset = (20 + len(TCP_OPTIONS)) // 4 << 4
    header = struct.pack("!HHIIBBHHH", source_port, destination_port, 1, 1, offset, 0x18, 65535, 0, 0)

    return header + TCP_OPTIONS + payload


def build(
    payload: bytes,
    protocol: int = TCP,
    ip_version: int = 4,
    source: Endpoint | None = None,
    destination: Endpoint | None = None,
) -> bytes:
    """An IPv4 or IPv6 packet from the client to the server, unless other ends are given."""
    source_address, source_port = source or (CLIENT[ip_version], CLIENT_PORT)
    destination_address, destination_port = destination or (SERVER[ip_version], SERVER_PORT)
    segment = _transport(protocol, source_port, destination_port, payload)
    addresses = ipaddress.ip_address(source_address).packed + ipaddress.ip_address(destination_address).packed

    if ip_version == 4:
        return struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(segment), 0, 0x4000, 64, protocol, 0) + addresses + segment

    return struct.pack("!IHBB", 6 << 28, len(segment), protocol, 64) + addresses + segment


def build_flow(name: str, ip_version: int = 4, client_port: int = CLIENT_PORT) -> list[bytes]:
    """The packets of a .flow fixture, in both directions."""
    client = (CLIENT[ip_version], client_port)
    server = (SERVER[ip_version], SERVER_PORT)

    return [
        build(payload, TCP, ip_version, *((client, server) if side == ">" else (server, client)))
        for side, payload in read_flow(name)
    ]


QUEUE = 6881
NETLINK_PACKET = (3 << 8) | 0
ERROR = 2
IP_PACKET = bytes.fromhex("4500001c0000400040110000c0000201c00002020400050000080000")


def message(kind: int, body: bytes, sequence: int = 0, flags: int = 0) -> bytes:
    """A netlink message as the kernel sends it."""
    # The next message starts at a multiple of 4 bytes.
    return struct.pack("=IHHII", 16 + len(body), kind, flags, sequence, 0) + body + bytes(-len(body) % 4)


def ack(sequence: int, code: int = 0) -> bytes:
    """The kernel's answer to a request: the error code, then the header of the request."""
    return message(ERROR, struct.pack("=i", -code) + bytes(16), sequence)


def packet_message(packet_id: int, mark: int | None = None, payload: bytes = IP_PACKET, hook: int = 2) -> bytes:
    """A queued packet as the kernel hands it over."""
    body = struct.pack("!BBH", socket.AF_INET, 0, QUEUE) + attribute(1, struct.pack("!IHB", packet_id, 0x0800, hook))
    body += attribute(3, struct.pack("!I", mark)) if mark is not None else b""

    return message(NETLINK_PACKET, body + attribute(10, payload))
