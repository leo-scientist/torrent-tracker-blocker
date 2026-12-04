"""What the measure rules catch in the packets captured from real programs (see tests/data/README.md).

The kernel's string, length and connbytes matches are modelled here, so that every captured payload
can be checked without root: tests/test_integration.py checks the real ones.
"""

import ipaddress
import shlex
import struct
from pathlib import Path
from typing import NamedTuple

import pytest

from torrent_tracker_blocker.firewall import SIGNATURE_MATCHES, UTP_MATCHES, build_apply_script
from torrent_tracker_blocker.measures import Measures, Scope
from torrent_tracker_blocker.names import TrackerName

DATA = Path(__file__).parent / "data"
HANDSHAKE, DHT_QUERY, DHT_RESPONSE, TRACKER_CONNECT, ANNOUNCE = SIGNATURE_MATCHES
IP_VERSIONS = [4, 6]
PROTOCOL_NUMBERS = {"tcp": 6, "udp": 17}
ADDRESSES = {4: ("10.77.0.2", "10.77.0.3"), 6: ("2001:db8:77::2", "2001:db8:77::3")}
IPV4_HEADER_LENGTH = 20
UDP_HEADER_LENGTH = 8
# Every TCP segment in the captures carries the timestamp option, which makes the header 32 bytes.
TCP_HEADER_LENGTH = 32
# The options of a signature that matches() knows how to apply.
MODELLED_OPTIONS = {
    "-p",
    "-m",
    "--dport",
    "--connbytes",
    "--connbytes-dir",
    "--connbytes-mode",
    "--length",
    "--string",
    "--hex-string",
    "--algo",
    "--from",
    "--to",
}
# Where the search ends when a rule gives no --to: iptables sets the largest offset there is.
DEFAULT_TO = 2**16 - 1
# A TCP connection opens with a SYN and an ACK from the client before it sends any data.
TCP_HANDSHAKE_PACKETS = 2
# Stands for the uTP rule of the IP version under test.
UTP = "utp"
UTP_SYNS = ["utp-syn-libtorrent.bin", "utp-syn-transmission.bin"]
# The TLS fixtures ask for tracker.example.org.
TRACKER_NAME = "tracker.example.org"
TLS_HELLOS = [
    "tls-clienthello-curl.flow",
    "tls-clienthello-chromium-sni-first.flow",
    "tls-clienthello-chromium-sni-second.flow",
]

# Every captured payload, its transport and the one rule that must catch it: None where no rule
# may catch anything.
FIXTURES = [
    ("dht-query-libtorrent.bin", "udp", DHT_QUERY),
    ("dht-query-transmission.bin", "udp", DHT_QUERY),
    ("dht-query-aria2.bin", "udp", DHT_QUERY),
    ("dht-response-libtorrent.bin", "udp", DHT_RESPONSE),
    ("dht-response-libtorrent-ipv6.bin", "udp", DHT_RESPONSE),
    ("dht-response-transmission.bin", "udp", DHT_RESPONSE),
    ("dht-response-aria2.bin", "udp", DHT_RESPONSE),
    ("udp-tracker-connect.bin", "udp", TRACKER_CONNECT),
    ("http-tracker-announce-libtorrent.bin", "tcp", ANNOUNCE),
    ("http-tracker-announce-transmission.bin", "tcp", ANNOUNCE),
    ("http-tracker-announce-aria2.bin", "tcp", ANNOUNCE),
    ("plain-aria2-to-libtorrent.flow", "tcp", HANDSHAKE),
    ("utp-syn-libtorrent.bin", "udp", UTP),
    ("utp-syn-transmission.bin", "udp", UTP),
    ("tls-clienthello-curl.flow", "tcp", TRACKER_NAME),
    ("tls-clienthello-chromium-sni-first.flow", "tcp", TRACKER_NAME),
    ("tls-clienthello-chromium-sni-second.flow", "tcp", TRACKER_NAME),
    # BitTorrent that no rule can see.
    ("mse-libtorrent-to-transmission.flow", "tcp", None),
    ("mse-transmission-to-libtorrent.flow", "tcp", None),
    ("mse-transmission-to-aria2.flow", "tcp", None),
    ("mse-aria2-to-libtorrent.flow", "tcp", None),
    ("mse-aria2-to-transmission.flow", "tcp", None),
    # Other protocols: the QUIC and DNS fixtures ask for tracker.example.org too.
    ("quic-initial-curl.bin", "udp", None),
    ("wireguard-handshake-initiation.bin", "udp", None),
    ("ssh-client-banner.bin", "tcp", None),
    ("stun-binding-request.bin", "udp", None),
    ("dns-query.bin", "udp", None),
    ("shadowsocks-first-packet.bin", "tcp", None),
]
# The smallest --to with which the kernel matched the DHT response, measured with these fixtures.
SMALLEST_DHT_RESPONSE_TO = [
    ("dht-response-libtorrent.bin", 4, 52),
    ("dht-response-libtorrent.bin", 6, 72),
    ("dht-response-libtorrent-ipv6.bin", 6, 85),
    ("dht-response-transmission.bin", 4, 40),
    ("dht-response-transmission.bin", 6, 60),
]


class Segment(NamedTuple):
    """A payload as a packet of its connection."""

    payload: bytes
    # Sent by the side that opened the connection.
    is_original: bool
    # What connbytes counts in the original direction: the packets that side has sent so far, this
    # one included if it is theirs.
    original_packets: int


def payloads(name: str) -> list[bytes]:
    """The payload of a .bin fixture, or every segment of both sides of a .flow fixture."""
    path = DATA / name

    if path.suffix == ".bin":
        return [path.read_bytes()]

    return [bytes.fromhex(line[2:]) for line in path.read_text().splitlines()]


def segments(name: str, protocol: str) -> list[Segment]:
    """Every payload of a fixture in the order it was sent; a .bin fixture opens its connection."""
    path = DATA / name
    is_original = [True] if path.suffix == ".bin" else [line[0] == ">" for line in path.read_text().splitlines()]
    sent = TCP_HANDSHAKE_PACKETS if protocol == "tcp" else 0
    result = []

    for payload, is_theirs in zip(payloads(name), is_original, strict=True):
        sent += is_theirs
        result.append(Segment(payload, is_theirs, sent))

    return result


def tracker_name_rule(host: str) -> str:
    """The match of the tracker_names rule for a host on port 443, as the firewall builds it."""
    script = build_apply_script("", "t", [], Measures(tracker_names=Scope.FORWARD), 4, [TrackerName(host, 443)])
    [line] = [line for line in script.splitlines() if line.startswith("-A t-forward")]

    return line.removeprefix("-A t-forward ").partition(" -m comment")[0]


def ip_packet(ip_version: int, protocol: str, payload: bytes) -> bytes:
    """The packet as the string match sees it: from the start of the IP header."""
    if protocol == "udp":
        transport = struct.pack("!HHHH", 6881, 6881, UDP_HEADER_LENGTH + len(payload), 0)
    else:
        transport = struct.pack("!HHIIBBHHH", 40000, 6881, 1, 1, (TCP_HEADER_LENGTH // 4) << 4, 0x18, 65535, 0, 0)
        # Two NOPs and the timestamp option.
        transport += struct.pack("!BBBBII", 1, 1, 8, 10, 1, 1)

    segment = transport + payload
    source, destination = (ipaddress.ip_address(address).packed for address in ADDRESSES[ip_version])
    number = PROTOCOL_NUMBERS[protocol]

    if ip_version == 4:
        length = IPV4_HEADER_LENGTH + len(segment)
        header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, length, 0, 0x4000, 64, number, 0, source, destination)
    else:
        header = struct.pack("!IHBB16s16s", 6 << 28, len(segment), number, 64, source, destination)

    return header + segment


def pattern(options: dict[str, str]) -> bytes:
    if "--string" in options:
        return options["--string"].encode()

    # Text with bytes in hex between bars, such as "|13|BitTorrent protocol".
    parts = options["--hex-string"].split("|")

    return b"".join(bytes.fromhex(part) if index % 2 else part.encode() for index, part in enumerate(parts))


def matches(
    signature: str,
    ip_version: int,
    protocol: str,
    payload: bytes,
    is_original: bool = True,
    original_packets: int = 1,
) -> bool:
    """Whether the kernel's port, connbytes, length and string matches accept this packet.

    Ports are not modelled: a packet from the side that opened the connection is taken to go to the
    --dport of the rule, a packet from the other side never does. --connbytes counts the packets of
    the original direction, both ends included (xt_connbytes.c). --length is the length of the whole
    packet, IP header included (xt_length.c). --from and --to count from the start of the IP header,
    and the whole pattern has to end by --to (skb_find_text in net/core/skbuff.c).
    """
    tokens = shlex.split(signature)
    options = dict(zip(tokens[::2], tokens[1::2], strict=True))
    assert options.keys() <= MODELLED_OPTIONS, f"not modelled: {signature}"
    assert options.get("--connbytes-dir", "original") == "original", f"not modelled: {signature}"
    assert options.get("--connbytes-mode", "packets") == "packets", f"not modelled: {signature}"

    if options.get("-p", protocol) != protocol or ("--dport" in options and not is_original):
        return False

    if "--connbytes" in options:
        low, high = (int(bound) for bound in options["--connbytes"].split(":"))

        if not low <= original_packets <= high:
            return False

    packet = ip_packet(ip_version, protocol, payload)

    if "--length" in options and len(packet) != int(options["--length"]):
        return False

    return packet.find(pattern(options), int(options.get("--from", 0)), int(options.get("--to", DEFAULT_TO))) != -1


def test_every_fixture_is_checked() -> None:
    assert sorted(name for name, _, _ in FIXTURES) == sorted(
        path.name for path in DATA.iterdir() if path.suffix in (".bin", ".flow")
    )


@pytest.mark.parametrize("ip_version", IP_VERSIONS)
@pytest.mark.parametrize(("name", "protocol", "signature"), FIXTURES, ids=[name for name, _, _ in FIXTURES])
def test_each_captured_packet_is_caught_by_its_own_signature_only(
    name: str, protocol: str, signature: str | None, ip_version: int
) -> None:
    rules = {UTP: UTP_MATCHES[ip_version], TRACKER_NAME: tracker_name_rule(TRACKER_NAME)}
    caught = {
        candidate
        for segment in segments(name, protocol)
        for candidate in (*SIGNATURE_MATCHES, *rules.values())
        if matches(candidate, ip_version, protocol, *segment)
    }
    expected = rules.get(signature, signature) if signature else None

    assert caught == ({expected} if expected else set())


@pytest.mark.parametrize("ip_version", IP_VERSIONS)
@pytest.mark.parametrize("name", UTP_SYNS)
def test_the_utp_rule_needs_a_payload_of_exactly_twenty_bytes(name: str, ip_version: int) -> None:
    [syn] = payloads(name)

    assert not matches(UTP_MATCHES[ip_version], ip_version, "udp", syn[:-1])
    assert not matches(UTP_MATCHES[ip_version], ip_version, "udp", syn + b"\x00")
    # The same header from a uTP packet that does not open a connection: ST_STATE.
    assert not matches(UTP_MATCHES[ip_version], ip_version, "udp", b"\x21" + syn[1:])


@pytest.mark.parametrize(("name", "ip_version", "smallest_to"), SMALLEST_DHT_RESPONSE_TO)
def test_the_model_ends_the_search_where_the_kernel_does(name: str, ip_version: int, smallest_to: int) -> None:
    [payload] = payloads(name)

    def is_caught(to: int) -> bool:
        return matches(f'-p udp -m string --string "1:rd2:id20:" --to {to}', ip_version, "udp", payload)

    assert is_caught(smallest_to)
    assert not is_caught(smallest_to - 1)


# Where the uTP SYN starts in the packet; the kernel matched "|4100|" with --from at that offset and
# --to two bytes further, and missed it with --to one byte closer or --from one byte further.
@pytest.mark.parametrize(("ip_version", "start"), [(4, 28), (6, 48)])
def test_the_model_starts_the_search_where_the_kernel_does(ip_version: int, start: int) -> None:
    [syn] = payloads("utp-syn-libtorrent.bin")

    def is_caught(start_from: int, to: int) -> bool:
        return matches(f'-p udp -m string --hex-string "|4100|" --from {start_from} --to {to}', ip_version, "udp", syn)

    assert is_caught(start, start + 2)
    assert not is_caught(start, start + 1)
    assert not is_caught(start + 1, start + 3)


# The segment of each ClientHello that carries the length-prefixed server name.
NAMED_SEGMENTS = [
    ("tls-clienthello-curl.flow", 0),
    ("tls-clienthello-chromium-sni-first.flow", 0),
    ("tls-clienthello-chromium-sni-second.flow", 1),
]


@pytest.mark.parametrize("ip_version", IP_VERSIONS)
@pytest.mark.parametrize(("name", "named_segment"), NAMED_SEGMENTS)
def test_tracker_names_catch_the_segment_with_the_server_name(name: str, named_segment: int, ip_version: int) -> None:
    rule = tracker_name_rule(TRACKER_NAME)
    hello = segments(name, "tcp")

    assert [matches(rule, ip_version, "tcp", *segment) for segment in hello] == [
        index == named_segment for index in range(len(hello))
    ]


@pytest.mark.parametrize("ip_version", IP_VERSIONS)
@pytest.mark.parametrize("name", TLS_HELLOS)
@pytest.mark.parametrize(
    "host",
    [
        "example.org",
        "nottracker.example.org",
        "racker.example.org",
        "tracker.example",
        "tracker.example.org.example",
        "tracker.example.com",
        "www.tracker.example.org",
    ],
)
def test_tracker_names_catch_no_other_name(name: str, host: str, ip_version: int) -> None:
    rule = tracker_name_rule(host)

    assert not any(matches(rule, ip_version, "tcp", *segment) for segment in segments(name, "tcp"))


@pytest.mark.parametrize("ip_version", IP_VERSIONS)
def test_tracker_names_only_search_the_first_five_packets_from_the_client(ip_version: int) -> None:
    rule = tracker_name_rule(TRACKER_NAME)
    named = segments("tls-clienthello-chromium-sni-second.flow", "tcp")[1].payload

    # SYN, ACK, the two segments of the ClientHello and one to spare, such as a resent segment.
    assert [matches(rule, ip_version, "tcp", named, True, packets) for packets in range(1, 8)] == [True] * 5 + [
        False
    ] * 2
    assert not matches(rule, ip_version, "tcp", named, False, 4)


@pytest.mark.parametrize("ip_version", IP_VERSIONS)
def test_tracker_names_miss_a_name_split_between_two_segments(ip_version: int) -> None:
    rule = tracker_name_rule(TRACKER_NAME)
    first = segments("tls-clienthello-curl.flow", "tcp")[0].payload
    split = first.index(TRACKER_NAME.encode()) + len("tracker")

    assert not matches(rule, ip_version, "tcp", first[:split], True, 3)
    assert not matches(rule, ip_version, "tcp", first[split:], True, 4)


def test_the_model_searches_the_whole_packet_without_a_to() -> None:
    # As far in as the server name of a ClientHello can be: at the end of a full segment.
    payload = b"x" * 1442 + b"needle"

    assert matches('-p tcp -m string --string "needle"', 6, "tcp", payload)
    assert not matches('-p tcp -m string --string "needle" --to 1000', 6, "tcp", payload)
