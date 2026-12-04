"""What the signatures and the uTP rule catch in the packets captured from real programs (see tests/data/README.md).

The kernel's string and length matches are modelled here, so that every captured payload can be
checked without root: tests/test_integration.py checks the real ones.
"""

import ipaddress
import shlex
import struct
from pathlib import Path

import pytest

from torrent_tracker_blocker.firewall import SIGNATURE_MATCHES, UTP_MATCHES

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
MODELLED_OPTIONS = {"-p", "-m", "--length", "--string", "--hex-string", "--algo", "--from", "--to"}
# Stands for the uTP rule of the IP version under test.
UTP = "utp"
UTP_SYNS = ["utp-syn-libtorrent.bin", "utp-syn-transmission.bin"]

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
    # BitTorrent that no rule can see.
    ("mse-libtorrent-to-transmission.flow", "tcp", None),
    ("mse-transmission-to-libtorrent.flow", "tcp", None),
    ("mse-transmission-to-aria2.flow", "tcp", None),
    ("mse-aria2-to-libtorrent.flow", "tcp", None),
    ("mse-aria2-to-transmission.flow", "tcp", None),
    # Other protocols.
    ("tls-clienthello-curl.flow", "tcp", None),
    ("tls-clienthello-chromium-sni-first.flow", "tcp", None),
    ("tls-clienthello-chromium-sni-second.flow", "tcp", None),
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


def payloads(name: str) -> list[bytes]:
    """The payload of a .bin fixture, or every segment of both sides of a .flow fixture."""
    path = DATA / name

    if path.suffix == ".bin":
        return [path.read_bytes()]

    return [bytes.fromhex(line[2:]) for line in path.read_text().splitlines()]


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


def matches(signature: str, ip_version: int, protocol: str, payload: bytes) -> bool:
    """Whether the kernel's length and string matches accept this packet.

    --length is the length of the whole packet, IP header included (xt_length.c). --from and --to
    count from the start of the IP header, and the whole pattern has to end by --to
    (skb_find_text in net/core/skbuff.c).
    """
    tokens = shlex.split(signature)
    options = dict(zip(tokens[::2], tokens[1::2], strict=True))
    assert options.keys() <= MODELLED_OPTIONS, f"not modelled: {signature}"

    if options.get("-p", protocol) != protocol:
        return False

    packet = ip_packet(ip_version, protocol, payload)

    if "--length" in options and len(packet) != int(options["--length"]):
        return False

    return packet.find(pattern(options), int(options.get("--from", 0)), int(options["--to"])) != -1


def test_every_fixture_is_checked() -> None:
    assert sorted(name for name, _, _ in FIXTURES) == sorted(
        path.name for path in DATA.iterdir() if path.suffix in (".bin", ".flow")
    )


@pytest.mark.parametrize("ip_version", IP_VERSIONS)
@pytest.mark.parametrize(("name", "protocol", "signature"), FIXTURES, ids=[name for name, _, _ in FIXTURES])
def test_each_captured_packet_is_caught_by_its_own_signature_only(
    name: str, protocol: str, signature: str | None, ip_version: int
) -> None:
    caught = {
        candidate
        for payload in payloads(name)
        for candidate in (*SIGNATURE_MATCHES, UTP_MATCHES[ip_version])
        if matches(candidate, ip_version, protocol, payload)
    }
    expected = UTP_MATCHES[ip_version] if signature == UTP else signature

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
