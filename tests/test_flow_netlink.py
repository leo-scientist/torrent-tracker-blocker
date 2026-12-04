"""The NFQUEUE client against a fake socket that speaks the kernel's side of the protocol."""

import errno
import socket
import struct

import pytest
from packets import ERROR, IP_PACKET, NETLINK_PACKET, QUEUE, ack, message, packet_message

from torrent_tracker_blocker.flow import netlink
from torrent_tracker_blocker.flow.netlink import (
    NF_REPEAT,
    QUEUE_MAXLEN,
    RECEIVE_BATCH,
    NetlinkError,
    NfQueue,
    Packet,
    Received,
    attribute,
    attributes,
    messages,
    remark,
)

CONFIG = (3 << 8) | 2
VERDICT = (3 << 8) | 1


class FakeSocket:
    """Records what is sent; each receive returns the next answer, or raises it, and once none is left
    raises BlockingIOError, as the kernel does when nothing is waiting."""

    def __init__(self, *answers: bytes | Exception) -> None:
        self.sent: list[bytes] = []
        self.answers = list(answers)
        self.flags: list[int] = []

    def send(self, data: bytes, /) -> int:
        self.sent.append(data)
        return len(data)

    def recv(self, size: int, flags: int = 0, /) -> bytes:
        self.flags.append(flags)

        if not self.answers:
            raise BlockingIOError(errno.EAGAIN, "Resource temporarily unavailable")

        answer = self.answers.pop(0)

        if isinstance(answer, Exception):
            raise answer

        return answer


def sent_message(data: bytes) -> tuple[int, int, int, dict[int, bytes]]:
    """Type, flags, queue number and attributes of a message the client sent."""
    length, kind, flags, _sequence, _port = struct.unpack_from("=IHHII", data)
    family, version, queue = struct.unpack_from("!BBH", data, 16)
    assert (length, family, version) == (len(data), socket.AF_UNSPEC, 0)

    return kind, flags, queue, attributes(data[20:])


def test_bind_asks_for_packets_a_long_queue_and_fail_open_in_one_acknowledged_message() -> None:
    sock = FakeSocket(ack(1))

    NfQueue(sock, QUEUE).bind(728)

    [request] = sock.sent
    kind, flags, queue, found = sent_message(request)
    assert (kind, flags, queue) == (CONFIG, 1 | 4, QUEUE)
    assert found == {
        1: bytes([1, 0, 0, 0]),
        2: struct.pack("!IB", 728, 2),
        3: struct.pack("!I", QUEUE_MAXLEN),
        4: struct.pack("!I", 1),
        5: struct.pack("!I", 1),
    }


@pytest.mark.parametrize(
    ("code", "text"),
    [(errno.EBUSY, "busy"), (errno.EPERM, "not permitted: another program has the queue, or this one lacks")],
)
def test_a_refused_bind_is_an_error(code: int, text: str) -> None:
    with pytest.raises(NetlinkError, match=f"NFQUEUE {QUEUE}: .*{text}") as error:
        NfQueue(FakeSocket(ack(1, code)), QUEUE).bind(728)

    assert error.value.errno == code


def test_bind_waits_for_its_own_acknowledgement() -> None:
    sock = FakeSocket(ack(7, errno.EBUSY), packet_message(1) + ack(1))
    queue = NfQueue(sock, QUEUE)

    queue.bind(728)

    # The packet that came before the acknowledgement is not lost.
    assert queue.receive() == Received((Packet(1, 2, 0, IP_PACKET),))
    assert not sock.answers


def test_unbind_gives_the_queue_back() -> None:
    sock = FakeSocket(ack(1), packet_message(5) + ack(2))
    queue = NfQueue(sock, QUEUE)
    queue.bind(728)

    queue.unbind()

    kind, flags, queue_number, found = sent_message(sock.sent[1])
    assert (kind, flags, queue_number, found) == (CONFIG, 1 | 4, QUEUE, {1: bytes([2, 0, 0, 0])})


def test_receive_reads_every_packet_of_a_batch() -> None:
    sock = FakeSocket(packet_message(1, 0x12345678) + packet_message(2, None, b"", hook=4) + packet_message(3, 7))

    received = NfQueue(sock, QUEUE).receive()

    assert received == Received(
        (Packet(1, 2, 0x12345678, IP_PACKET), Packet(2, 4, 0, b""), Packet(3, 2, 7, IP_PACKET)),
    )


def test_receive_reports_refused_verdicts_and_skips_acknowledgements() -> None:
    sock = FakeSocket(ack(3) + ack(4, errno.ENOENT) + packet_message(9))

    received = NfQueue(sock, QUEUE).receive()

    assert received.packets == (Packet(9, 2, 0, IP_PACKET),)
    assert len(received.errors) == 1 and "refused a verdict" in received.errors[0]


@pytest.mark.parametrize(
    "body",
    [
        b"",
        b"\x02\x00",
        # An attribute longer than the message.
        struct.pack("!BBH", 2, 0, QUEUE) + struct.pack("=HH", 40, 1) + bytes(8),
        # An attribute shorter than its header.
        struct.pack("!BBH", 2, 0, QUEUE) + struct.pack("=HH", 2, 1),
        # No packet header, or one that is too short.
        struct.pack("!BBH", 2, 0, QUEUE) + attribute(10, IP_PACKET),
        struct.pack("!BBH", 2, 0, QUEUE) + attribute(1, b"\x00\x00\x00\x01\x08\x00"),
        # A mark that is not 4 bytes.
        struct.pack("!BBH", 2, 0, QUEUE) + attribute(1, struct.pack("!IHB", 1, 0x800, 2)) + attribute(3, b"\x01"),
    ],
)
def test_a_malformed_packet_message_is_an_error_and_the_others_still_count(body: bytes) -> None:
    sock = FakeSocket(packet_message(1) + message(NETLINK_PACKET, body) + packet_message(2))

    received = NfQueue(sock, QUEUE).receive()

    assert [packet.packet_id for packet in received.packets] == [1, 2]
    assert len(received.errors) == 1


@pytest.mark.parametrize(
    "data",
    [
        # Longer than the buffer, or shorter than its own header.
        struct.pack("=IHHII", 64, NETLINK_PACKET, 0, 0, 0),
        struct.pack("=IHHII", 8, NETLINK_PACKET, 0, 0, 0),
    ],
)
def test_a_buffer_that_cannot_be_split_into_messages_is_an_error(data: bytes) -> None:
    received = NfQueue(FakeSocket(packet_message(1) + data), QUEUE).receive()

    assert received.packets == ()
    assert len(received.errors) == 1


def test_receive_waits_for_the_first_packet_only_and_takes_those_already_waiting() -> None:
    sock = FakeSocket(packet_message(1), packet_message(2), packet_message(3))

    received = NfQueue(sock, QUEUE).receive()

    assert [packet.packet_id for packet in received.packets] == [1, 2, 3]
    assert sock.flags == [0] + [socket.MSG_DONTWAIT] * 3


def test_receive_takes_at_most_a_batch() -> None:
    sock = FakeSocket(*(packet_message(packet_id) for packet_id in range(RECEIVE_BATCH + 5)))
    queue = NfQueue(sock, QUEUE)

    assert len(queue.receive().packets) == RECEIVE_BATCH
    assert len(queue.receive().packets) == 5


def test_a_receive_without_packets_is_empty() -> None:
    assert NfQueue(FakeSocket(), QUEUE).receive() == Received()


def test_an_overflow_is_reported_and_the_packets_before_it_are_kept() -> None:
    overflow = OSError(errno.ENOBUFS, "No buffer space available")
    queue = NfQueue(FakeSocket(overflow, packet_message(1), overflow, packet_message(2)), QUEUE)

    assert queue.receive() == Received(overflowed=True)
    assert queue.receive() == Received((Packet(1, 2, 0, IP_PACKET),), overflowed=True)
    assert queue.receive() == Received((Packet(2, 2, 0, IP_PACKET),))


def test_other_receive_errors_are_raised() -> None:
    with pytest.raises(OSError, match="Bad file descriptor"):
        NfQueue(FakeSocket(OSError(errno.EBADF, "Bad file descriptor")), QUEUE).receive()


def test_the_verdicts_of_a_batch_go_in_one_send_each_with_its_own_id_and_mark() -> None:
    sock = FakeSocket()
    answers = [(0xDEADBEEF, NF_REPEAT, 0x81000001), (7, NF_REPEAT, 0), (8, NF_REPEAT, 0xFFFFFFFF)]

    NfQueue(sock, QUEUE).verdicts(answers)

    [request] = sock.sent
    offset = 0

    for packet_id, verdict, mark in answers:
        # Each message starts at a multiple of 4 bytes.
        length = struct.unpack_from("=I", request, offset)[0]
        assert offset % 4 == 0 and length % 4 == 0
        kind, flags, queue, found = sent_message(request[offset : offset + length])
        assert (kind, flags, queue) == (VERDICT, 1, QUEUE)
        assert found == {2: struct.pack("!II", verdict, packet_id), 3: struct.pack("!I", mark)}
        offset += length

    assert offset == len(request)
    assert [sequence for _kind, sequence, _body in messages(request)] == [1, 2, 3]


def test_no_verdicts_send_nothing() -> None:
    sock = FakeSocket()

    NfQueue(sock, QUEUE).verdicts([])

    assert sock.sent == []


class BufferSocket:
    """Records the receive buffer options set; refuses SO_RCVBUFFORCE unless allowed."""

    def __init__(self, may_force: bool) -> None:
        self.may_force = may_force
        self.options: list[tuple[int, int]] = []

    def setsockopt(self, level: int, option: int, value: int) -> None:
        if option == netlink.SO_RCVBUFFORCE and not self.may_force:
            raise PermissionError(errno.EPERM, "Operation not permitted")

        self.options.append((option, value))


@pytest.mark.parametrize(("may_force", "option"), [(True, netlink.SO_RCVBUFFORCE), (False, socket.SO_RCVBUF)])
def test_the_receive_buffer_holds_a_full_queue_beyond_rmem_max_when_allowed(may_force: bool, option: int) -> None:
    sock = BufferSocket(may_force)

    netlink._set_receive_buffer(sock)  # type: ignore[arg-type]

    assert sock.options == [(option, netlink.SOCKET_BUFFER)]
    # The kernel doubles the value.
    assert 2 * netlink.SOCKET_BUFFER >= QUEUE_MAXLEN * netlink.MESSAGE_TRUESIZE


@pytest.mark.parametrize(
    ("mark", "mask", "bits", "expected"),
    [
        (0, 0x0F000000, 0x01000000, 0x01000000),
        (0xF0FFFFFF, 0x0F000000, 0x07000000, 0xF7FFFFFF),
        # Bits of ours from before are replaced.
        (0x0E000000, 0x0F000000, 0x01000000, 0x01000000),
        (0xFFFFFFFF, 0x00000007, 0x00000003, 0xFFFFFFFB),
        # Bits outside the mask are never set.
        (0, 0x0000F000, 0xFFFFFFFF, 0x0000F000),
    ],
)
def test_remark_keeps_every_bit_outside_the_mask(mark: int, mask: int, bits: int, expected: int) -> None:
    assert remark(mark, mask, bits) == expected


def test_attributes_are_padded_and_read_back() -> None:
    data = attribute(1, b"abc") + attribute(2 | 0x8000, b"") + attribute(10, b"12345")

    assert len(attribute(1, b"abc")) == 8
    assert attributes(data) == {1: b"abc", 2: b"", 10: b"12345"}
    found = messages(message(NETLINK_PACKET, b"xy", 5) + message(ERROR, b"", 6))
    assert found == [(NETLINK_PACKET, 5, b"xy"), (ERROR, 6, b"")]


def test_only_repeat_is_offered() -> None:
    # NF_ACCEPT would skip the rules after ours; the daemon must not be able to send it by mistake.
    assert NF_REPEAT == 4
    assert not hasattr(netlink, "NF_ACCEPT")
