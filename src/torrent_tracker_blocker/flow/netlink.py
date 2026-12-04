"""A client for NFQUEUE, the kernel queue that hands packets to a program for a verdict, over raw netlink.

The message layout is that of the kernel's include/uapi/linux/netlink.h and
include/uapi/linux/netfilter/nfnetlink_queue.h. Netlink headers are in the
byte order of the host, NFQUEUE fields in network byte order.
"""

import errno
import os
import socket
import struct
from dataclasses import dataclass
from typing import Protocol

NETLINK_NETFILTER = 12
NFNL_SUBSYS_QUEUE = 3
NFQNL_MSG_PACKET = 0
NFQNL_MSG_VERDICT = 1
NFQNL_MSG_CONFIG = 2
NLMSG_ERROR = 2
NLM_F_REQUEST = 1
NLM_F_ACK = 4
NFNETLINK_V0 = 0

NFQA_CFG_CMD = 1
NFQA_CFG_PARAMS = 2
NFQA_CFG_MASK = 4
NFQA_CFG_FLAGS = 5
# Kernels since 3.8 need no PF_BIND or PF_UNBIND command, and older ones are not supported.
NFQNL_CFG_CMD_BIND = 1
NFQNL_CFG_CMD_UNBIND = 2
NFQNL_COPY_PACKET = 2
# When the queue is full, or the program cannot take a packet, the kernel lets the packet through.
NFQA_CFG_F_FAIL_OPEN = 1

NFQA_PACKET_HDR = 1
NFQA_VERDICT_HDR = 2
NFQA_MARK = 3
NFQA_PAYLOAD = 10
PACKET_MESSAGE = (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_PACKET

# The packet goes through the table again from the start, with the new mark. Never NF_ACCEPT: that
# would skip the rest of the table, with whatever rules follow ours.
NF_REPEAT = 4

MAX_MARK = 2**32 - 1
# Length, type, flags, sequence number, port id.
MESSAGE_HEADER = struct.Struct("=IHHII")
# Family, version, queue number.
NFGEN_HEADER = struct.Struct("!BBH")
# Length, type.
ATTRIBUTE_HEADER = struct.Struct("=HH")
# The top two bits of an attribute type are flags.
ATTRIBUTE_TYPE_MASK = 0x3FFF
ALIGNMENT = 4
ERROR_CODE = struct.Struct("=i")
CONFIG_COMMAND = struct.Struct("!BxH")
CONFIG_PARAMS = struct.Struct("!IB")
# Packet id, hardware protocol, hook.
PACKET_HEADER = struct.Struct("!IHB")
# Verdict, packet id.
VERDICT_HEADER = struct.Struct("!II")
U32 = struct.Struct("!I")
# The kernel gives the same answer for both.
PERMISSION_HINT = "another program has the queue, or this one lacks CAP_NET_ADMIN"
# One receive takes whatever the kernel has batched; each packet message is well under 1 KB.
RECEIVE_BUFFER = 1 << 18
# Room for bursts in the socket, so that the kernel seldom has to let packets through unjudged.
SOCKET_BUFFER = 1 << 23


class NetlinkError(OSError):
    """The kernel refused a request, or sent a message that cannot be read."""


class Socket(Protocol):
    """What NfQueue needs from a netlink socket."""

    def send(self, data: bytes, /) -> int: ...

    def recv(self, size: int, /) -> bytes: ...


@dataclass(frozen=True)
class Packet:
    """A queued packet."""

    packet_id: int
    hook: int
    mark: int
    # From the IP header on, cut at the copy range.
    data: bytes


@dataclass(frozen=True)
class Received:
    """What one receive brought: packets, and the messages that went wrong."""

    packets: tuple[Packet, ...] = ()
    errors: tuple[str, ...] = ()


def remark(mark: int, mask: int, bits: int) -> int:
    """The mark with the bits inside ``mask`` replaced by ``bits``; every bit outside it is kept."""
    return (mark & ~mask & MAX_MARK) | (bits & mask)


def _aligned(length: int) -> int:
    return (length + ALIGNMENT - 1) & ~(ALIGNMENT - 1)


def attribute(kind: int, value: bytes) -> bytes:
    """A netlink attribute, padded to the alignment."""
    length = ATTRIBUTE_HEADER.size + len(value)

    return ATTRIBUTE_HEADER.pack(length, kind) + value + bytes(_aligned(length) - length)


def attributes(data: bytes) -> dict[int, bytes]:
    """The attributes in a message body, by type."""
    found: dict[int, bytes] = {}
    offset = 0

    while offset + ATTRIBUTE_HEADER.size <= len(data):
        length, kind = ATTRIBUTE_HEADER.unpack_from(data, offset)

        if length < ATTRIBUTE_HEADER.size or offset + length > len(data):
            raise NetlinkError(errno.EBADMSG, f"attribute of length {length} at offset {offset} does not fit")

        found[kind & ATTRIBUTE_TYPE_MASK] = data[offset + ATTRIBUTE_HEADER.size : offset + length]
        offset += _aligned(length)

    return found


def messages(data: bytes) -> list[tuple[int, int, bytes]]:
    """The type, sequence number and body of each netlink message in a buffer."""
    found: list[tuple[int, int, bytes]] = []
    offset = 0

    while offset + MESSAGE_HEADER.size <= len(data):
        length, kind, _flags, sequence, _port = MESSAGE_HEADER.unpack_from(data, offset)

        if length < MESSAGE_HEADER.size or offset + length > len(data):
            raise NetlinkError(errno.EBADMSG, f"message of length {length} at offset {offset} does not fit")

        found.append((kind, sequence, data[offset + MESSAGE_HEADER.size : offset + length]))
        offset += _aligned(length)

    return found


def _error_code(body: bytes) -> int:
    """The errno of an NLMSG_ERROR message; 0 for an acknowledgement."""
    if len(body) < ERROR_CODE.size:
        raise NetlinkError(errno.EBADMSG, "error message without an error code")

    return -int(ERROR_CODE.unpack_from(body)[0])


def parse_packet_message(body: bytes) -> Packet:
    """The packet in the body of an NFQNL_MSG_PACKET message."""
    if len(body) < NFGEN_HEADER.size:
        raise NetlinkError(errno.EBADMSG, "packet message without a header")

    found = attributes(body[NFGEN_HEADER.size :])
    header = found.get(NFQA_PACKET_HDR, b"")
    mark = found.get(NFQA_MARK, bytes(U32.size))

    if len(header) < PACKET_HEADER.size or len(mark) != U32.size:
        raise NetlinkError(errno.EBADMSG, "packet message without a valid packet header or mark")

    packet_id, _protocol, hook = PACKET_HEADER.unpack_from(header)

    return Packet(packet_id, hook, U32.unpack(mark)[0], found.get(NFQA_PAYLOAD, b""))


def open_socket(timeout: float) -> socket.socket:
    """A netfilter netlink socket whose receives give up after ``timeout`` seconds."""
    sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_NETFILTER)

    try:
        sock.bind((0, 0))
        sock.settimeout(timeout)
        # The kernel caps it at net.core.rmem_max.
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, SOCKET_BUFFER)
    except OSError:
        sock.close()
        raise

    return sock


class NfQueue:
    """One NFQUEUE, bound through a netlink socket."""

    def __init__(self, sock: Socket, number: int) -> None:
        self._socket = sock
        self.number = number
        self._sequence = 0
        # Packets that arrived while waiting for the kernel to acknowledge a request.
        self._backlog: list[Packet] = []

    def _send(self, kind: int, body: bytes, flags: int = NLM_F_REQUEST) -> int:
        self._sequence += 1
        header = NFGEN_HEADER.pack(socket.AF_UNSPEC, NFNETLINK_V0, self.number) + body
        message_type = (NFNL_SUBSYS_QUEUE << 8) | kind
        self._socket.send(
            MESSAGE_HEADER.pack(MESSAGE_HEADER.size + len(header), message_type, flags, self._sequence, 0) + header
        )

        return self._sequence

    def _configure(self, body: bytes) -> None:
        sequence = self._send(NFQNL_MSG_CONFIG, body, NLM_F_REQUEST | NLM_F_ACK)

        while True:
            for kind, answered, payload in messages(self._socket.recv(RECEIVE_BUFFER)):
                if kind == PACKET_MESSAGE:
                    self._backlog.append(parse_packet_message(payload))

                if kind != NLMSG_ERROR or answered != sequence:
                    continue

                code = _error_code(payload)

                if code:
                    hint = f": {PERMISSION_HINT}" if code == errno.EPERM else ""
                    raise NetlinkError(code, f"NFQUEUE {self.number}: {os.strerror(code)}{hint}")

                return

    def bind(self, copy_range: int) -> None:
        """Take the queue's packets, the first ``copy_range`` bytes of each, failing open."""
        self._configure(
            attribute(NFQA_CFG_CMD, CONFIG_COMMAND.pack(NFQNL_CFG_CMD_BIND, socket.AF_UNSPEC))
            + attribute(NFQA_CFG_PARAMS, CONFIG_PARAMS.pack(copy_range, NFQNL_COPY_PACKET))
            + attribute(NFQA_CFG_MASK, U32.pack(NFQA_CFG_F_FAIL_OPEN))
            + attribute(NFQA_CFG_FLAGS, U32.pack(NFQA_CFG_F_FAIL_OPEN))
        )

    def unbind(self) -> None:
        """Give the queue back; from then on its rule lets packets through (--queue-bypass).

        The kernel drops the packets still waiting for a verdict, a few at
        most; TCP sends them again.
        """
        self._configure(attribute(NFQA_CFG_CMD, CONFIG_COMMAND.pack(NFQNL_CFG_CMD_UNBIND, socket.AF_UNSPEC)))
        self._backlog.clear()

    def receive(self) -> Received:
        """The packets of one receive; raises TimeoutError when none came, OSError ENOBUFS on overflow."""
        if self._backlog:
            backlog, self._backlog = tuple(self._backlog), []

            return Received(backlog)

        packets: list[Packet] = []
        errors: list[str] = []

        try:
            found = messages(self._socket.recv(RECEIVE_BUFFER))
        except NetlinkError as error:
            return Received(errors=(str(error),))

        for kind, _sequence, body in found:
            try:
                if kind == PACKET_MESSAGE:
                    packets.append(parse_packet_message(body))
                elif kind == NLMSG_ERROR and (code := _error_code(body)):
                    errors.append(f"the kernel refused a verdict: {os.strerror(code)}")
            except NetlinkError as error:
                errors.append(str(error))

        return Received(tuple(packets), tuple(errors))

    def verdict(self, packet_id: int, verdict: int, mark: int) -> None:
        """Release a packet with a verdict and a new mark."""
        self._send(
            NFQNL_MSG_VERDICT,
            attribute(NFQA_VERDICT_HDR, VERDICT_HEADER.pack(verdict, packet_id)) + attribute(NFQA_MARK, U32.pack(mark)),
        )
