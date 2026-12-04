"""A minimal BitTorrent tracker (HTTP and UDP on the same port) for scripts/capture-fixtures.sh.

It only knows the peers that announced to it, so the capture swarm stays local.

Usage: python3 capture_tracker.py ADDRESS PORT
"""

import os
import socket
import struct
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote_to_bytes

# Short, so that peers that start later are found quickly.
INTERVAL = 10
UDP_CONNECT = 0
UDP_ANNOUNCE = 1
UDP_PROTOCOL_ID = 0x41727101980
UDP_HEADER_SIZE = 16
UDP_ANNOUNCE_SIZE = 98

swarms: dict[bytes, set[tuple[str, int]]] = {}
lock = threading.Lock()


def announce(info_hash: bytes, peer: tuple[str, int]) -> bytes:
    """Remember the peer and return the other peers in compact form."""
    with lock:
        peers = swarms.setdefault(info_hash, set())
        others = [other for other in peers if other != peer]
        peers.add(peer)

    return b"".join(socket.inet_aton(ip) + struct.pack("!H", port) for ip, port in others)


class HttpTracker(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802 - name required by BaseHTTPRequestHandler
        query = self.path.partition("?")[2]
        params = dict(pair.split("=", 1) for pair in query.split("&") if "=" in pair)
        peers = announce(unquote_to_bytes(params["info_hash"]), (self.client_address[0], int(params["port"])))
        body = b"d8:intervali%de5:peers%d:%se" % (INTERVAL, len(peers), peers)
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def serve_udp(address: str, port: int) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((address, port))

    while True:
        data, peer = sock.recvfrom(2048)

        if len(data) < UDP_HEADER_SIZE:
            continue

        connection_id, action, transaction_id = struct.unpack_from("!QII", data)

        if action == UDP_CONNECT and connection_id == UDP_PROTOCOL_ID:
            sock.sendto(struct.pack("!II", UDP_CONNECT, transaction_id) + os.urandom(8), peer)
        elif action == UDP_ANNOUNCE and len(data) >= UDP_ANNOUNCE_SIZE:
            info_hash = data[16:36]
            peer_port = struct.unpack_from("!H", data, 96)[0]
            peers = announce(info_hash, (peer[0], peer_port))
            sock.sendto(struct.pack("!IIIII", UDP_ANNOUNCE, transaction_id, INTERVAL, 0, 0) + peers, peer)


def main() -> None:
    address, port = sys.argv[1], int(sys.argv[2])
    threading.Thread(target=serve_udp, args=(address, port), daemon=True).start()
    ThreadingHTTPServer((address, port), HttpTracker).serve_forever()


if __name__ == "__main__":
    main()
