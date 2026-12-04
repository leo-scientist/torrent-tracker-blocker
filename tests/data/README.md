# Packet fixtures

Payloads of real packets, for testing what the firewall rules and the flow
analysis match and what they leave alone. They were captured by
`scripts/capture-fixtures.sh`, which runs every program in throwaway containers
on an internal docker network: tracker, seeders, downloaders and DHT nodes only
talk to each other, never to a public swarm. Run it again to refresh the files
(about five minutes; the payloads differ in every run, the facts below do not).

Addresses in the payloads are the capture network's: `10.77.0.0/24` and the
documentation prefix `2001:db8:77::/64`. The tracker is `10.77.0.2:6969`; the
TLS, QUIC and DNS fixtures ask for `tracker.example.org`.

## Formats

- `*.bin`: the UDP or TCP payload of one packet, without IP or transport
  headers.
- `*.flow`: the start of a TCP connection, one payload per line: `>` and the
  payload in hex for the side that opened the connection, `<` for the other
  side. MSE and plaintext BitTorrent flows keep the first four payloads.

## Programs

| Program | Version | Used for |
|---|---|---|
| qBittorrent (libtorrent) | 5.1.0 (libtorrent-rasterbar 2.0.11) | BitTorrent, as "libtorrent" in file names |
| Transmission (bundled libutp) | 4.1.0-beta.2 | BitTorrent |
| aria2 | 1.37.0 (no uTP support) | BitTorrent over TCP |
| curl with OpenSSL | 8.14.1, OpenSSL 3.5.10 | TLS 1.3 and QUIC |
| Chromium | 156 | TLS 1.3 |
| OpenSSH, WireGuard, coturn, BIND dig, shadowsocks-libev | Debian 13 | other protocols |

## Fixtures

BitTorrent, which must be caught:

| File | What it is |
|---|---|
| `dht-query-{libtorrent,transmission,aria2}.bin` | DHT queries (`get_peers`, `ping`) |
| `dht-response-{libtorrent,transmission,aria2}.bin` | DHT responses over IPv4 |
| `dht-response-libtorrent-ipv6.bin` | DHT response over IPv6 (`ip` key of 18 bytes) |
| `utp-syn-{libtorrent,transmission}.bin` | uTP connection request (ST_SYN), 20 bytes |
| `udp-tracker-connect.bin` | UDP tracker connect request (BEP 15), 16 bytes |
| `http-tracker-announce-{libtorrent,transmission,aria2}.bin` | HTTP tracker announce, `GET /announce?info_hash=...` |
| `mse-libtorrent-to-transmission.flow` and the other `mse-*-to-*.flow` | Encrypted (MSE, encryption required) handshake between two clients |
| `plain-aria2-to-libtorrent.flow` | Unencrypted peer handshake, extension handshake and bitfield |

Other protocols, which must not be caught:

| File | What it is |
|---|---|
| `tls-clienthello-curl.flow` | TLS 1.3 ClientHello with an X25519MLKEM768 key share: 1579 bytes in two segments (1448 + 131), server name in the first |
| `tls-clienthello-chromium-sni-first.flow` | Chromium ClientHello (two segments) with the server name in the first segment |
| `tls-clienthello-chromium-sni-second.flow` | Chromium ClientHello (two segments) with the server name in the second segment |
| `quic-initial-curl.bin` | QUIC v1 Initial packet, 1200 bytes |
| `wireguard-handshake-initiation.bin` | WireGuard handshake initiation, 148 bytes, starts `01 00 00 00` |
| `ssh-client-banner.bin` | SSH client identification string |
| `stun-binding-request.bin` | STUN binding request without attributes, 20 bytes |
| `dns-query.bin` | DNS query with EDNS and a cookie |
| `shadowsocks-first-packet.bin` | First packet of a Shadowsocks AEAD (chacha20-ietf-poly1305) connection: salt and ciphertext, indistinguishable from random |

## What the captures show

Offsets count from the start of the UDP or TCP payload.

**DHT.** Every query from all three clients starts with `d1:ad2:id20:`.
Responses differ: Transmission and aria2 start with `d1:rd2:id20:`, but
libtorrent puts the BEP 42 `ip` key first (bencoded keys are sorted, and `ip`
comes before `r`), so `1:rd2:id20:` starts at offset 13 over IPv4
(`d2:ip6:` and 6 bytes) and at offset 26 over IPv6 (`d2:ip18:` and 18 bytes).
`1:rd2:id20:` at offset 0 to 26 therefore covers all of them. The kernel's
`--to` of the `string` match counts from the start of the IP header and the
whole pattern must end before it: the IPv6 libtorrent response needs
`--to 85` (40 + 8 + 26 + 11), more than the 64 the DHT query rule uses.

**uTP.** Both libtorrent and libutp send a SYN of exactly 20 bytes with no
extension: byte 0 is `0x41` (type 4, version 1), byte 1 (extension) is `0x00`,
timestamp difference (bytes 8-11) and ack number (bytes 18-19) are zero.
libtorrent advertises a window (bytes 12-15) of 0, libutp of `0x00040000`.
uTP shares its UDP port with the DHT and the UDP tracker client in both
clients. A uTP SYN is sent even by clients with encryption required: MSE runs
inside the uTP stream, the uTP header stays plaintext.

**UDP and HTTP trackers.** The connect request is
`00 00 04 17 27 10 19 80 00 00 00 00` and a 4-byte transaction id. All three
clients put `info_hash=` first in the announce URL, at offset 14.

**MSE.** Payload sizes of the first packets of encrypted connections, over 79
connections in six capture runs:

| Packet | Sent by | Observed | Allowed by MSE |
|---|---|---|---|
| 1 (Ya, PadA) | opener | 99-605 | 96-608 |
| 2 (Yb, PadB) | other side | 98-587 | 96-608 |
| 3 | opener | Transmission always 124; libtorrent 93-280; aria2 91-550 | at least 56 |
| 4 | other side | Transmission always 14; libtorrent 93-525; aria2 104-509 | at least 14 |

Transmission sends the BitTorrent handshake inside packet 3 (56 + 68 bytes,
no padding); libtorrent and aria2 pad packet 3 and send the encrypted
handshake as a separate 68-byte packet. Packets are not always separate:
when libtorrent opens a connection to Transmission, Transmission's packet 4
arrives together with its handshake (247 bytes). Each side waits for the
other's packet before sending its next one, so packets 1 and 2 are always
separate and are the reliable ones. The first Shadowsocks packet (186 bytes,
random) falls into the same size range as MSE packet 1.

**TLS server name.** A ClientHello with an X25519MLKEM768 key share (about
1.2 KB) spans two TCP segments at the usual MSS of 1448. curl/OpenSSL sends
the server name as its second extension, early in the first segment.
Chromium shuffles its extensions: over 98 ClientHellos the length-prefixed
server name was in the first segment 57 times, in the second 38 times and
split between the two 3 times. A rule that only inspects the first data
segment misses about 40% of Chromium's connections; one that inspects each
of the first data segments misses the split ones (about 3%).
