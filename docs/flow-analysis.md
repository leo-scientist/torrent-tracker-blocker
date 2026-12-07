# Flow analysis

The daemon that recognises encrypted BitTorrent by the shape of its
connections. Code: `src/torrent_tracker_blocker/flow/` and the flow analysis
rules in `firewall.py`.

Encrypted BitTorrent connections (Message Stream Encryption, MSE) hide every
byte that the [signatures](measures.md) look for. What they cannot hide is
the shape of their handshake. The flow analysis is a daemon,
`tracker-blocker analyze`, to which the kernel hands the first packets of
each connection, and which recognises that shape.

It is off by default, and so are both of its heuristics. Each heuristic has
a mode of its own: `"observe"` counts the connections it takes for
BitTorrent and drops nothing, so that you can see what it would hit before
`"drop"` makes it drop them. A heuristic you trust can drop while you still
watch the other. What each heuristic can hit besides BitTorrent is in
[risks.md](risks.md).

## How it works

- `apply` and `update` add rules that send the first 12 packets of each TCP
  and UDP connection, both directions together, to an NFQUEUE. SYN and
  SYN-ACK are left out: they carry no payload. The kernel hands the daemon
  the first 728 bytes of each packet, enough for the headers and the largest
  payload of the handshake.
- The daemon judges each packet and sends it back. Whichever heuristics are
  on, it recognises at once:
  - other protocols, which make the connection clean: TLS, HTTP, SSH, QUIC,
    WireGuard, DNS, STUN, DTLS and OpenVPN;
  - unencrypted BitTorrent: peer handshakes, announces to HTTP trackers,
    DHT messages, connection requests to UDP trackers and uTP connection
    requests. uTP runs MSE inside the connection, after the request, so
    that request gives encrypted uTP connections away too.
- With `encrypted_handshakes`, it takes a TCP connection for BitTorrent when
  its first payloads look like the MSE handshake: 96 to 608 bytes of random
  data from the side that sent first, then 96 to 608 bytes of random data
  from the other side, then at least 56 bytes of random data from the first
  side again, strictly in that order. Data looks random when it has about
  as many distinct byte values as random bytes of that length would have;
  text and protocol headers have far fewer. Anything else makes the
  connection clean. Without `encrypted_handshakes`, a TCP connection is
  decided on its first payload.
- With `peer_behavior`, it counts for each client address the distinct
  remote addresses it opened connections to within the last 60 seconds, on
  remote ports from 1024 up, over a protocol that is not one of the known
  ones above. The client is the side that sent the first packet the daemon
  sees: for TCP the acknowledgement that completes the handshake, for UDP
  the first datagram. Once a client has talked to more than
  `peer_threshold` addresses, it is flagged for 10 minutes, renewed for as
  long as it stays above. Every new connection of a flagged client to a
  remote port from 1024 up is then taken for BitTorrent on its first
  payload, unless that payload is a known protocol, starting with the
  connection that crossed the threshold.
- Once a connection is decided, its verdict goes into the connection mark
  and the rest of the connection skips the daemon. UDP is judged datagram by
  datagram until one decides, because clients send uTP, DHT and tracker
  packets over one socket.
- The `filter` rules drop every packet of a BitTorrent connection that a
  heuristic in drop mode found, starting with the one that decided it; what
  a heuristic in observe mode found is only counted. Unencrypted BitTorrent
  has no heuristic, and no mode, of its own: the surest find of all, it is
  dropped as soon as one of the heuristics is in drop mode, and only counted
  while none is. TCP connections get a reset, so that both ends give up at
  once instead of resending until they time out.
- `peer_behavior` decides on the first payload, the encrypted handshake on
  the third, so the flag usually comes first. Only while
  `encrypted_handshakes` drops and `peer_behavior` observes does a flagged
  client's connection that begins like the handshake wait for it: the
  handshake drops it; if it turns out to be anything else, `peer_behavior`
  counts it.

The encrypted connections in the [captures](../tests/data/README.md),
between libtorrent (qBittorrent), Transmission and aria2 in both directions,
are all recognised after their third payload.

## What it misses

Connections whose handshake falls outside the first 12 packets (heavy
retransmission), connections that were open before the rules were
installed, IPv6 packets with extension headers, and everything while the
daemon is not running. One handshake in a few thousand fails the randomness
test and is taken for clean. `peer_behavior` misses a client that stays at
or below `peer_threshold`, and the first connections of every client, until
it crosses it. It forgets a client 10 minutes after its last counted
connection, flag and all, and follows at most 1024 clients at once,
forgetting the least recently counted first.

The daemon follows at most 65,536 connections at once and forgets one after
60 seconds without a packet; a connection that is forgotten before its
verdict is judged afresh from its next packet.

## Fail-open

The analysis must never take the network down:

- While no daemon runs, the queue rules let packets through
  (`--queue-bypass`).
- When the daemon falls behind and its queue fills up, or the kernel cannot
  hand a packet over, the kernel lets the packet through.
- A packet that the daemon cannot parse or judge goes through, and is
  counted as an error.
- The daemon only ever sends a packet back to go through the table again,
  with a mark bit that tells the rules it has been seen. It never accepts
  one outright, which would skip the rest of the table, and never drops one
  itself: the `filter` rules drop what the connection mark says is
  BitTorrent to drop.

The rules are in the `mangle` table, in chains of the same names as the
others (`tracker-blocker-forward`, ...). The kernel lets a packet that it
cannot queue through as if the rule had accepted it, which skips the rest of
the table: in `filter` that would be the firewall's own rules after ours. In
`mangle` the packet only skips the `mangle` rules after ours, and only while
no daemon runs or its queue is full; SYN and SYN-ACK, which MSS clamping
needs, are never queued.

`status` fails while the queue rules are installed and the daemon does not
run ([commands.md](commands.md#exit-code-of-status)), so that monitoring
notices the gap.

## What it costs

Each queued packet takes a round trip through the daemon, in user space, on
one core. Clean connections are usually decided on their first payload, so
most connections send it 2 to 4 packets, an encrypted handshake 6 to 8 and
an unknown UDP exchange up to 12; after that a connection skips the daemon,
however much it sends. The load grows with the number of new connections per
second, not with the bandwidth. Measured on an Apple M3 Pro laptop, in a
Linux virtual machine (OrbStack), with Python 3.14:

- The daemon keeps up with about 100,000 queued packets per second, or
  80,000 with `peer_behavior` when every connection is counted: at 2 to 4
  packets per connection, about 20,000 to 50,000 new connections per
  second.
- While it keeps up, it adds about 35 to 50 µs to each queued packet.
- The analysis alone, without the kernel round trip, handles about
  280,000 to 300,000 packets per second.

A burst above that waits in the queue, which holds up to 8,192 packets
(the kernel's default is 1,024), about a tenth of a second of the daemon's
work. Under a load that stays above it, the queue fills up and the kernel
lets the rest through unjudged: at 160,000 new connections per second, a
third to a half of them went through uninspected. The packets that the
kernel lets through because the queue is full are counted nowhere, not even
by the kernel: in that measurement the daemon fell behind without a single
socket overflow. While the daemon has been running since the rules were
installed, the queued packets that `status` shows minus the judged ones are
what went through unjudged. A server CPU or another Python version gives
other numbers; take these as an order of magnitude.

## Privacy

Addresses stay in the daemon's memory, for as long as it needs to decide on
a connection, and with `peer_behavior` for as long as it counts a client. It
writes only the modes and counters, every 5 seconds and when it stops, to
`/run/torrent-tracker-blocker/flow-stats.json`
([format](file-formats.md#stats-file)).

With `log_flows = true`, the daemon also logs every connection it decides
on, with both addresses and ports and what gave it away, and every client it
flags, with its address, to the journal.

## Setting it up

1. Configure it in the [configuration file](configuration.md); it has no
   command line options:

   ```toml
   [flow_analysis]
   scope = "forward"
   encrypted_handshakes = "observe"
   ```

2. Install the rules with `sudo tracker-blocker update` (or `apply`), as for
   the measures.
3. Start the daemon: `sudo systemctl enable --now
   tracker-blocker-analyze.service`, or `sudo tracker-blocker analyze` in a
   terminal. It runs as an unprivileged user with only `CAP_NET_ADMIN`, so
   the configuration file has to be readable by everyone, which is the
   default. It exits at once, successfully, while the flow analysis is off.
4. Read the counters with `sudo tracker-blocker status` (see
   [commands.md](commands.md#status)). It takes them from the stats file and
   from the rules: the one tagged `tracker-blocker:flow_analysis:bittorrent`
   in the `mangle` chains counts the connections taken for BitTorrent.
5. Once the counters show no false positives (see
   [the recommended rollout](risks.md#recommended-rollout)), set
   `encrypted_handshakes = "drop"`, run `update` again and restart the
   daemon. The `filter` rules tagged `tracker-blocker:flow_analysis` drop
   those connections, and `status` shows how many packets they dropped.

`scope` works as for the [measures](measures.md#scopes): `forward` inspects
only what the host forwards, `all` the host's own connections as well.
Traffic between the host and its own addresses is never inspected.

## Queue and mark bits

The rules and the daemon have to agree on two settings:

- `queue`: the NFQUEUE number. The default, 6881, stays clear of the low
  numbers that Suricata, Snort and most examples use. If another program has
  the queue, the daemon fails to start with "Operation not permitted"
  (`NFQUEUE 6881: Operation not permitted: another program has the queue,
  or this one lacks CAP_NET_ADMIN`).
- `mark_mask`: the packet and connection mark bits that the analysis may
  use. It uses the lowest four bits of the mask: with the default
  `0x0f000000`, `0x01000000` marks a packet the daemon has seen,
  `0x02000000` a decided connection, `0x04000000` a BitTorrent connection
  and `0x08000000` one that a heuristic in drop mode found, which the
  `filter` rules drop. The daemon changes only these bits and keeps the
  rest of a packet's mark. Other programs use marks too, such as
  kube-proxy, Calico, Tailscale and wg-quick: pick bits that none of them
  uses on the host.
