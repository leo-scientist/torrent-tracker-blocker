# torrent-tracker-blocker

Blocks BitTorrent trackers on a Linux host or gateway (for example a VPN server)
with iptables, over both IPv4 and IPv6.

It downloads public lists of working trackers, resolves them to IP addresses
and loads `DROP` rules for them into dedicated iptables and ip6tables chains. A systemd timer
keeps the list current. The command is called `tracker-blocker`.

Optional [additional measures](#additional-measures) also drop the BitTorrent
traffic that no tracker list covers, such as DHT and connections between
peers, and an optional [flow analysis](#flow-analysis) daemon looks for the
encrypted connections that no rule can see.

## Quick start

On the Linux host, as a user with `sudo` (Debian/Ubuntu also need the
`python3-venv` package):

```sh
git clone https://github.com/leo-scientist/torrent-tracker-blocker
cd torrent-tracker-blocker

# Install into /opt and put the command on everyone's PATH
sudo python3 -m venv /opt/torrent-tracker-blocker
sudo /opt/torrent-tracker-blocker/bin/pip install .
sudo ln -s /opt/torrent-tracker-blocker/bin/tracker-blocker /usr/local/bin/

# Block the trackers now
sudo tracker-blocker update

# Refresh the list daily and restore the rules after a reboot
sudo cp systemd/tracker-blocker-* /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now tracker-blocker-update.timer tracker-blocker-restore.service
```

Check that it works with `sudo tracker-blocker status`; undo everything with
`sudo tracker-blocker remove`.

This blocks every listed tracker and nothing else. Some trackers share
their address with unrelated sites, which then become unreachable as well:
see [Whitelist](#whitelist) for how to spare them. To block more than
trackers, see [Additional measures](#additional-measures).

## Limitations

Read these before relying on the tool:

- **Trackers only, unless you ask for more.** Clients can still find peers
  through DHT, PEX and trackers that are not on the lists. The
  [additional measures](#additional-measures) close part of that gap, but
  encrypted BitTorrent connections over TCP stay invisible to them. The
  [flow analysis](#flow-analysis) recognises most of those, and can drop
  them. All of this makes torrenting harder, not impossible.
- **The measures guess, and can guess wrong.** Everything beyond the
  tracker lists recognises BitTorrent by what its packets look like, and
  can hit other programs whose packets look alike: see
  [Risks](#risks) and roll them out [step by step](#recommended-rollout).
- **The flow analysis fails open.** While its daemon is not running or
  falls behind, connections go through uninspected. `status` reports a
  daemon that is not running.
- **Shared addresses are blocked too.** About one in seven of the listed
  trackers sits behind a content delivery network such as Cloudflare, on an
  address that a huge number of unrelated sites share. Blocking it cuts those
  sites off on the same port. Nothing is spared by default: put the address
  ranges of such providers on the [whitelist](#whitelist) if that matters to
  you.
- **Third-party lists.** The lists decide what gets blocked. See
  [Safety](#safety) for what they can and cannot do to the host.

## Requirements

- Python 3.11 - 3.14 (no third-party packages)
- Linux with `iptables` and `iptables-restore` 1.6.2+ and root privileges for
  everything except `parse`. Both the nft and the legacy backend work. The
  tracker rules need the `addrtype` match; `apply` and `status` also read
  the `mangle` table, even while the flow analysis is off.
- `ip6tables` for IPv6. If it is not installed, or the kernel has no IPv6
  support, only IPv4 trackers are blocked and `update` says so in a warning.
- For the [additional measures](#additional-measures), the `string`,
  `length`, `connlimit`, `conntrack`, `connbytes` and `comment` matches and
  the `REJECT` target of iptables.
- For the [flow analysis](#flow-analysis), the `NFQUEUE` and `CONNMARK`
  targets, the `connbytes`, `connmark`, `mark` and `comment` matches,
  `REJECT` in drop mode, and the kernel's NFQUEUE support
  (`nfnetlink_queue`), from Linux 3.8 on.

Stock distribution kernels have them all. If one is missing, `update` fails
and changes nothing.

On distributions that use nftables, `iptables` is the `iptables-nft` front
end: the rules are stored in nftables (`table ip filter` and
`table ip6 filter`) and work alongside a native nftables rule set or
firewalld. Reloading a rule set that starts with `flush ruleset` removes them;
run `tracker-blocker update` again afterwards.

Without `sudo` rights for a system-wide installation, `uv tool install .` or
`pipx install .` also work; `sudo` then needs the full path:
`sudo "$(command -v tracker-blocker)" update`.

## Commands

| Command | What it does |
|---|---|
| `update` | Downloads the lists, writes the rule file and loads it into iptables. |
| `status` | Shows the installed rules, how many packets they dropped and whether the flow analysis daemon runs. |
| `remove` | Deletes the chains and the jumps to them. |
| `parse` | Only downloads the lists and writes the rule file. Needs neither root nor iptables. |
| `apply` | Only loads an existing rule file into iptables. |
| `analyze` | Runs the [flow analysis](#flow-analysis) daemon in the foreground. Takes `--config FILE` like `update`. |

Every command accepts `-q`/`--quiet` to print errors only, and all but `parse`
and `analyze` accept `-c`/`--chain CHAIN` to use chains other than
`tracker-blocker-*`.

### update

```sh
sudo tracker-blocker update [-i SOURCE]... [-w [ADDRESSES ...]] [--allow-private]
                             [--merge] [-o OUTPUT] [-c CHAIN] [--config FILE]
                             [--signatures SCOPE] [--connection-limit SCOPE]
                             [--max-connections N] [--utp SCOPE]
                             [--tracker-names SCOPE]
```

| Option | Meaning |
|---|---|
| `-i`, `--input SOURCE` | List of tracker URLs: a local file or an `https://` URL. Repeatable. |
| `-w`, `--whitelist [ADDRESSES ...]` | Addresses that must never be blocked, see [Whitelist](#whitelist). Repeatable. |
| `--allow-private` | Accept private addresses from local files, see [Safety](#safety). |
| `-m`, `--merge` | Add the new rules to the existing rule file instead of replacing it. |
| `-o`, `--output OUTPUT` | Rule file to write (default `/var/lib/torrent-tracker-blocker/trackers.csv`), with the [names file](#names-file-format) `OUTPUT.names` next to it. |
| `--config FILE` | [Configuration file](#configuration) to read instead of the default one. |
| `--signatures`, `--connection-limit`, `--max-connections`, `--utp`, `--tracker-names` | See [Additional measures](#additional-measures). |

**Sources.** Without `-i` two public lists are used, both refreshed at least
daily:

- <https://raw.githubusercontent.com/ngosang/trackerslist/master/trackers_all.txt>
- <https://newtrackon.com/api/live>

A tracker list has one URL per line; `http`, `https` and `udp` URLs are
supported, and a missing port defaults to 80 (443 for `https`). Every IPv4
and IPv6 address of a host becomes a rule. Lines that cannot be parsed, hosts that do
not resolve and addresses that must not be blocked are skipped with a warning.
The host names of the `https` trackers also go into the
[names file](#names-file-format), for the `tracker_names` measure.
To add your own trackers, pass the public lists and your file together:
`-i https://... -i /etc/torrent-tracker-blocker/trackers.txt`.

**Replace or merge.** By default the rule file is replaced, so trackers that
moved or died are unblocked on the next run. With `--merge` the previous rules
and names are kept and the new ones added. Merging survives lists and DNS that fluctuate
between runs, but nothing is ever removed: stale addresses pile up and
eventually block whoever owns them next. Delete the file from time to time if
you use it.

**Failures.** If a list cannot be downloaded, the whitelist or the
configuration is invalid, or nothing can be blocked (for example because DNS
is down), the command fails and leaves the rule file, the names file and the
firewall as they were.

### status

```console
$ sudo tracker-blocker status
IPv4 tracker-blocker-input: 80 rules, 0 packets dropped
IPv4 tracker-blocker-output: 80 rules, 12 packets dropped
IPv4 tracker-blocker-forward: 80 rules, 340 packets dropped
IPv6 tracker-blocker-input: 32 rules, 0 packets dropped
IPv6 tracker-blocker-output: 32 rules, 0 packets dropped
IPv6 tracker-blocker-forward: 32 rules, 57 packets dropped
```

A chain with [additional measures](#additional-measures) also shows what each
of them dropped:

```
IPv4 tracker-blocker-forward: 80 rules, 340 packets dropped, 1200 more by signatures, 15 more by the connection limit, 30 more by uTP, 4 more by tracker names
```

With the [flow analysis](#flow-analysis), a line per IP version shows its
mode, how many packets its rules queued and how many connections the daemon
took for BitTorrent, and a last line the mode of each heuristic and what the
daemon itself counted since it started, from its [stats file](#privacy). The
flow analysis is in drop mode while at least one heuristic is, and in
observe mode while all of them only count. In drop mode the chains show what
the flow analysis dropped as well:

```
IPv4 tracker-blocker-forward: 80 rules, 340 packets dropped, 1200 more by signatures, 52 more by flow analysis
IPv4 flow analysis in drop mode: 9120 packets queued, 41 connections taken for BitTorrent
IPv6 flow analysis in drop mode: 1404 packets queued, 3 connections taken for BitTorrent
Flow analysis daemon: running; encrypted_handshakes drop, peer_behavior observe; 10524 packets judged, 44 connections taken for BitTorrent (12 by plaintext, 24 by handshake, 8 by peer behavior), 1 clients flagged now, 0 errors, 0 socket overflows
```

The connections taken for BitTorrent count everything the heuristics found,
dropped or only counted: here the 36 by plaintext and handshake were
dropped, the 8 by peer behavior only counted.

The exit code is 0 only if all chains are installed and receive traffic: three
for IPv4 and, where IPv6 is available, three for IPv6. Once the flow analysis
rules are installed, its daemon has to run as well, because the rules let
every connection through uninspected while it does not. The daemon writes
its stats file every 5 seconds; a file that is missing, older than 15
seconds or unreadable makes `status` report the daemon as not running (or
unknown) and fail.

### parse and apply

`update` is `parse` followed by `apply`. Run them separately to build the rule
file on another machine or to inspect it before it reaches the firewall:

```sh
tracker-blocker parse [-i SOURCE]... [-w [ADDRESSES ...]] [--allow-private] [--merge]
                      [-o trackers.csv] [--config FILE]
sudo tracker-blocker apply -i trackers.csv [--allow-private] [-c CHAIN] [--config FILE]
                           [--signatures SCOPE] [--connection-limit SCOPE]
                           [--max-connections N] [--utp SCOPE]
                           [--tracker-names SCOPE]
```

The whitelist belongs to `parse`: it decides what gets into the rule file. The
additional measures belong to `apply`: they are firewall rules of their own.
`parse` always writes the names file next to the rule file; `apply` reads it
only when `tracker_names` is on, and then fails, changing nothing, if it is
missing or invalid. Copy both files when you build them on another machine.

`apply` creates the chains `CHAIN-input`, `CHAIN-output` and `CHAIN-forward`
in both iptables and ip6tables, fills them with `DROP` rules for the trackers
and for the enabled measures, and jumps to them
from the top of `INPUT`, `OUTPUT` and `FORWARD`, so existing `ACCEPT` rules
cannot bypass the block list.

Running it again replaces the previous rules. Each IP version is changed in a
single `iptables-restore` transaction: an invalid rule file or an iptables
error leaves its firewall exactly as it was, and rules outside these chains
are never touched. IPv4 is applied first; if the IPv6 transaction then fails,
the command reports the error and IPv6 keeps its previous rules. The
[flow analysis](#flow-analysis) has chains in the `mangle` table as well,
which are committed on their own, just before the others.

## Configuration

Settings that the daily update and the restore at boot must share live in
`/etc/torrent-tracker-blocker/config.toml`, which `update`, `parse`,
`apply` and `analyze` read. The file is optional, and whatever it leaves out
keeps its default:

```toml
# Addresses that never get a blocking rule: here the ranges that Cloudflare
# publishes, a list of your own and a single server.
whitelist = [
    "https://www.cloudflare.com/ips-v4",
    "https://www.cloudflare.com/ips-v6",
    "/etc/torrent-tracker-blocker/whitelist.txt",
    "203.0.113.7",
]

[signatures]
scope = "forward"

[connection_limit]
scope = "forward"
max_connections = 200

[utp]
scope = "forward"

[tracker_names]
scope = "forward"

[flow_analysis]
scope = "forward"
encrypted_handshakes = "drop"
peer_behavior = "observe"
peer_threshold = 100
```

| Setting | Command line | Values | Default |
|---|---|---|---|
| `whitelist` | `-w`, `--whitelist` | Addresses, ranges, files and URLs, see [Whitelist](#whitelist). | Empty |
| `scope` in `[signatures]` | `--signatures` | `"off"`, `"forward"` or `"all"`, see [Additional measures](#additional-measures). | `"off"` |
| `scope` in `[connection_limit]` | `--connection-limit` | `"off"`, `"forward"` or `"all"`. | `"off"` |
| `max_connections` in `[connection_limit]` | `--max-connections` | A whole number from 1 to 4294967295. | None: it must be set once the limit is on. |
| `scope` in `[utp]` | `--utp` | `"off"`, `"forward"` or `"all"`. | `"off"` |
| `scope` in `[tracker_names]` | `--tracker-names` | `"off"`, `"forward"` or `"all"`. | `"off"` |
| `scope` in `[flow_analysis]` | None | `"off"`, `"forward"` or `"all"`, see [Flow analysis](#flow-analysis). | `"off"` |
| `encrypted_handshakes` in `[flow_analysis]` | None | Recognise the encrypted handshake: `"off"`; `"observe"`, count what it finds and drop nothing; or `"drop"`, count and drop. This or `peer_behavior` has to be on once the flow analysis is. | `"off"` |
| `peer_behavior` in `[flow_analysis]` | None | Take a client that talks to too many addresses at once for a BitTorrent client: `"off"`, `"observe"` or `"drop"`. | `"off"` |
| `peer_threshold` in `[flow_analysis]` | None | How many remote addresses a client may talk to within a minute: a whole number from 1 to 500. | None: it must be set once `peer_behavior` is on. |
| `queue` in `[flow_analysis]` | None | The NFQUEUE number, from 0 to 65535. | `6881` |
| `mark_mask` in `[flow_analysis]` | None | The mark bits that belong to the flow analysis: a number with at least 4 bits set, best written in hex. | `0x0f000000` |
| `log_flows` in `[flow_analysis]` | None | `true` or `false`: log the addresses of every connection the daemon decides on. | `false` |

To create the file and put it into effect:

```sh
sudo mkdir -p /etc/torrent-tracker-blocker
sudoedit /etc/torrent-tracker-blocker/config.toml
sudo tracker-blocker update
```

How the file is read:

- `--config FILE` reads another file instead of the default one.
- A command line option overrides the setting of the same name. The flow
  analysis has none: its rules and its daemon must agree on the queue and
  the mark bits, so both read them from the file, and an option given to
  `apply` alone would set them apart.
- `whitelist` has to stand above the first `[section]`. That is how TOML
  works: below a section header it would belong to that section, and is
  rejected there.
- The file has to be valid on its own. A connection limit that is enabled in
  it needs its `max_connections` there too, even if you pass the number on
  the command line. Likewise, `peer_behavior` needs its `peer_threshold`
  unless it is `"off"`.
- An unknown option or a value that cannot be used fails the command before
  anything is downloaded or changed. The restore at boot reads the same file,
  so run `update` after every edit to see that it is accepted. After an edit
  of `[flow_analysis]`, also restart the daemon.

### Whitelist

Addresses on the whitelist never get a blocking rule, whatever the tracker
lists say. An entry is one of:

- an IPv4 or IPv6 address, such as `203.0.113.7`;
- a CIDR range, such as `198.51.100.0/24` or `2001:db8::/32`;
- a list of them: a local file or an `https://` URL with one address or range
  per line, where `#` starts a comment. Give files by their full path: a
  relative one is looked up in the directory the command runs in, which under
  systemd is `/`.

The lists are read again on every `update`, so a provider that changes its
ranges is followed automatically. If one of them cannot be read, the update
fails and the previous rules stay.

The whitelist is empty by default: no provider is built in, and what to spare
is your decision. Two kinds of addresses are worth putting on it:

- **The ranges of content delivery networks.** They serve a huge number of
  unrelated sites from the same addresses, so a rule for a tracker behind one
  makes every site on that address and port unreachable. Many providers
  publish their ranges in the format above; Cloudflare, for example, at
  <https://www.cloudflare.com/ips-v4> and <https://www.cloudflare.com/ips-v6>.
  A provider that publishes them in another format needs a file of your own.
- **The servers the host depends on**, such as DNS resolvers, monitoring and
  your own services, so that no list can ever block them.

`-w`/`--whitelist` sets the whitelist from the command line. It replaces the
configured one, and without a value it whitelists nothing.

The whitelist is applied when the rule file is written, so `apply` loads a
rule file as it is. It only decides which addresses get a tracker rule: the
additional measures recognise BitTorrent by what a packet contains, not by
where it goes. That includes `tracker_names`: the names file is never
whitelisted, so a tracker behind a whitelisted provider can still be blocked
by its name, without cutting off the other sites on its address.

## Additional measures

Blocking the listed trackers only touches their addresses and ports. The
measures below also catch what the lists miss, but each of them can hit
legitimate traffic too, so they are off until you enable them: see
[Risks](#risks).

| Measure | What it drops | What it costs |
|---|---|---|
| `signatures` | Unencrypted BitTorrent packets, wherever they go: peer handshakes (TCP and uTP), DHT queries and responses, connection requests to UDP trackers and announces to HTTP trackers. | The start of every packet is searched, which takes CPU time on a busy gateway. Another program's packet that happens to begin with the same bytes is dropped as well. Encrypted peer connections and HTTPS trackers are not seen: `tracker_names` and the [flow analysis](#flow-analysis) cover those. |
| `connection_limit` | New connections of an address that already has more than `max_connections` open, counting every protocol together. | It slows torrents down instead of blocking them, and it slows down everything else that opens many connections at once: several devices behind one address, download managers, crawlers. |
| `utp` | Requests to open a uTP connection, the UDP transport that clients prefer between peers. Encrypted connections are caught too: the encryption starts inside the connection, after the request. | Another program's UDP packet that carries exactly 20 bytes starting with `41 00` is dropped as well. Clients do not give up: libtorrent, for one, falls back to TCP with encryption once uTP fails, so this pushes torrents onto TCP rather than stopping them. The `signatures` see the TCP connections that follow only when they are unencrypted; the [flow analysis](#flow-analysis) recognises the encrypted ones, and drops them with `encrypted_handshakes = "drop"`. |
| `tracker_names` | Connections to HTTPS trackers, recognised by the host name that the client sends in clear when it opens the connection (TLS SNI), on the port of the tracker's URL. They are reset rather than dropped, so that the client gives up at once. The names come from the [names file](#names-file-format), whatever addresses they resolve to. | Everything else on the tracker's host name and port is cut off as well, such as a website on `https://tracker.example.org/`. The first five packets the client sends in every connection to one of these ports, usually 443, are searched once per name, which takes CPU time on a busy gateway. Connections that do not show the name are not seen: those with Encrypted Client Hello (ECH), and HTTP/3, whose first message travels encrypted over QUIC. Nor is a name that is split between two TCP segments, which happens in about 3% of Chromium's connections. |

Each measure has a `scope`:

| Scope | Traffic it applies to |
|---|---|
| `off` | None; the default. |
| `forward` | Only what the host forwards for others, such as the clients of a VPN server. The host's own traffic is left alone. |
| `all` | Forwarded traffic and the host itself: signatures and uTP requests in the packets it sends and receives, the limit and the tracker names for the connections it opens. Connections that others open to the host are never limited, so a server running on it keeps its clients. |

Details worth knowing:

- The connection limit is per source address and only refuses new
  connections: the ones that are already established keep working.
- `max_connections` has no default, because the right number depends on what
  your clients do: a browser keeps a few dozen connections open, a torrent
  client hundreds. Enabling the limit without it is an error.
- Traffic between the host and its own addresses is exempt from every measure.
- The measures cover IPv4 and IPv6 alike.
- `tracker_names` only covers trackers whose URL starts with `https://`: the
  clients of `http` and `udp` trackers send no name, and those trackers are
  blocked by their addresses. It adds one rule per name to each of its
  chains; the public lists have about 20 such names.
- `status` shows what each measure dropped, which helps to see whether it
  earns its cost before and after you enable it. It recognises the rules of a
  measure by their comment, `tracker-blocker:signatures`,
  `tracker-blocker:connection_limit`, `tracker-blocker:utp` or
  `tracker-blocker:tracker_names`, which `iptables -S` shows as well.

On the command line: `--signatures SCOPE`, `--connection-limit SCOPE`,
`--max-connections N`, `--utp SCOPE` and `--tracker-names SCOPE`, accepted by
`update` and `apply`.

## Flow analysis

Encrypted BitTorrent connections (Message Stream Encryption, MSE) hide every
byte that the [signatures](#additional-measures) look for. What they cannot
hide is the shape of their handshake. The flow analysis is a daemon,
`tracker-blocker analyze`, to which the kernel hands the first packets of
each connection, and which recognises that shape.

It is off by default, and so are both of its heuristics. Each heuristic has
a mode of its own: `"observe"` counts the connections it takes for
BitTorrent and drops nothing, so that you can see what it would hit before
`"drop"` makes it drop them. A heuristic you trust can drop while you still
watch the other.

### How it works

- `apply` and `update` add rules that send the first 12 packets of each TCP
  and UDP connection, both directions together, to an NFQUEUE. SYN and
  SYN-ACK are left out: they carry no payload.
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
  while none is. TCP
  connections get a reset, so that both ends give up at once instead of
  resending until they time out.
- `peer_behavior` decides on the first payload, the encrypted handshake on
  the third, so the flag usually comes first. Only while
  `encrypted_handshakes` drops and `peer_behavior` observes does a flagged
  client's connection that begins like the handshake wait for it: the
  handshake drops it; if it turns out to be anything else, `peer_behavior`
  counts it.

The encrypted connections in the [captures](tests/data/README.md), between
libtorrent (qBittorrent), Transmission and aria2 in both directions, are
all recognised after their third payload.

### What it misses

Connections whose handshake falls outside the first 12 packets (heavy
retransmission), connections that were open before the rules were
installed, IPv6 packets with extension headers, and everything while the
daemon is not running. One handshake in a few thousand fails the
randomness test and is taken for clean. `peer_behavior` misses a client
that stays at or below `peer_threshold`, and the first connections of every
client, until it crosses it. It forgets a client 10 minutes after its last
counted connection, flag and all, and follows at most 1024 clients at once,
forgetting the least recently counted first.

### Fail-open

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

What it costs: each queued packet takes a round trip through the daemon, in
user space, on one core. Clean connections are usually decided on their
first payload, so most connections send it 2 to 4 packets, an encrypted
handshake 6 to 8 and an unknown UDP exchange up to 12; after that a
connection skips the daemon, however much it sends. The load grows with the
number of new connections per second, not with the bandwidth. Measured on
an Apple M3 Pro laptop, in a Linux virtual machine (OrbStack), with Python
3.14:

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
third to a half of them went through uninspected. A server CPU or another
Python version gives other numbers; take these as an order of magnitude.

### Privacy

Addresses stay in the daemon's memory, for as long as it needs to decide
on a connection, and with `peer_behavior` for as long as it counts a
client. It writes only counters, every 5 seconds and when it stops, to
`/run/torrent-tracker-blocker/flow-stats.json`:

```json
{
  "encrypted_handshakes": "drop",
  "peer_behavior": "observe",
  "packets": 18210,
  "flows_clean": 2093,
  "flows_bittorrent": 41,
  "flows_undecided": 7,
  "errors": 0,
  "overflows": 0,
  "bittorrent_by_plaintext": 12,
  "bittorrent_by_handshake": 21,
  "bittorrent_by_peer_behavior": 8,
  "clients_flagged": 1,
  "clients_flagged_now": 1
}
```

`encrypted_handshakes` and `peer_behavior` are the modes the daemon runs
with. `flows_undecided` counts the connections that sent payload but stopped
before a verdict, `errors` the packets that went through unjudged, and
`overflows` the times the daemon's socket overflowed, so that the kernel let
packets through unjudged. The socket has room for a full queue, whatever
`net.core.rmem_max` says, so overflows should be rare. The packets that the
kernel lets through because the queue itself is full are counted nowhere,
not even by the kernel: in the measurement above the daemon fell behind
without a single overflow. While the daemon has been
running since the rules were installed, the queued packets that `status`
shows minus the judged ones are what went through unjudged. The
`bittorrent_by_` counters split `flows_bittorrent` by what gave the
connection away; `clients_flagged` counts how often `peer_behavior` flagged
a client, `clients_flagged_now` the clients flagged at the last write. With
`log_flows = true`, the daemon also logs every connection it decides on,
with both addresses and ports and what gave it away, and every client it
flags, with its address, to the journal.

### Setting it up

1. Configure it in the [configuration file](#configuration); it has no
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
   [status](#status)). It takes them from the stats file and from the
   rules: the one tagged `tracker-blocker:flow_analysis:bittorrent` in the
   `mangle` chains counts the connections taken for BitTorrent.
5. Once the counters show no false positives (see
   [Recommended rollout](#recommended-rollout)), set
   `encrypted_handshakes = "drop"`, run `update` again and restart the
   daemon. The `filter` rules tagged `tracker-blocker:flow_analysis` drop
   those connections, and `status` shows how many packets they dropped.

`scope` works as for the measures: `forward` inspects only what the host
forwards, `all` the host's own connections as well. Traffic between the host
and its own addresses is never inspected.

The rules and the daemon have to agree on two settings:

- `queue`: the NFQUEUE number. The default, 6881, stays clear of the low
  numbers that Suricata, Snort and most examples use. If another program has
  the queue, the daemon fails to start with "Operation not permitted".
- `mark_mask`: the packet and connection mark bits that the analysis may
  use. It uses the lowest four bits of the mask: with the default
  `0x0f000000`, `0x01000000` marks a packet the daemon has seen,
  `0x02000000` a decided connection, `0x04000000` a BitTorrent connection
  and `0x08000000` one that a heuristic in drop mode found, which the
  `filter` rules drop. Other programs use marks too, such as kube-proxy, Calico,
  Tailscale and wg-quick: pick bits that none of them uses on the host.

## Risks

The tracker lists, each measure and each heuristic of the flow analysis can
hit other traffic than BitTorrent. Everything but the tracker lists is off
until you enable it:

| Measure or heuristic | Default | Risk | What else it hits |
|---|---|---|---|
| The tracker lists | On | Low | Unrelated sites on the address and port of a listed tracker, mostly behind content delivery networks: see [Whitelist](#whitelist). |
| `signatures` | Off | Low | Another program's packet that carries the bytes of a BitTorrent message near its start. For the DHT responses, none known. |
| `connection_limit` | Off | Medium | Everything that opens many connections from one address: several devices behind one address, download managers, crawlers. It slows them down rather than cutting them off. |
| `utp` | Off | Low | Another program's UDP packet of exactly 20 bytes that starts with `41 00`. |
| `tracker_names` | Off | Low | Everything else on a tracker's host name and port, such as a website on the tracker's host, and any HTTPS site that a hostile list names: see [Safety](#safety). |
| Flow analysis: known protocols and unencrypted BitTorrent | Off with the flow analysis; on whenever it is, and dropping while a heuristic drops | None known | Another program's packet that begins with the bytes of a BitTorrent message. |
| `encrypted_handshakes` | Off | Medium | Protocols that look random from their first byte and happen to fit the sizes: Shadowsocks, obfs4, VMess and some games and VPNs. The first packet of a Shadowsocks connection always fits; whether the connection is taken for BitTorrent depends on the answer: a server that answers with 96 to 608 bytes, to which the client sends at least 56 more, looks exactly like the handshake. |
| `peer_behavior` | Off | High | Everything else that talks to many addresses on high ports over its own protocol: WebRTC calls and conferences (media that goes peer to peer), peer-to-peer games, Steam Remote Play, VoIP, and other peer-to-peer programs. Several users behind one address, such as a NAT in front of the host, count as one client, and add up. Once a client is flagged, all of its connections of that kind fail for 10 minutes, not just its BitTorrent. |

A false positive of a heuristic in observe mode only makes the counts too
high. In drop mode it cuts the connection off, and for a flagged client
every new one like it.

### Recommended rollout

Enable one step at a time, and let each run for a while with your usual
traffic before the next:

1. The tracker lists alone, with the content delivery networks you care
   about and the servers the host depends on on the [whitelist](#whitelist).
2. `signatures`, `utp` and `tracker_names`, the measures with the lowest
   risk. `status` shows what each of them drops. Add `connection_limit`
   only if you need it, with a generous `max_connections`.
3. The flow analysis with `encrypted_handshakes = "observe"`, with its
   daemon running.
4. Read `status` for a few days: `by handshake` is what the heuristic would
   have dropped. Counts where nobody runs BitTorrent are false positives;
   `log_flows = true` shows which connections they are, for as long as you
   need it.
5. `encrypted_handshakes = "drop"`; run `update` and restart the daemon.
   Unencrypted BitTorrent is dropped from then on too.
6. Last, and only if you need it, `peer_behavior = "observe"` with a
   `peer_threshold`, while `encrypted_handshakes` keeps dropping.
   `by peer behavior` in `status` and `clients_flagged` in the
   [stats file](#privacy) say what it would have dropped and how often it
   flagged a client; raise `peer_threshold` until the false positives are
   gone, then set `peer_behavior = "drop"`.

## Automatic updates

The units in [`systemd/`](systemd) are installed in the quick start:

| Unit | Purpose |
|---|---|
| `tracker-blocker-update.timer` | Runs `tracker-blocker update --quiet` once a day. |
| `tracker-blocker-restore.service` | Loads the saved rule file (and the names file next to it) at boot, because iptables rules do not survive a reboot. |
| `tracker-blocker-analyze.service` | Runs the [flow analysis](#flow-analysis) daemon. Not enabled in the quick start: once the flow analysis is configured, `sudo systemctl enable --now tracker-blocker-analyze.service`, and restart it after every edit of `[flow_analysis]`. |

All three read the [configuration file](#configuration), so the whitelist,
the additional measures and the flow analysis are set there. For the other options, for example
a tracker list of your own, override the command with
`sudo systemctl edit tracker-blocker-update.service`:

```ini
[Service]
ExecStart=
ExecStart=/usr/local/bin/tracker-blocker update --quiet -i /etc/torrent-tracker-blocker/trackers.txt
```

Failed runs show up in `systemctl --failed` and
`journalctl -u tracker-blocker-update.service`; the daemon logs to
`journalctl -u tracker-blocker-analyze.service`.

Without systemd, use root's crontab instead:

```cron
0 4 * * * /usr/local/bin/tracker-blocker update --quiet
@reboot /usr/local/bin/tracker-blocker apply --quiet -i /var/lib/torrent-tracker-blocker/trackers.csv
```

## Safety

The block list comes from third parties, so it is treated as hostile input.

What a list can never do:

- **Block local networks.** Only public unicast addresses can become a rule.
  Loopback, private (10/8, 172.16/12, 192.168/16, fc00::/7), link-local,
  CGNAT, multicast and reserved ranges are rejected, however they are spelled
  (`localhost`, `127.1`, `2130706433`, `::ffff:127.0.0.1`, a host name
  resolving to them). `parse` skips such entries; `apply` refuses a rule file
  that contains one.
- **Smuggle an IPv4 address inside an IPv6 one.** IPv6 addresses that embed an
  IPv4 address (IPv4-mapped, NAT64, 6to4, Teredo) are rejected, and so is any
  IPv6 address with a zone identifier. The price: on an IPv6-only host that
  reaches IPv4 through NAT64, IPv4-only trackers are not blocked.
- **Cut the host off from itself.** The chains start with a rule that returns
  early for traffic between the host and its own addresses, public ones
  included. The kernel decides what is local, so this holds for addresses
  added later.
- **Be tampered with in transit.** Remote lists are only read over HTTPS, and
  a redirect to plain HTTP is rejected.
- **Leave the firewall half-configured.** See `apply`.

What a list can still do: block any *other* public address and port. A hostile
entry such as `udp://8.8.8.8:53` would block that DNS resolver for the host
and for forwarded clients. Put the addresses the host depends on (DNS
resolvers, monitoring, your own services) on the [whitelist](#whitelist), and
only add sources you trust. With `tracker_names` on, a list can also cut off
any HTTPS site by naming it, such as `https://www.example.com/announce`, and
the whitelist does not prevent that. Host names are checked before they get
anywhere near the firewall: only valid lowercase ASCII names with at least
two labels are written to the names file, never an IP address, and `apply`
refuses a names file with anything else in it.

**Whitelists.** A whitelist can only take addresses off the block list, never
add to it. The worst a downloaded one can do is to name so much that fewer
trackers are blocked; if it names everything, `update` fails and keeps the
previous rules. Like the tracker lists, remote whitelists are only read over
HTTPS.

**The flow analysis daemon** reads packets that anyone can send. It checks
every length and offset before it uses it, lets through what it cannot
parse, keeps a bounded number of connections in memory, and runs without
root, with `CAP_NET_ADMIN` only.

**The configuration file** is yours and is trusted as it is. Keep it writable
by root only: whoever can edit it can switch the blocking off.

**Blocking private addresses on purpose.** A tracker inside your own network,
such as an ISP's `retracker.local`, has a private address. To block it, list
it in a local file and pass `--allow-private` to `update` (or to both `parse`
and `apply`). The option admits the private and CGNAT ranges (10/8, 172.16/12,
192.168/16, 100.64/10, fc00::/7) from local files only: downloaded lists can never add
them, and loopback, link-local and the host's own addresses stay unblockable.

## Rule file format

A CSV without a header, one rule per line:

```
tcp,6969,46.4.109.148
udp,80,185.217.0.76
udp,6969,2a01:4f8:c17:8f74::2
```

| Column   | Value                          |
|----------|--------------------------------|
| protocol | `tcp` or `udp`                 |
| port     | tracker port, 1-65535          |
| ip       | public IPv4 or IPv6 address    |

`apply` rejects the whole file if any row is invalid.

### Names file format

Next to the rule file, under its name with `.names` added
(`trackers.csv.names`): the host name and port of each `https` tracker, one
per line, sorted:

```
tracker.example.org:443
tracker.example.net:8443
```

A host name is lowercase ASCII (an internationalised name in its `xn--`
form) with at least two labels and at most 125 characters, the longest name
the kernel's `string` match can take. `parse` skips the names that do not
qualify with a warning; `apply` rejects the whole file if any line is
invalid. The file is only read when `tracker_names` is on.

## Development

```sh
uv sync                        # create .venv with the dev tools
uv run pytest                  # unit tests
uv run ruff check              # lint
uv run ruff format             # format
uv run mypy                    # type check (strict)
./scripts/integration-test.sh  # test against real iptables and ip6tables inside Docker
```

The integration tests rewrite the firewall of the machine they run on, so they
are skipped unless `TRACKER_BLOCKER_INTEGRATION=1` is set; the script sets it
inside a throwaway container.

```
src/torrent_tracker_blocker/
├── cli.py        command line interface
├── blocklist.py  build the rule file and load it into the firewall
├── config.py     the configuration file: whitelist and measures
├── measures.py   optional measures and their scopes
├── sources.py    read lists from files and https:// URLs
├── parser.py     tracker URLs -> rules (DNS resolution)
├── names.py      host names of HTTPS trackers and the names file
├── rules.py      rule model, validation and CSV I/O
├── firewall.py   iptables-restore scripts and chain status
└── flow/         the flow analysis
    ├── settings.py  its settings and mark bits
    ├── netlink.py   NFQUEUE client over raw netlink
    ├── classify.py  packet parsing and the verdict on a flow
    ├── peers.py     the peer_behavior heuristic
    ├── state.py     the bounded table of flows
    └── daemon.py    the loop, signals and the stats file
systemd/          units for daily updates, restoring rules at boot and the flow analysis
```

## License

[MIT](LICENSE)
