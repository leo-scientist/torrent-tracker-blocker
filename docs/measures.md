# Additional measures

What each optional measure drops, what it costs, and where it applies.
Code: `measures.py` and the measure rules in `firewall.py`, in
`src/torrent_tracker_blocker/`; the names of HTTPS trackers in `names.py`.

Blocking the listed trackers only touches their addresses and ports. The
measures below also catch what the lists miss, but each of them can hit
legitimate traffic too, so they are off until you enable them: see
[risks.md](risks.md).

## The measures

| Measure | What it drops | What it costs |
| --- | --- | --- |
| `signatures` | Unencrypted BitTorrent packets, wherever they go: peer handshakes (TCP and uTP), DHT queries and responses, connection requests to UDP trackers and announces to HTTP trackers. | The start of every packet is searched, which takes CPU time on a busy gateway. Another program's packet that happens to begin with the same bytes is dropped as well. Encrypted peer connections and HTTPS trackers are not seen: `tracker_names` and the [flow analysis](flow-analysis.md) cover those. |
| `connection_limit` | New connections of an address that already has more than `max_connections` open, counting every protocol together. | It slows torrents down instead of blocking them, and it slows down everything else that opens many connections at once: several devices behind one address, download managers, crawlers. |
| `utp` | Requests to open a uTP connection, the UDP transport that clients prefer between peers. Encrypted connections are caught too: the encryption starts inside the connection, after the request. | Another program's UDP packet that carries exactly 20 bytes starting with `41 00` is dropped as well. Clients do not give up: libtorrent, for one, falls back to TCP with encryption once uTP fails, so this pushes torrents onto TCP rather than stopping them. The `signatures` see the TCP connections that follow only when they are unencrypted; the [flow analysis](flow-analysis.md) recognises the encrypted ones, and drops them with `encrypted_handshakes = "drop"`. |
| `tracker_names` | Connections to HTTPS trackers, recognised by the host name that the client sends in clear when it opens the connection (TLS SNI), on the port of the tracker's URL. They are reset rather than dropped, so that the client gives up at once. The names come from the [names file](file-formats.md#names-file), whatever addresses they resolve to. | Everything else on the tracker's host name and port is cut off as well, such as a website on `https://tracker.example.org/`. The first five packets the client sends in every connection to one of these ports, usually 443, are searched once per name, which takes CPU time on a busy gateway. Connections that do not show the name are not seen: those with Encrypted Client Hello (ECH), and HTTP/3, whose first message travels encrypted over QUIC. Nor is a name that is split between two TCP segments, which happens in about 3% of Chromium's connections. |

The rules were checked against packets captured from real clients; what
those captures show about the bytes the rules look for is in
[tests/data/README.md](../tests/data/README.md).

## Scopes

Each measure has a `scope`:

| Scope | Traffic it applies to |
| --- | --- |
| `off` | None; the default. |
| `forward` | Only what the host forwards for others, such as the clients of a VPN server. The host's own traffic is left alone. |
| `all` | Forwarded traffic and the host itself: signatures and uTP requests in the packets it sends and receives, the limit and the tracker names for the connections it opens. Connections that others open to the host are never limited, so a server running on it keeps its clients. |

## Details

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
  chains; the public lists have about 20 such names. With it on, `apply`
  needs the names file next to the rule file, see
  [commands.md](commands.md#parse-and-apply).

## Telling the measures apart

`status` shows what each measure dropped
([commands.md](commands.md#status)), which helps to see whether it earns its
cost before and after you enable it. It recognises the rules of a measure by
their comment, `tracker-blocker:signatures`,
`tracker-blocker:connection_limit`, `tracker-blocker:utp` or
`tracker-blocker:tracker_names`, which `iptables -S` shows as well. Tracker
rules carry no comment.

## On the command line

`--signatures SCOPE`, `--connection-limit SCOPE`, `--max-connections N`,
`--utp SCOPE` and `--tracker-names SCOPE`, accepted by `update` and `apply`.
Each overrides the setting of the same name in the
[configuration file](configuration.md).
