# Risks

What else than BitTorrent each part can hit, and the order in which to
enable them.

The tracker lists, each [measure](measures.md) and each heuristic of the
[flow analysis](flow-analysis.md) can hit other traffic than BitTorrent.
Everything but the tracker lists is off until you enable it:

| Measure or heuristic | Default | Risk | What else it hits |
| --- | --- | --- | --- |
| The tracker lists | On | Low | Unrelated sites on the address and port of a listed tracker, mostly behind content delivery networks: see [Whitelist](configuration.md#whitelist). |
| `signatures` | Off | Low | Another program's packet that carries the bytes of a BitTorrent message near its start. For the DHT responses, none known. |
| `connection_limit` | Off | Medium | Everything that opens many connections from one address: several devices behind one address, download managers, crawlers. It slows them down rather than cutting them off. |
| `utp` | Off | Low | Another program's UDP packet of exactly 20 bytes that starts with `41 00`. |
| `tracker_names` | Off | Low | Everything else on a tracker's host name and port, such as a website on the tracker's host, and any HTTPS site that a hostile list names: see [security.md](security.md#what-a-list-can-still-do). |
| Flow analysis: known protocols and unencrypted BitTorrent | Off with the flow analysis; on whenever it is, and dropping while a heuristic drops | None known | Another program's packet that begins with the bytes of a BitTorrent message. |
| `encrypted_handshakes` | Off | Medium | Protocols that look random from their first byte and happen to fit the sizes: Shadowsocks, obfs4, VMess and some games and VPNs. The first packet of a Shadowsocks connection always fits; whether the connection is taken for BitTorrent depends on the answer: a server that answers with 96 to 608 bytes, to which the client sends at least 56 more, looks exactly like the handshake. |
| `peer_behavior` | Off | High | Everything else that talks to many addresses on high ports over its own protocol: WebRTC calls and conferences (media that goes peer to peer), peer-to-peer games, Steam Remote Play, VoIP, and other peer-to-peer programs. Several users behind one address, such as a NAT in front of the host, count as one client, and add up. Once a client is flagged, all of its connections of that kind fail for 10 minutes, not just its BitTorrent. |

A false positive of a heuristic in observe mode only makes the counts too
high. In drop mode it cuts the connection off, and for a flagged client
every new one like it.

## Recommended rollout

Enable one step at a time, and let each run for a while with your usual
traffic before the next:

1. The tracker lists alone, with the content delivery networks you care
   about and the servers the host depends on on the
   [whitelist](configuration.md#whitelist).
2. `signatures`, `utp` and `tracker_names`, the measures with the lowest
   risk. `status` shows what each of them drops. Add `connection_limit`
   only if you need it, with a generous `max_connections`.
3. The flow analysis with `encrypted_handshakes = "observe"`, with its
   daemon running ([setting it up](flow-analysis.md#setting-it-up)).
4. Read `status` for a few days: `by handshake` is what the heuristic would
   have dropped. Counts where nobody runs BitTorrent are false positives;
   `log_flows = true` shows which connections they are, for as long as you
   need it.
5. `encrypted_handshakes = "drop"`; run `update` and restart the daemon.
   Unencrypted BitTorrent is dropped from then on too.
6. Last, and only if you need it, `peer_behavior = "observe"` with a
   `peer_threshold`, while `encrypted_handshakes` keeps dropping.
   `by peer behavior` in `status` and `clients_flagged` in the
   [stats file](file-formats.md#stats-file) say what it would have dropped
   and how often it flagged a client; raise `peer_threshold` until the false
   positives are gone, then set `peer_behavior = "drop"`.
