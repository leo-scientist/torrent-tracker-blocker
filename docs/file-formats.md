# File formats

The files the tool writes and reads besides the
[configuration file](configuration.md). Code: `rules.py`, `names.py` and
`flow/daemon.py` in `src/torrent_tracker_blocker/`.

| File | Written by | Read by |
| --- | --- | --- |
| [Rule file](#rule-file), `/var/lib/torrent-tracker-blocker/trackers.csv` for `update` | `parse`, `update` | `apply`, `update --merge`, `parse --merge` |
| [Names file](#names-file), the rule file's name with `.names` added | `parse`, `update` | `apply` and `update` while `tracker_names` is on; `--merge` |
| [Stats file](#stats-file), `/run/torrent-tracker-blocker/flow-stats.json` | `analyze` | `status` |

Each of them is written in one step: a new file is written next to the old
one and renamed over it, so a failed or interrupted write leaves the old one
in place.

## Rule file

A CSV without a header, one rule per line:

```
tcp,6969,46.4.109.148
udp,80,185.217.0.76
udp,6969,2a01:4f8:c17:8f74::2
```

| Column | Value |
| --- | --- |
| protocol | `tcp` or `udp` |
| port | tracker port, 1-65535 |
| ip | public IPv4 or IPv6 address |

`apply` rejects the whole file if any row is invalid, and a file with an
address that must not be blocked ([security.md](security.md#what-a-list-can-never-do))
unless `--allow-private` admits it. Empty lines are skipped, and a rule
that appears twice is loaded once.

## Names file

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
invalid. The file is only read when `tracker_names` is on. It may be empty:
`apply` then warns that `tracker_names` blocks nothing.

## Stats file

The flow analysis daemon writes its modes and counters, and nothing else, to
`/run/torrent-tracker-blocker/flow-stats.json` when it starts, every 5
seconds and when it stops:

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

| Key | Meaning |
| --- | --- |
| `encrypted_handshakes`, `peer_behavior` | The modes the daemon runs with. |
| `packets` | Packets judged since the daemon started. |
| `flows_clean` | Connections decided to be something else than BitTorrent. |
| `flows_bittorrent` | Connections taken for BitTorrent, dropped or only counted. |
| `flows_undecided` | Connections that sent payload but stopped before a verdict. |
| `errors` | Packets that went through unjudged because they could not be judged, and messages from the kernel that went wrong. |
| `overflows` | The times the daemon's socket overflowed, so that the kernel let packets through unjudged. The socket has room for a full queue, whatever `net.core.rmem_max` says, so overflows should be rare. Packets let through because the queue itself is full are not counted here, nor anywhere else ([flow-analysis.md](flow-analysis.md#what-it-costs)). |
| `bittorrent_by_plaintext`, `bittorrent_by_handshake`, `bittorrent_by_peer_behavior` | `flows_bittorrent` split by what gave the connection away: unencrypted BitTorrent, the encrypted handshake, or `peer_behavior`. |
| `clients_flagged` | How often `peer_behavior` flagged a client. |
| `clients_flagged_now` | The clients flagged at the last write. |

`status` reads the file, and takes a file that is missing, older than 15
seconds or not in this form for a daemon that does not run
([commands.md](commands.md#exit-code-of-status)).
