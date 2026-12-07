# Commands

What each command does, its options, its output and its exit code.
Code: `cli.py`, `blocklist.py`, `firewall.py` in `src/torrent_tracker_blocker/`.

| Command | What it does |
| --- | --- |
| [`update`](#update) | Downloads the lists, writes the rule file and loads it into iptables. |
| [`status`](#status) | Shows the installed rules, how many packets they dropped and whether the flow analysis daemon runs. |
| [`remove`](#remove) | Deletes the chains and the jumps to them. |
| [`parse`](#parse-and-apply) | Only downloads the lists and writes the rule file. Needs neither root nor iptables. |
| [`apply`](#parse-and-apply) | Only loads an existing rule file into iptables. |
| [`analyze`](#analyze) | Runs the [flow analysis](flow-analysis.md) daemon in the foreground. |

## Common options

- `-q`, `--quiet`: log errors only. Every command accepts it. `status` still
  prints its report.
- `-c`, `--chain CHAIN`: use the chains `CHAIN-input`, `CHAIN-output` and
  `CHAIN-forward` instead of `tracker-blocker-*`. Every command but `parse`
  and `analyze` accepts it. The name is 1 to 20 letters, digits, `_`, `.` or
  `-`, so that the longest chain name stays within the 28 characters
  iptables allows.
- `--config FILE`: read this [configuration file](configuration.md) instead
  of `/etc/torrent-tracker-blocker/config.toml`. `update`, `parse`, `apply`
  and `analyze` accept it.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Success. For `status`: everything is installed and working, see [below](#exit-code-of-status). |
| 1 | Failure: a list or file that cannot be read, an invalid rule file, names file or configuration, nothing to block, an iptables error, a daemon that cannot bind its queue; for `status`, an incomplete installation or a daemon that is not running. The message is on stderr. |
| 2 | Usage: an unknown command or option, or a value an option does not take. |

## update

```sh
sudo tracker-blocker update [-i SOURCE]... [-w [ADDRESSES ...]] [--allow-private]
                             [--merge] [-o OUTPUT] [-c CHAIN] [--config FILE]
                             [--signatures SCOPE] [--connection-limit SCOPE]
                             [--max-connections N] [--utp SCOPE]
                             [--tracker-names SCOPE]
```

| Option | Meaning |
| --- | --- |
| `-i`, `--input SOURCE` | List of tracker URLs: a local file or an `https://` URL. Repeatable. |
| `-w`, `--whitelist [ADDRESSES ...]` | Addresses that must never be blocked, see [Whitelist](configuration.md#whitelist). Repeatable. |
| `--allow-private` | Accept private addresses from local files, see [security.md](security.md#blocking-private-addresses-on-purpose). |
| `-m`, `--merge` | Add the new rules to the existing rule file instead of replacing it. |
| `-o`, `--output OUTPUT` | Rule file to write (default `/var/lib/torrent-tracker-blocker/trackers.csv`), with the [names file](file-formats.md#names-file) `OUTPUT.names` next to it. |
| `-c`, `--chain CHAIN` | See [common options](#common-options). |
| `--config FILE` | [Configuration file](configuration.md) to read instead of the default one. |
| `--signatures`, `--connection-limit`, `--max-connections`, `--utp`, `--tracker-names` | See [additional measures](measures.md#on-the-command-line). |

`update` is [`parse`](#parse-and-apply) followed by
[`apply`](#parse-and-apply). The configuration is read first, so an invalid
one stops the command before anything is downloaded.

**Sources.** Without `-i` two public lists are used, both refreshed at least
daily:

- <https://raw.githubusercontent.com/ngosang/trackerslist/master/trackers_all.txt>
- <https://newtrackon.com/api/live>

A tracker list has one URL per line; `http`, `https` and `udp` URLs are
supported, and a missing port defaults to 80 (443 for `https`). A list is
UTF-8 text of at most 1,000,000 bytes; a download that stalls for 30
seconds fails. Every IPv4 and IPv6 address of a host becomes a rule. Lines
that cannot be parsed, hosts that do not resolve and addresses that must not
be blocked are skipped with a warning. The host names of the `https`
trackers also go into the [names file](file-formats.md#names-file), for the
`tracker_names` measure. To add your own trackers, pass the public lists and
your file together: `-i https://... -i /etc/torrent-tracker-blocker/trackers.txt`.

**Replace or merge.** By default the rule file is replaced, so trackers that
moved or died are unblocked on the next run. With `--merge` the previous
rules and names are kept and the new ones added. Merging survives lists and
DNS that fluctuate between runs, but nothing is ever removed: stale addresses
pile up and eventually block whoever owns them next. Delete the file from
time to time if you use it.

**Failures.** If a list cannot be downloaded, the whitelist or the
configuration is invalid, or nothing can be blocked (for example because DNS
is down), the command fails and leaves the rule file, the names file and the
firewall as they were. Both files are written in one step each, so an
interrupted write leaves the old file in place.

## parse and apply

`update` is `parse` followed by `apply`. Run them separately to build the
rule file on another machine or to inspect it before it reaches the
firewall:

```sh
tracker-blocker parse [-i SOURCE]... [-w [ADDRESSES ...]] [--allow-private] [--merge]
                      [-o trackers.csv] [--config FILE]
sudo tracker-blocker apply -i trackers.csv [--allow-private] [-c CHAIN] [--config FILE]
                           [--signatures SCOPE] [--connection-limit SCOPE]
                           [--max-connections N] [--utp SCOPE]
                           [--tracker-names SCOPE]
```

`parse` takes the options of `update` that build the rule file; its `-o`
defaults to `trackers.csv` in the current directory. `apply` takes the
options that load it, and requires `-i`, the rule file to load.

The whitelist belongs to `parse`: it decides what gets into the rule file.
The additional measures belong to `apply`: they are firewall rules of their
own. `parse` always writes the names file next to the rule file; `apply`
reads it only when `tracker_names` is on, and then fails, changing nothing,
if it is missing or invalid. Copy both files when you build them on another
machine.

`apply` creates the chains `CHAIN-input`, `CHAIN-output` and `CHAIN-forward`
in both iptables and ip6tables, fills them with `DROP` rules for the
trackers and with the rules of the enabled measures, and jumps to them from
the top of `INPUT`, `OUTPUT` and `FORWARD`, so existing `ACCEPT` rules
cannot bypass the block list. A rule file without any rule is refused, and
the firewall stays as it was.

Running it again replaces the previous rules. Each IP version is changed in
a single `iptables-restore` transaction: an invalid rule file or an iptables
error leaves its firewall exactly as it was, and rules outside these chains
are never touched. IPv4 is applied first; if the IPv6 transaction then
fails, the command reports the error and IPv6 keeps its previous rules. The
[flow analysis](flow-analysis.md) has chains in the `mangle` table as well,
which are committed on their own, just before the others.

## remove

```sh
sudo tracker-blocker remove [-c CHAIN]
```

Deletes the chains `CHAIN-*` and every jump to them, in the `filter` and
`mangle` tables of iptables and ip6tables, in one `iptables-restore` run per IP version.
Nothing else is touched. It succeeds, saying so, when there is nothing to
remove. The rule file, the names file and the configuration stay; the timer
loads the rules again on its next run unless it is disabled
([installation.md](installation.md#uninstalling)).

## status

```sh
sudo tracker-blocker status [-c CHAIN]
```

```console
$ sudo tracker-blocker status
IPv4 tracker-blocker-input: 80 rules, 0 packets dropped
IPv4 tracker-blocker-output: 80 rules, 12 packets dropped
IPv4 tracker-blocker-forward: 80 rules, 340 packets dropped
IPv6 tracker-blocker-input: 32 rules, 0 packets dropped
IPv6 tracker-blocker-output: 32 rules, 0 packets dropped
IPv6 tracker-blocker-forward: 32 rules, 57 packets dropped
```

The rules are the tracker rules of the chain. A chain that nothing jumps to,
and so sees no traffic, ends with `(inactive: nothing jumps to this chain)`.
Without any of the chains, `status` prints `Not installed: no
tracker-blocker-* chains`.

A chain with [additional measures](measures.md) also shows what each of them
dropped:

```
IPv4 tracker-blocker-forward: 80 rules, 340 packets dropped, 1200 more by signatures, 15 more by the connection limit, 30 more by uTP, 4 more by tracker names
```

With the [flow analysis](flow-analysis.md), a line per IP version shows its
mode, how many packets its rules queued and how many connections the daemon
took for BitTorrent, and a last line the mode of each heuristic and what the
daemon itself counted since it started, from its
[stats file](file-formats.md#stats-file). The flow analysis is in drop mode
while at least one heuristic is, and in observe mode while all of them only
count. In drop mode the chains show what the flow analysis dropped as well:

```
IPv4 tracker-blocker-forward: 80 rules, 340 packets dropped, 1200 more by signatures, 52 more by flow analysis
IPv4 flow analysis in drop mode: 9120 packets queued, 41 connections taken for BitTorrent
IPv6 flow analysis in drop mode: 1404 packets queued, 3 connections taken for BitTorrent
Flow analysis daemon: running; encrypted_handshakes drop, peer_behavior observe; 10524 packets judged, 44 connections taken for BitTorrent (12 by plaintext, 24 by handshake, 8 by peer behavior), 1 clients flagged now, 0 errors, 0 socket overflows
```

The connections taken for BitTorrent count everything the heuristics found,
dropped or only counted: here the 36 by plaintext and handshake were
dropped, the 8 by peer behavior only counted.

### Exit code of status

The exit code is 0 only if all chains are installed and receive traffic:
three for IPv4 and, where IPv6 is available, three for IPv6. Once the flow
analysis rules are installed, its daemon has to run as well, because the
rules let every connection through uninspected while it does not. The daemon
writes its stats file every 5 seconds; a file that is missing, older than 15
seconds or unreadable makes `status` report the daemon as not running (or
unknown) and fail.

## analyze

```sh
sudo tracker-blocker analyze [--config FILE]
```

Runs the [flow analysis](flow-analysis.md) daemon in the foreground until
it gets `SIGTERM` or `SIGINT`, normally under
[`tracker-blocker-analyze.service`](installation.md#automatic-updates). It
reads only the `[flow_analysis]` section of the configuration file; there
are no command line options for it
([why](configuration.md#how-the-file-is-read)). While the flow analysis is
off it exits at once, successfully. It needs `CAP_NET_ADMIN`, not root, and
fails if it cannot bind its queue.
