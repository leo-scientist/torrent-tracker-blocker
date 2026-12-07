# Security

What the tracker lists, the whitelists, the packets the daemon reads and the
configuration file can and cannot do to the host, and the rules that keep it
so. Code: `rules.py`, `sources.py`, `names.py`, `firewall.py` and
`flow/classify.py` in `src/torrent_tracker_blocker/`. Reporting a
vulnerability: [SECURITY.md](../SECURITY.md).

## Trust model

The block list comes from third parties, so it is treated as hostile input.

| Trusted | Not trusted |
| --- | --- |
| root, and what only root can change: the installed package, the systemd units, the configuration file | The tracker lists, local or downloaded, and the DNS answers for their host names |
| The kernel, iptables and the TLS certificate check of Python | Downloaded whitelists, beyond what they can do (see [Whitelists](#whitelists)) |
| | Every packet the flow analysis daemon reads |

## What a list can never do

- **Block local networks.** Only public unicast addresses can become a rule.
  Loopback, private (10/8, 172.16/12, 192.168/16, fc00::/7), link-local,
  CGNAT, multicast and reserved ranges are rejected, however they are spelled
  (`localhost`, `127.1`, `2130706433`, `::ffff:127.0.0.1`, a host name
  resolving to them). `parse` skips such entries; `apply` refuses a rule file
  that contains one.
- **Smuggle an IPv4 address inside an IPv6 one.** IPv6 addresses that embed an
  IPv4 address (IPv4-compatible, IPv4-mapped, NAT64, 6to4, Teredo) are rejected, and so is any
  IPv6 address with a zone identifier. The price: on an IPv6-only host that
  reaches IPv4 through NAT64, IPv4-only trackers are not blocked.
- **Cut the host off from itself.** The chains start with a rule that returns
  early for traffic between the host and its own addresses, public ones
  included. The kernel decides what is local, so this holds for addresses
  added later.
- **Be tampered with in transit.** Remote lists are only read over HTTPS, and
  a redirect to plain HTTP is rejected.
- **Leave the firewall half-configured.** Each IP version is changed in one
  transaction that either applies whole or not at all
  ([commands.md](commands.md#parse-and-apply)).
- **Grow without bound.** A list larger than 1,000,000 bytes is refused, and
  a download that stalls for 30 seconds fails.

## What a list can still do

Block any *other* public address and port. A hostile entry such as
`udp://8.8.8.8:53` would block that DNS resolver for the host and for
forwarded clients. Put the addresses the host depends on (DNS resolvers,
monitoring, your own services) on the [whitelist](configuration.md#whitelist),
and only add sources you trust.

With `tracker_names` on, a list can also cut off any HTTPS site by naming
it, such as `https://www.example.com/announce`, and the whitelist does not
prevent that. Host names are checked before they get anywhere near the
firewall: only valid lowercase ASCII names with at least two labels are
written to the [names file](file-formats.md#names-file), never an IP
address, and `apply` refuses a names file with anything else in it.

## Whitelists

A whitelist can only take addresses off the block list, never add to it. The
worst a downloaded one can do is to name so much that fewer trackers are
blocked; if it names everything, `update` fails and keeps the previous
rules. Like the tracker lists, remote whitelists are only read over HTTPS.

## The flow analysis daemon

It reads packets that anyone can send. It checks every length and offset
before it uses it, lets through what it cannot parse, keeps a bounded number
of connections and clients in memory, and runs without root, with
`CAP_NET_ADMIN` only. Its unit runs it as a temporary user, allows it only
netlink and Unix sockets, and lets it write nothing but
`/run/torrent-tracker-blocker`. It cannot drop a packet itself: it can only
mark one, and the `filter` rules drop what the mark says
([flow-analysis.md](flow-analysis.md#fail-open)). Client addresses stay in
its memory unless `log_flows` is on ([privacy](flow-analysis.md#privacy)).

## The configuration file

It is yours and is trusted as it is. Keep it writable by root only: whoever
can edit it can switch the blocking off.

## Blocking private addresses on purpose

A tracker inside your own network, such as an ISP's `retracker.local`, has a
private address. To block it, list it in a local file and pass
`--allow-private` to `update` (or to both `parse` and `apply`). The option
admits the private and CGNAT ranges (10/8, 172.16/12, 192.168/16, 100.64/10,
fc00::/7) from local files only: downloaded lists can never add them, and
loopback, link-local and the host's own addresses stay unblockable.

## Assurance case

Why the statements above can be relied on.

**Claim.** Nothing in a tracker list, a whitelist or a packet from the
network can make the tool block the host's own or local addresses, change a
firewall rule outside its own chains and the jumps to them, or leave a table
half-changed; and a flow analysis daemon that stops, falls behind or fails
on a packet lets traffic through instead of cutting it off.

**Argument.**

| Part | How it holds |
| --- | --- |
| Addresses | Every address is checked where it enters (`parse`) and again where it is loaded (`apply`), in its canonical form ([What a list can never do](#what-a-list-can-never-do)) |
| Host names and the chain prefix | Checked against strict patterns before they become part of an iptables argument; iptables runs with a fixed argument list, never through a shell |
| Own chains only | The script for `iptables-restore` declares only the chains `CHAIN-*` and deletes only the jumps to them; it is built from the current listing of each table |
| Whole or nothing | One `iptables-restore --noflush` run per IP version; the `filter` table, where the blocking rules are, is committed in one transaction. The flow analysis chains in `mangle` are committed just before it |
| Local traffic | The early return for local addresses is the first rule of each chain, whatever the rule file says |
| Fail-open | The queue rules carry `--queue-bypass`, the queue is bound with fail-open, the daemon answers every packet by sending it back through the table, and an error on one packet lets it through |

**Design choices behind it.**

| Principle | Where |
| --- | --- |
| Least privilege | `parse` needs no root; the daemon runs with `CAP_NET_ADMIN` only |
| Safe defaults | Every measure and heuristic is off, and nothing is whitelisted; a setting that depends on the network (`max_connections`, `peer_threshold`) has no default; an invalid setting is an error, never a fallback |
| Availability first | Everything that guesses fails open, because a failure must not take the network down |
| Economy of mechanism | The Python standard library and iptables only; no third-party packages, no kernel modules |
| Open design | All sources, the packet captures the heuristics are built on, and this documentation are public |

**Common weaknesses countered.**

| Weakness | Counter |
| --- | --- |
| Improper input validation (CWE-20) | Addresses, ports, host names and settings are checked against strict rules before use |
| OS command injection (CWE-78) | iptables runs with a fixed argument list; every value put into a rule is validated first |
| Cleartext transmission (CWE-319) | Remote lists only over HTTPS; a redirect to anything else is refused |
| Uncontrolled resource consumption (CWE-400) | Size and time limits on downloads; bounded tables of connections and clients in the daemon |
| Out-of-bounds read (CWE-125) | The packet parser checks every length and offset before it reads |

**Evidence.**

- Unit tests for every validation rule and for the scripts given to
  `iptables-restore` ([development.md](development.md#how-the-code-is-tested)).
- The measure rules modelled over packets captured from real clients, and
  the classifier run over the same captures.
- Integration tests against the real iptables, nft and legacy backends, and
  a real NFQUEUE, in throwaway containers.
- The [acceptance checklist](development.md#acceptance-checklist) for what
  tests cannot reach: a real gateway, its clients and systemd.
- The rules below keep the argument true as the code changes.

## Rules for changing the code

- Only public unicast addresses become rules by default; private ranges only
  from local files with `--allow-private`; loopback, link-local, multicast,
  reserved, IPv4-embedding IPv6 addresses and zone identifiers never.
- Remote input only over HTTPS.
- Everything from outside that reaches an iptables argument is validated
  first, and iptables never runs through a shell.
- A change to the firewall touches only the tool's own chains and the jumps
  to them, in as few `iptables-restore` transactions as possible.
- The early return for local traffic stays the first rule of each chain.
- An invalid configuration, whitelist, rule file or names file is an error
  that changes nothing, never a fallback to defaults. A line of a tracker
  list that cannot be used is skipped with a warning.
- Every measure and heuristic stays off by default.
- The flow analysis fails open: the daemon never accepts or drops a packet
  itself, and its queue rules stay in `mangle` with `--queue-bypass`.
- Addresses leave the daemon's memory only with `log_flows = true`.
- The daemon checks every length and offset, lets through what it cannot
  judge, and keeps its tables bounded.
- No third-party runtime dependencies.
