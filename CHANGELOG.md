# Changelog

Notable changes, newest first. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and
versions follow [Semantic Versioning](https://semver.org/). The version is in `pyproject.toml`.

## [Unreleased]

## [0.2.0] - 2026-12-07

### Added

- The `signatures` measure also drops DHT responses, including libtorrent's, which put the BEP 42 `ip` key in front
  of the response.
- The `utp` measure (`[utp]`, `--utp`) drops uTP connection requests. Their header stays readable when the
  connection is encrypted, so encrypted uTP connections are stopped too.
- The `tracker_names` measure (`[tracker_names]`, `--tracker-names`) resets TLS connections whose server name (SNI)
  is the host name of an HTTPS tracker, whatever address it has, so a tracker behind a whitelisted provider can
  still be blocked. `parse` and `update` write these names to a names file next to the rule file
  (`trackers.csv.names`), and `apply` reads it while the measure is on.
- The flow analysis: `tracker-blocker analyze`, a daemon that reads the first packets of each connection from
  NFQUEUE, and `systemd/tracker-blocker-analyze.service`, which runs it as an unprivileged user with
  `CAP_NET_ADMIN` only. It recognises known protocols and unencrypted BitTorrent at once, and has two heuristics:
  `encrypted_handshakes` recognises the encrypted BitTorrent handshake (MSE) by its sizes and randomness, and
  `peer_behavior` flags a client that talks to more than `peer_threshold` remote addresses a minute. Each
  heuristic is `"off"`, `"observe"` (count only) or `"drop"`. Configured in the `[flow_analysis]` section of the
  configuration file only; off by default.
- The flow analysis fails open: while no daemon runs, while its queue is full, or when a packet cannot be judged,
  traffic goes through uninspected. Its queue rules live in the `mangle` table, so they can never skip the
  firewall's own `filter` rules.
- `status` shows the flow analysis: its mode, the packets queued, the connections taken for BitTorrent, what it
  dropped, and the daemon's modes and counters from `/run/torrent-tracker-blocker/flow-stats.json`. It fails while
  the queue rules are installed and the daemon does not run.
- `status` shows what `utp` and `tracker_names` dropped.
- Packet fixtures captured from qBittorrent (libtorrent), Transmission, aria2 and other protocols in a local swarm,
  with the script that captures them again (`scripts/capture-fixtures.sh`), and tests that run every measure rule
  and the flow analysis over them.
- The documentation is split into a short README and topic documents in `docs/`, with `CHANGELOG.md`,
  `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, `GOVERNANCE.md`, `ROADMAP.md`, and issue and pull
  request templates.

### Changed

- Every measure rule carries a comment that names its measure (`tracker-blocker:signatures` and so on), which is
  how `status` tells the measures apart; `iptables -S` shows it too. The measures now need the `comment` match as
  well; `utp` needs the `length` match, `tracker_names` the `connbytes` match and the `REJECT` target.
- `apply`, `remove` and `status` also read the `mangle` table, even while the flow analysis is off.
- `update --merge` keeps the previous tracker names as well as the previous rules.
- `scripts/integration-test.sh` also runs the flow analysis tests, which route between network namespaces, so the
  containers get `SYS_ADMIN` and forwarding.
- `uv` resolves only package versions that have been public for at least a week.

## [0.1.0] - 2026-10-13

First release.

### Added

- The `tracker-blocker` command, with `update`, `parse`, `apply`, `remove` and `status`. It downloads public lists
  of working trackers over HTTPS, resolves them to IPv4 and IPv6 addresses, and loads `DROP` rules for them into
  dedicated iptables and ip6tables chains, one `iptables-restore` transaction per IP version. Without
  `ip6tables` or kernel IPv6 support, only IPv4 is blocked, with a warning.
- Only public unicast addresses can be blocked. Loopback, private, link-local, CGNAT, multicast and reserved
  addresses are rejected, and so are IPv6 addresses that embed an IPv4 address or carry a zone identifier.
  `--allow-private` admits private ranges from local files only.
- The configuration file, `/etc/torrent-tracker-blocker/config.toml`, shared by the daily update and the restore
  at boot; command line options override it.
- The whitelist: addresses, ranges, and files or `https://` URLs listing them, that never get a blocking rule.
  Empty by default.
- The optional `signatures` measure, which drops unencrypted BitTorrent packets (peer handshakes over TCP and uTP,
  DHT queries, UDP tracker connection requests, HTTP announces), and `connection_limit`, which refuses the new
  connections of an address with more than `max_connections` open. Each has a scope: `off` (the default),
  `forward` or `all`. `status` shows what each dropped.
- `--merge` keeps the previous rules and adds the new ones.
- systemd units for the daily update and for restoring the rules at boot.

[Unreleased]: https://github.com/leo-scientist/torrent-tracker-blocker/compare/0.2.0...HEAD
[0.2.0]: https://github.com/leo-scientist/torrent-tracker-blocker/compare/0.1.0...0.2.0
[0.1.0]: https://github.com/leo-scientist/torrent-tracker-blocker/releases/tag/0.1.0
