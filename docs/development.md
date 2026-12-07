# Development

Working on the tool itself. For installing it see
[installation.md](installation.md).

## Layout

```
src/torrent_tracker_blocker/
├── cli.py        command line interface
├── blocklist.py  build the rule file and load it into the firewall
├── config.py     the configuration file: whitelist, measures, flow analysis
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
tests/            unit tests, integration tests and packets.py, which builds packets around the fixtures
tests/data/       packet fixtures captured from real programs, described in tests/data/README.md
scripts/          integration test runner and the fixture capture
systemd/          units for daily updates, restoring rules at boot and the flow analysis
docs/             this documentation
.github/          CI workflow, issue and pull request templates
```

[INDEX.md](INDEX.md#where-the-logic-lives) says which document explains
each file. The package has no third-party runtime dependencies; the
development tools (pytest, ruff, mypy) come through `uv`.

## Checks

```sh
uv sync                        # create .venv with the dev tools
uv run pytest                  # unit tests
uv run ruff check              # lint
uv run ruff format             # format; --check only reports
uv run mypy                    # type check (strict)
scripts/integration-test.sh    # test against real iptables and ip6tables inside containers
```

CI (`.github/workflows/ci.yml`) runs `uv sync --locked`, `ruff check`,
`ruff format --check`, `mypy` and `pytest` on Python 3.11, 3.12, 3.13 and
3.14 on every push to `main` and every pull request. It does not run the
integration tests: run them yourself before committing a change to
`firewall.py`, `blocklist.py` or `flow/`.

`uv` resolves only package versions that have been public for at least a
week (`exclude-newer` in `pyproject.toml`), so the lock file comes out the
same on every machine and in CI. `ruff format` has the last word on layout.

## Integration tests

```sh
scripts/integration-test.sh [PYTHON_VERSION...]
```

`tests/test_integration.py` and `tests/test_flow_integration.py` rewrite the
firewall of the machine they run on, so they are skipped unless
`TRACKER_BLOCKER_INTEGRATION=1` is set. The script sets it inside throwaway
containers (`python:<version>-slim`, one per Python version, all four by
default), installs iptables there and runs the whole suite twice, with the
nft and with the legacy backend. The host's firewall is never touched.

It needs the `docker` command and a Linux kernel with the modules of the
[requirements](installation.md#requirements): Docker on Linux, or a virtual
machine such as OrbStack or Docker Desktop on a Mac. The containers get
`NET_ADMIN`, and `SYS_ADMIN` for the network namespaces of the flow analysis
tests, which route a client and a server through the container.

## How the code is tested

- **Pure logic** — URL parsing, address and host name validation, the
  configuration, the rule and names files, the scripts given to
  `iptables-restore`, the status parser — is tested directly, with the DNS
  and the network replaced: a unit test that tries to download fails.
- **Measure rules against real packets.** `tests/test_signatures.py` models
  the kernel's `string`, `length` and `connbytes` matches and runs every
  rule over the captured fixtures, with IPv4 and IPv6 headers: each
  BitTorrent payload must be caught by the expected measure, and each other
  protocol by none. It refuses options it does not model.
- **The classifier against real packets.** `tests/test_flow_classify.py`
  runs the same fixtures through the flow analysis.
- **The NFQUEUE client** (`tests/test_flow_netlink.py`) runs against a fake
  socket that speaks the kernel's side of the protocol.
- **Integration tests** load the rules into the real iptables and send
  packets through them; the flow analysis tests run the daemon on a real
  NFQUEUE between two network namespaces and check what gets through and
  what `status` reports.

What tests cannot cover is a real gateway with real clients, systemd and a
reboot: those are in the [acceptance checklist](#acceptance-checklist).

## Fixtures

The packets in `tests/data/` come from a local swarm:

```sh
scripts/capture-fixtures.sh [WORK_DIR]
```

It runs a tracker, qBittorrent, Transmission, aria2 and the servers and
clients of other protocols in containers on an internal docker network with
no route to the internet, so no address joins a public swarm; only building
the image installs packages from the internet. It records the traffic with
tcpdump and extracts the payloads into `tests/data/` with
`scripts/extract_fixtures.py`; `scripts/capture_tracker.py` is the tracker.
`WORK_DIR` (default: a new temporary directory) keeps the captures;
`CAPTURE_SECONDS` (default 45) sets how long each swarm runs. A run takes
about five minutes, and the payloads differ in every run.
[tests/data/README.md](../tests/data/README.md) describes each fixture and
what the captures show; update it when the facts change.

## Conventions

- Minimum code that solves the problem; match the existing style.
- Immutable values: frozen dataclasses, new objects instead of changes. The
  daemon's bounded tables and counters are the exception, with a comment
  saying why.
- A blank line before and after every compound statement and before every
  `return`; none at the start of a block or inside `elif`/`else`/`except`
  chains.
- Comments say only what the code cannot: a reason, a contract, a trap.
- Functions under 50 lines, files under 800, named constants instead of
  magic numbers.
- Validate external input where it enters; never swallow an error.
- Every measure and heuristic is off by default, and every setting has a
  row in the [settings table](configuration.md#settings).
- The [rules for changing the code](security.md#rules-for-changing-the-code).
- Tests with every change: unit tests, and integration tests behind
  `TRACKER_BLOCKER_INTEGRATION=1` for what needs a real firewall.
- When behaviour changes, update the document that [INDEX.md](INDEX.md)
  lists for the file, and add a line under *Unreleased* in
  [CHANGELOG.md](../CHANGELOG.md).
- Commit messages: `<type>: <description>`, with the types `feat`, `fix`,
  `perf`, `refactor`, `docs`, `test`, `chore` and `ci`.

## Releasing

1. Set `version` in `pyproject.toml` and run `uv lock`.
2. In `CHANGELOG.md`, turn *Unreleased* into a section for that version and
   date, add an empty *Unreleased* above it, and update the links at the
   bottom.
3. Commit as `chore: release <version>`.
4. Tag that commit with a signed tag named after the bare version, without a `v`, and push it:

   ```sh
   git tag -s <version> -m <version>
   git push origin main <version>
   ```

## Acceptance checklist

On a test gateway, such as a VPN server, with a client behind it, after
installing as [installation.md](installation.md#installing) describes.
Automated tests do not cover any of this. Use only torrents you may share,
such as a Linux distribution image.

| # | Action | Expected |
| --- | --- | --- |
| A1 | `sudo tracker-blocker update`, then `sudo tracker-blocker status` | Six chains (three without IPv6), each with rules; exit 0 |
| A2 | A torrent client on the client starts a download | Its tracker announces fail; the drop counters of `tracker-blocker-forward` rise |
| A3 | `sudo reboot`, then `status` | The rules are back; exit 0 |
| A4 | `systemctl list-timers tracker-blocker-update.timer`; `sudo systemctl start tracker-blocker-update.service` | The next run is listed; the run succeeds, and the journal says how many rules it wrote |
| A5 | The Cloudflare ranges on the whitelist; `update` | Fewer rules than before |
| A6 | `signatures`, `utp` and `tracker_names` with `scope = "forward"`; `update`; the torrent client again | `status` shows drops by signatures, uTP and tracker names; the client's browsing, video calls and VPN still work |
| A7 | `[flow_analysis]` with `encrypted_handshakes = "observe"`; `update`; start `tracker-blocker-analyze.service`; the torrent client with encryption required | `status`: daemon running, `by handshake` rises; nothing is dropped by flow analysis |
| A8 | A day of the clients' usual traffic, nobody running BitTorrent | `by handshake` stays at or near 0 |
| A9 | `encrypted_handshakes = "drop"`; `update`; restart the daemon; the torrent client again | Its encrypted connections fail; `more by flow analysis` rises |
| A10 | `peer_behavior = "observe"` with a `peer_threshold`; `update`; restart the daemon; a video call and the torrent client | `by peer behavior` and `clients_flagged` rise while the torrent client runs; a one-to-one video call alone does not flag its client |
| A11 | `sudo systemctl stop tracker-blocker-analyze.service`; wait 15 seconds; `status` | Daemon not running; exit 1; the client's traffic still flows |
| A12 | On a test host only: `sudo nft flush ruleset`, then `status`, then `update` | The chains are gone and `status` exits 1; `update` brings them back |
| A13 | `sudo tracker-blocker remove`; `sudo iptables -S`; `sudo iptables -t mangle -S` | No `tracker-blocker` chains or jumps in either table; `status` prints `Not installed` and exits 1 |
| A14 | A host without `ip6tables`, or with IPv6 off in the kernel: `update` | A warning that IPv6 trackers are not blocked; three IPv4 chains; `status` exits 0 |
