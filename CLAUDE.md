# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

`torrent-tracker-blocker`: a Python 3.11–3.14 package (no third-party runtime dependencies, Linux only) that blocks
BitTorrent with iptables on a host or gateway. The project, repository and package are named
`torrent-tracker-blocker` / `torrent_tracker_blocker`; the command is `tracker-blocker`, and so are the default
chain prefix (`tracker-blocker-*`), the systemd units and the rule comments (`tracker-blocker:<measure>`). The
paths use the project name: `/etc/torrent-tracker-blocker/config.toml`, `/var/lib/torrent-tracker-blocker/`,
`/run/torrent-tracker-blocker/flow-stats.json`. Keep that split. Never rename the rule comments or the chain
names: `status` and `remove` find the installed rules by them.
`README.md` is the user-facing intro; `docs/INDEX.md` maps every source file to the document that explains it.
Read the matching doc before changing a file.

## Commands

```sh
uv sync                        # .venv with the dev tools
uv run pytest                  # unit tests; integration tests skip themselves
uv run ruff check              # lint
uv run ruff format --check     # formatting; without --check it rewrites
uv run mypy                    # strict, over src and tests
scripts/integration-test.sh    # whole suite against real iptables (nft and legacy) in containers, all Pythons
```

CI (`.github/workflows/ci.yml`) runs `ruff check`, `ruff format --check`, `mypy` and `pytest` on Python 3.11–3.14.
Run all four before calling a change done. CI does not run the integration tests; run
`scripts/integration-test.sh` (optionally with Python versions as arguments, such as `3.14`) after any change to
`firewall.py`, `blocklist.py` or `flow/`. It needs a working `docker` CLI.

Never run `tracker-blocker update`, `apply`, `remove` or `analyze` on this machine, and never set
`TRACKER_BLOCKER_INTEGRATION=1` outside a container: they rewrite the host's firewall. `scripts/capture-fixtures.sh`
runs a local swarm in containers on an internal network; it must never reach a public swarm.

## Architecture

- `cli.py` builds the parser, merges the configuration file with the command line options (`_config`), and maps
  every expected error (`InvalidRuleError`, `ConfigError`, `SourceError`, `FirewallError`, `OSError`) to exit code
  1 in `main`.
- `blocklist.py` is the flow of `parse` (`refresh_rule_file`: sources → rules and names → whitelist → files) and
  `apply` (`load_rule_file`). `sources.py` reads files and `https://` URLs, `parser.py` turns tracker URLs into
  `TrackerRule`s (DNS), `names.py` the HTTPS host names into `TrackerName`s, `rules.py` holds the rule model, the
  address checks and the atomic file writer `replace_file`.
- `firewall.py` builds the whole `iptables-restore --noflush` script per IP version from the current `iptables -S`
  listings (`build_apply_script`, `build_remove_script`) and parses `-v -S` back into `ChainStatus` /
  `FlowAnalysisStatus`. Measure rules are told apart by their comment tag, not by their matches.
- The flow analysis (`flow/`): queue rules in the `mangle` table (never `filter`: a bypassed queue acts as ACCEPT
  for the rest of the table), drop rules in `filter` matching the connection mark. The daemon (`daemon.py`) reads
  NFQUEUE through the pure-Python netlink client (`netlink.py`), judges packets with the pure functions of
  `classify.py` and the `peer_behavior` table (`peers.py`), and always answers `NF_REPEAT` with its mark bits;
  it never accepts or drops. `settings.py` holds `FlowAnalysis`, `Mode` and the four mark bits taken from
  `mark_mask`. `[flow_analysis]` has no command line options on purpose: the rules and the daemon must agree.
- Adding a measure follows the existing ones: a field in `Measures`, a section in `config.SECTIONS`, a CLI option
  in `_measures_parser` and `MEASURE_OPTIONS`, its matches and a `*_TAG` in `firewall.py`, a `ChainStatus` field
  and `parse_status` branch, a label in `cli._measure_drops`, rows in `docs/configuration.md`, `docs/measures.md`
  and `docs/risks.md`, and expectations in `tests/test_signatures.py`.

## Testing approach

- Unit tests never touch the network (`conftest.py` fails any download) or the firewall; DNS comes from the `dns`
  fixture.
- `tests/test_signatures.py` models the kernel's `string`, `length` and `connbytes` matches over the captured
  fixtures in `tests/data/` and refuses options it does not model; a new match option needs a model there.
- Integration tests (`test_integration.py`, `test_flow_integration.py`) are gated by
  `TRACKER_BLOCKER_INTEGRATION=1`. Hand-made TCP segments need a fresh source port per connection (conntrack
  remembers). The flow tests route between network namespaces.
- What no test covers is in `docs/development.md#acceptance-checklist`.

## Rules that must hold

From `docs/security.md#rules-for-changing-the-code`. Treat a change that breaks one as a bug:

- Only public unicast addresses become rules by default; private ranges only from local files with
  `--allow-private`; never loopback, link-local, multicast, reserved, IPv4-embedding IPv6 or zone identifiers.
- Remote input only over HTTPS. Everything from outside that reaches an iptables argument is validated first;
  iptables never runs through a shell.
- The firewall is changed only inside the own chains and the jumps to them, one transaction per table; the local
  exemption stays the first rule.
- Invalid configuration, whitelist, rule or names file: an error that changes nothing, never a fallback.
- Every measure and heuristic stays off by default.
- The flow analysis fails open; addresses leave the daemon's memory only with `log_flows = true`; the daemon
  bounds-checks every offset and keeps its tables bounded.
- No third-party runtime dependencies.

## Conventions

Minimum code; frozen dataclasses and new objects (the daemon's bounded tables and counters are the documented
exception); a blank line before and after every compound statement and before every `return`, none at a block's
start or inside `elif`/`else`/`except` chains; comments only for why, contracts and traps; functions under 50
lines, files under 800 (`tests/test_cli.py` is already over: put new CLI tests in a new file); named constants.
When behaviour changes, update the doc that `docs/INDEX.md` lists for the file, and add a line under *Unreleased*
in `CHANGELOG.md`. Commit messages are `<type>: <description>` (`feat`, `fix`, `perf`, `refactor`, `docs`,
`test`, `chore`, `ci`). The version lives in `pyproject.toml`; release tags are the bare version (`0.2.0`, no
`v`); releasing is in `docs/development.md#releasing`.
