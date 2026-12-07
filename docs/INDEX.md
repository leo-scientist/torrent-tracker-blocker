# Documentation

`README.md` is the short introduction. These documents hold the detail.

## Using the tool

| Document | What it covers |
| --- | --- |
| [installation.md](installation.md) | Requirements, installing, the systemd units and cron, updating, uninstalling |
| [commands.md](commands.md) | Every command and option, the tracker lists, replace or merge, the `status` output, exit codes |
| [configuration.md](configuration.md) | The configuration file, every setting, how the file is read, the whitelist |
| [measures.md](measures.md) | The additional measures: what each drops and costs, scopes, how `status` tells them apart |
| [flow-analysis.md](flow-analysis.md) | The flow analysis daemon: heuristics and modes, what it misses, fail-open, cost, privacy, setting it up, queue and mark bits |
| [risks.md](risks.md) | What each part can hit besides BitTorrent, and the recommended rollout |

## How it works

| Document | What it covers |
| --- | --- |
| [file-formats.md](file-formats.md) | The rule file, the names file and the stats file |
| [security.md](security.md) | What a list, a whitelist, a packet and the configuration can and cannot do; the assurance case; rules for changing the code |

## Working on it

| Document | What it covers |
| --- | --- |
| [development.md](development.md) | Layout, checks, integration tests, how the code is tested, fixtures, conventions, releasing, acceptance checklist |
| [tests/data/README.md](../tests/data/README.md) | The packet fixtures and what the captures show |
| [CONTRIBUTING.md](../CONTRIBUTING.md) | What a pull request needs |
| [CODE_OF_CONDUCT.md](../CODE_OF_CONDUCT.md) | How people taking part treat each other |
| [GOVERNANCE.md](../GOVERNANCE.md) | Roles, how decisions are made, continuity |
| [ROADMAP.md](../ROADMAP.md) | What is planned, and what is out of scope |
| [SECURITY.md](../SECURITY.md) | Reporting a vulnerability |
| [CHANGELOG.md](../CHANGELOG.md) | Changes per release |

## Where the logic lives

| Source file | Responsibility | Document |
| --- | --- | --- |
| `cli.py` | Commands and options, configuration overrides, the `status` report and its exit code | [commands.md](commands.md) |
| `blocklist.py` | Builds the rule file and the names file from the lists, applies the whitelist, merges, loads the rule file | [commands.md](commands.md#update), [commands.md](commands.md#parse-and-apply) |
| `sources.py` | Reads lists from local files and `https://` URLs, with size and time limits; reads whitelists | [commands.md](commands.md#update), [configuration.md](configuration.md#whitelist), [security.md](security.md#what-a-list-can-never-do) |
| `parser.py` | Tracker URLs to rules: schemes, default ports, DNS resolution | [commands.md](commands.md#update) |
| `rules.py` | The rule model, which addresses may be blocked, the rule file, writing a file in one step | [file-formats.md](file-formats.md#rule-file), [security.md](security.md#what-a-list-can-never-do) |
| `names.py` | Host names of HTTPS trackers and the names file | [file-formats.md](file-formats.md#names-file), [measures.md](measures.md) |
| `config.py` | Reads and checks the configuration file | [configuration.md](configuration.md) |
| `measures.py` | The measures and their scopes | [measures.md](measures.md), [configuration.md](configuration.md#settings) |
| `firewall.py` | The `iptables-restore` scripts for `filter` and `mangle`, the measure and flow analysis rules, reading the counters back | [commands.md](commands.md#parse-and-apply), [measures.md](measures.md), [flow-analysis.md](flow-analysis.md#fail-open) |
| `flow/settings.py` | The `[flow_analysis]` settings, the modes and the mark bits | [configuration.md](configuration.md#settings), [flow-analysis.md](flow-analysis.md#queue-and-mark-bits) |
| `flow/netlink.py` | The NFQUEUE client over raw netlink: binding, fail-open, queue length, batched verdicts | [flow-analysis.md](flow-analysis.md#fail-open), [flow-analysis.md](flow-analysis.md#what-it-costs) |
| `flow/classify.py` | Parses packets and decides a flow: known protocols, unencrypted BitTorrent, the encrypted handshake | [flow-analysis.md](flow-analysis.md#how-it-works) |
| `flow/peers.py` | The `peer_behavior` heuristic | [flow-analysis.md](flow-analysis.md#how-it-works) |
| `flow/state.py` | The bounded table of flows | [flow-analysis.md](flow-analysis.md#what-it-misses) |
| `flow/daemon.py` | The daemon's loop, signals, verdicts and mark bits, `log_flows`, the stats file | [flow-analysis.md](flow-analysis.md), [file-formats.md](file-formats.md#stats-file) |
| `systemd/tracker-blocker-update.service`, `.timer` | The daily update | [installation.md](installation.md#automatic-updates) |
| `systemd/tracker-blocker-restore.service` | Loads the rules at boot | [installation.md](installation.md#automatic-updates) |
| `systemd/tracker-blocker-analyze.service` | Runs the flow analysis daemon, unprivileged | [installation.md](installation.md#automatic-updates), [security.md](security.md#the-flow-analysis-daemon) |
| `scripts/integration-test.sh` | Runs the whole suite against real iptables in containers | [development.md](development.md#integration-tests) |
| `scripts/capture-fixtures.sh`, `scripts/extract_fixtures.py`, `scripts/capture_tracker.py` | Capture the packet fixtures in a local swarm | [development.md](development.md#fixtures) |

Source files are in `src/torrent_tracker_blocker/`.
