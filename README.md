# torrent-tracker-blocker

[![CI](https://img.shields.io/github/actions/workflow/status/leo-scientist/torrent-tracker-blocker/ci.yml?branch=main&label=CI)](https://github.com/leo-scientist/torrent-tracker-blocker/actions/workflows/ci.yml)
[![License](https://img.shields.io/github/license/leo-scientist/torrent-tracker-blocker?label=License)](LICENSE)

Blocks BitTorrent trackers on a Linux host or gateway (for example a VPN server)
with iptables, over both IPv4 and IPv6. The command is called `tracker-blocker`.

```console
$ sudo tracker-blocker update --quiet
$ sudo tracker-blocker status
IPv4 tracker-blocker-input: 80 rules, 0 packets dropped
IPv4 tracker-blocker-output: 80 rules, 12 packets dropped
IPv4 tracker-blocker-forward: 80 rules, 340 packets dropped
...
```

## What it is for

A gateway that must not carry BitTorrent, such as a VPN server, can stop its
clients from finding peers:

- **Trackers are blocked by address.** It downloads public lists of working
  trackers, resolves them to IP addresses and loads `DROP` rules for them
  into dedicated iptables and ip6tables chains. A systemd timer keeps the
  list current.
- **More, if you ask for it.** Optional [additional measures](docs/measures.md)
  also drop the BitTorrent traffic that no tracker list covers, such as DHT
  and connections between peers, and an optional
  [flow analysis](docs/flow-analysis.md) daemon looks for the encrypted
  connections that no rule can see.
- **No dependencies.** Python's standard library and iptables: no
  third-party packages, no kernel modules.
- **Safe with hostile lists.** A list can never block local networks or the
  host itself, nor leave the firewall half-configured
  ([security](docs/security.md)).

## Quick start

On the Linux host, as a user with `sudo`. You need Python 3.11 to 3.14 and
iptables ([requirements](docs/installation.md#requirements)); Debian and
Ubuntu also need the `python3-venv` package.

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
see the [whitelist](docs/configuration.md#whitelist) for how to spare them.

More: [installation](docs/installation.md) — the systemd units, cron,
updating, uninstalling, installing without `sudo`.

## Commands

| Command | What it does |
| --- | --- |
| `update` | Downloads the lists, writes the rule file and loads it into iptables |
| `status` | Shows the installed rules, how many packets they dropped and whether the flow analysis daemon runs |
| `remove` | Deletes the chains and the jumps to them |
| `parse` | Only downloads the lists and writes the rule file. Needs neither root nor iptables |
| `apply` | Only loads an existing rule file into iptables |
| `analyze` | Runs the flow analysis daemon in the foreground |

`status` exits with 0 only while every chain is installed and receives
traffic and, once the flow analysis is installed, its daemon runs, so it can
serve as a health check.

More: [commands in detail](docs/commands.md) — every option, the tracker
lists, the `status` output, exit codes.

## Configuration

None is needed. Settings that the daily update and the restore at boot must
share live in `/etc/torrent-tracker-blocker/config.toml`:

```toml
whitelist = ["https://www.cloudflare.com/ips-v4", "https://www.cloudflare.com/ips-v6"]

[signatures]
scope = "forward"
```

| Section | What it changes |
| --- | --- |
| `whitelist` | Addresses, ranges and lists of them that never get a blocking rule; empty by default |
| `[signatures]`, `[connection_limit]`, `[utp]`, `[tracker_names]` | The [additional measures](docs/measures.md), each off by default |
| `[flow_analysis]` | The [flow analysis](docs/flow-analysis.md) and its two heuristics, off by default |

More: [configuration](docs/configuration.md) — every setting, its command
line option and default, how the file is read.

## What it does not do

- **It makes torrenting harder, not impossible.** Clients can still find
  peers through DHT, PEX and trackers that are not on the lists. The
  additional measures close part of that gap, but encrypted BitTorrent
  connections over TCP stay invisible to them. The flow analysis recognises
  most of those, and can drop them.
- **The measures guess, and can guess wrong.** Everything beyond the
  tracker lists recognises BitTorrent by what its packets look like, and
  can hit other programs whose packets look alike: see the
  [risks](docs/risks.md) and roll them out
  [step by step](docs/risks.md#recommended-rollout).
- **The flow analysis fails open.** While its daemon is not running or
  falls behind, connections go through uninspected. `status` reports a
  daemon that is not running.
- **Shared addresses are blocked too.** About one in seven of the listed
  trackers sits behind a content delivery network such as Cloudflare, on an
  address that a huge number of unrelated sites share. Blocking it cuts those
  sites off on the same port. Nothing is spared by default: put the address
  ranges of such providers on the whitelist if that matters to you.
- **The lists come from third parties** and decide what gets blocked. See
  [security](docs/security.md) for what they can and cannot do to the host.

## Documentation

Everything else is in [docs/](docs/INDEX.md). Changes are listed in
[CHANGELOG.md](CHANGELOG.md).

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md) and the
[code of conduct](CODE_OF_CONDUCT.md). Report a vulnerability privately, as
[SECURITY.md](SECURITY.md) describes. How the project is run and where it is
going: [GOVERNANCE.md](GOVERNANCE.md), [ROADMAP.md](ROADMAP.md).

## License

[MIT](LICENSE).
