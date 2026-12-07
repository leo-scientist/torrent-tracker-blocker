# Installation

Requirements, installing, the systemd units, updating and uninstalling.
Units: `systemd/`. For working on the code itself see
[development.md](development.md).

## Requirements

- Python 3.11 to 3.14. The package has no third-party dependencies.
- Linux with `iptables` and `iptables-restore` 1.6.2 or later, and root
  privileges for everything except `parse`. Both the nft and the legacy
  backend work. The tracker rules need the `addrtype` match. `apply`,
  `remove` and `status` also read the `mangle` table, even while the
  [flow analysis](flow-analysis.md) is off.
- `ip6tables` for IPv6. If it is not installed, or the kernel has no IPv6
  support, only IPv4 trackers are blocked and `update` says so in a warning.
- For the [additional measures](measures.md): the `string`, `length`,
  `connlimit`, `conntrack`, `connbytes` and `comment` matches and the
  `REJECT` target.
- For the [flow analysis](flow-analysis.md): the `NFQUEUE` and `CONNMARK`
  targets, the `connbytes`, `connmark`, `mark` and `comment` matches,
  `REJECT` while a heuristic drops, and the kernel's NFQUEUE support
  (`nfnetlink_queue`), from Linux 3.8 on.

Stock distribution kernels have them all. If one is missing, `update` fails
and changes nothing.

On distributions that use nftables, `iptables` is the `iptables-nft` front
end: the rules are stored in nftables (`table ip filter` and
`table ip6 filter`, and the `mangle` tables for the flow analysis) and work alongside a
native nftables rule set or firewalld. Reloading a rule set that starts with
`flush ruleset` removes them; run `tracker-blocker update` again afterwards.

## Installing

On the Linux host, as a user with `sudo`. Debian and Ubuntu also need the
`python3-venv` package.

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

Check that it works with `sudo tracker-blocker status`
([commands.md](commands.md#status)); undo everything with
`sudo tracker-blocker remove`.

The units call `/usr/local/bin/tracker-blocker`, which the symbolic link
above provides.

Without `sudo` rights for a system-wide installation, `uv tool install .` or
`pipx install .` also work; `sudo` then needs the full path:
`sudo "$(command -v tracker-blocker)" update`.

## Automatic updates

The units in [`systemd/`](../systemd) are installed above:

| Unit | Purpose |
| --- | --- |
| `tracker-blocker-update.timer` | Runs `tracker-blocker update --quiet` (`tracker-blocker-update.service`) once a day, at a random time between midnight and 1 a.m.; a run missed while the host was off is made up at the next boot. |
| `tracker-blocker-restore.service` | Loads the saved rule file, `/var/lib/torrent-tracker-blocker/trackers.csv`, and the names file next to it at boot, because iptables rules do not survive a reboot. It starts after the usual firewall managers (nftables, netfilter-persistent, iptables, firewalld, ufw), which may flush the rule set when they start, and is skipped while there is no rule file. |
| `tracker-blocker-analyze.service` | Runs the [flow analysis](flow-analysis.md) daemon. Not enabled above: once the flow analysis is configured, `sudo systemctl enable --now tracker-blocker-analyze.service`, and restart it after every edit of `[flow_analysis]`. |

All three read the [configuration file](configuration.md), so the whitelist,
the additional measures and the flow analysis are set there. For the other
options, for example a tracker list of your own, override the command with
`sudo systemctl edit tracker-blocker-update.service`:

```ini
[Service]
ExecStart=
ExecStart=/usr/local/bin/tracker-blocker update --quiet -i /etc/torrent-tracker-blocker/trackers.txt
```

Failed runs show up in `systemctl --failed` and
`journalctl -u tracker-blocker-update.service`; the daemon logs to
`journalctl -u tracker-blocker-analyze.service`.

The daemon's unit runs it as a temporary unprivileged user with
`CAP_NET_ADMIN` only, and gives it `/run/torrent-tracker-blocker` for its
[stats file](file-formats.md#stats-file); [security.md](security.md#the-flow-analysis-daemon)
says why that is enough.

### Without systemd

Use root's crontab instead:

```cron
0 4 * * * /usr/local/bin/tracker-blocker update --quiet
@reboot /usr/local/bin/tracker-blocker apply --quiet -i /var/lib/torrent-tracker-blocker/trackers.csv
```

## Updating

Install the new version over the old one, then load the rules again, so that
any change to them takes effect:

```sh
cd torrent-tracker-blocker
git pull
sudo /opt/torrent-tracker-blocker/bin/pip install .
sudo tracker-blocker update
```

If a unit in `systemd/` changed, copy it again and run
`sudo systemctl daemon-reload`. If the flow analysis daemon runs, restart it:
`sudo systemctl restart tracker-blocker-analyze.service`. Changes that need
anything else are listed in the [changelog](../CHANGELOG.md).

## Uninstalling

Stop the units first, so that the timer cannot load the rules again, then
remove the rules and the files:

```sh
sudo systemctl disable --now tracker-blocker-update.timer tracker-blocker-restore.service \
    tracker-blocker-analyze.service
sudo tracker-blocker remove
sudo rm /etc/systemd/system/tracker-blocker-*
sudo systemctl daemon-reload
sudo rm /usr/local/bin/tracker-blocker
sudo rm -r /opt/torrent-tracker-blocker /var/lib/torrent-tracker-blocker
```

`remove` deletes the chains and the jumps to them in `filter` and `mangle`,
for IPv4 and IPv6, and nothing else. The configuration file stays in
`/etc/torrent-tracker-blocker/` until you remove it as well.
