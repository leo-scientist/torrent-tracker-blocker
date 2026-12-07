# Configuration

The configuration file and the whitelist.
Code: `config.py`, `measures.py`, `flow/settings.py` in
`src/torrent_tracker_blocker/`.

## The file

Settings that the daily update and the restore at boot must share live in
`/etc/torrent-tracker-blocker/config.toml`, which `update`, `parse`,
`apply` and `analyze` read. The file is optional, and whatever it leaves out
keeps its default:

```toml
# Addresses that never get a blocking rule: here the ranges that Cloudflare
# publishes, a list of your own and a single server.
whitelist = [
    "https://www.cloudflare.com/ips-v4",
    "https://www.cloudflare.com/ips-v6",
    "/etc/torrent-tracker-blocker/whitelist.txt",
    "203.0.113.7",
]

[signatures]
scope = "forward"

[connection_limit]
scope = "forward"
max_connections = 200

[utp]
scope = "forward"

[tracker_names]
scope = "forward"

[flow_analysis]
scope = "forward"
encrypted_handshakes = "drop"
peer_behavior = "observe"
peer_threshold = 100
```

To create the file and put it into effect:

```sh
sudo mkdir -p /etc/torrent-tracker-blocker
sudoedit /etc/torrent-tracker-blocker/config.toml
sudo tracker-blocker update
```

## Settings

| Setting | Command line | Values | Default |
| --- | --- | --- | --- |
| `whitelist` | `-w`, `--whitelist` | Addresses, ranges, files and URLs, see [Whitelist](#whitelist). | Empty |
| `scope` in `[signatures]` | `--signatures` | `"off"`, `"forward"` or `"all"`, see [measures.md](measures.md). | `"off"` |
| `scope` in `[connection_limit]` | `--connection-limit` | `"off"`, `"forward"` or `"all"`. | `"off"` |
| `max_connections` in `[connection_limit]` | `--max-connections` | A whole number from 1 to 4294967295. | None: it must be set once the limit is on. |
| `scope` in `[utp]` | `--utp` | `"off"`, `"forward"` or `"all"`. | `"off"` |
| `scope` in `[tracker_names]` | `--tracker-names` | `"off"`, `"forward"` or `"all"`. | `"off"` |
| `scope` in `[flow_analysis]` | None | `"off"`, `"forward"` or `"all"`, see [flow-analysis.md](flow-analysis.md). | `"off"` |
| `encrypted_handshakes` in `[flow_analysis]` | None | Recognise the encrypted handshake: `"off"`; `"observe"`, count what it finds and drop nothing; or `"drop"`, count and drop. This or `peer_behavior` has to be on once the flow analysis is. | `"off"` |
| `peer_behavior` in `[flow_analysis]` | None | Take a client that talks to too many addresses at once for a BitTorrent client: `"off"`, `"observe"` or `"drop"`. | `"off"` |
| `peer_threshold` in `[flow_analysis]` | None | How many remote addresses a client may talk to within a minute: a whole number from 1 to 500. | None: it must be set once `peer_behavior` is on. |
| `queue` in `[flow_analysis]` | None | The NFQUEUE number, from 0 to 65535, see [flow-analysis.md](flow-analysis.md#queue-and-mark-bits). | `6881` |
| `mark_mask` in `[flow_analysis]` | None | The mark bits that belong to the flow analysis: a 32-bit number with at least 4 bits set, best written in hex. | `0x0f000000` |
| `log_flows` in `[flow_analysis]` | None | `true` or `false`: log the addresses of every connection the daemon decides on, see [flow-analysis.md](flow-analysis.md#privacy). | `false` |

## How the file is read

- `--config FILE` reads another file instead of the default one.
- A command line option overrides the setting of the same name. The flow
  analysis has none: its rules and its daemon must agree on the queue and
  the mark bits, so both read them from the file, and an option given to
  `apply` alone would set them apart.
- `whitelist` has to stand above the first `[section]`. That is how TOML
  works: below a section header it would belong to that section, and is
  rejected there.
- The file has to be valid on its own. A connection limit that is enabled in
  it needs its `max_connections` there too, even if you pass the number on
  the command line. Likewise, `peer_behavior` needs its `peer_threshold`
  unless it is `"off"`.
- An unknown section or option, or a value that cannot be used, fails the
  command before anything is downloaded or changed. The restore at boot
  reads the same file, so run `update` after every edit to see that it is
  accepted. After an edit of `[flow_analysis]`, also restart the daemon.
- The file is trusted as it is: keep it writable by root only
  ([security.md](security.md#the-configuration-file)). The flow analysis
  daemon runs as an unprivileged user, so the file has to stay readable by
  everyone, which is the default.

## Whitelist

Addresses on the whitelist never get a blocking rule, whatever the tracker
lists say. An entry is one of:

- an IPv4 or IPv6 address, such as `203.0.113.7`;
- a CIDR range, such as `198.51.100.0/24` or `2001:db8::/32`;
- a list of them: a local file or an `https://` URL with one address or range
  per line, where `#` starts a comment. Give files by their full path: a
  relative one is looked up in the directory the command runs in, which under
  systemd is `/`.

The lists are read again on every `update`, so a provider that changes its
ranges is followed automatically. If one of them cannot be read, or has a
line that is neither an address nor a range, the update fails and the
previous rules stay.

The whitelist is empty by default: no provider is built in, and what to spare
is your decision. Two kinds of addresses are worth putting on it:

- **The ranges of content delivery networks.** They serve a huge number of
  unrelated sites from the same addresses, so a rule for a tracker behind one
  makes every site on that address and port unreachable. Many providers
  publish their ranges in the format above; Cloudflare, for example, at
  <https://www.cloudflare.com/ips-v4> and <https://www.cloudflare.com/ips-v6>.
  A provider that publishes them in another format needs a file of your own.
- **The servers the host depends on**, such as DNS resolvers, monitoring and
  your own services, so that no list can ever block them.

`-w`/`--whitelist` sets the whitelist from the command line. It replaces the
configured one, and without a value it whitelists nothing.

The whitelist is applied when the rule file is written, so `apply` loads a
rule file as it is. It only decides which addresses get a tracker rule: the
additional measures recognise BitTorrent by what a packet contains, not by
where it goes. That includes `tracker_names`: the names file is never
whitelisted, so a tracker behind a whitelisted provider can still be blocked
by its name, without cutting off the other sites on its address.
