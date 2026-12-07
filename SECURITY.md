# Security policy

## Supported versions

Only the latest release gets fixes. Update as
[docs/installation.md](docs/installation.md#updating) describes.

## Reporting a vulnerability

Report it privately, not in a public issue, through
[GitHub's private vulnerability reporting](https://github.com/leo-scientist/torrent-tracker-blocker/security/advisories/new)
(the **Security** tab, **Report a vulnerability**).

Include:

- the version (`/opt/torrent-tracker-blocker/bin/pip show torrent-tracker-blocker`, or the commit you installed
  from), the distribution, the kernel version, and the iptables version and backend (`iptables --version`);
- the steps that show the problem: the list, configuration or packets involved;
- what someone gains by it: a local or private address blocked, the host cut off, rules outside the tool's chains
  changed, the daemon crashed or made to drop clean traffic, an address written where it should not be.

Leave out real client addresses and captures of other people's traffic.

## What happens to a report

1. **Acknowledgement** within 14 days, in the advisory.
2. **Assessment.** The maintainer reproduces the problem and says whether it is a vulnerability and how severe it
   is. If it is not one, the advisory says why and is closed.
3. **Fix**, prepared in the advisory's private fork, with a test that fails without it. You are invited to check
   it.
4. **Release** with the fix, then **disclosure**: the advisory is published, with a CVE requested from GitHub, and
   the release notes point to it.
5. **Credit**: the advisory and the release notes name you as the reporter, unless you prefer otherwise.

The report stays private until step 4. If a fix takes longer than 90 days, the maintainer tells you why and agrees
a date with you.

## Scope

[docs/security.md](docs/security.md) lists what a tracker list, a whitelist, a packet and the configuration can and
cannot do. A report that shows a way around something that document claims is in scope.

Out of scope:

- What a list can do by design: block any other public address and port, or, with `tracker_names` on, any HTTPS
  site it names ([docs/security.md](docs/security.md#what-a-list-can-still-do)).
- False positives and misses of the measures and heuristics, which [docs/risks.md](docs/risks.md) describes. They
  are welcome as an issue.
- Traffic that goes through uninspected while the flow analysis daemon does not run or falls behind: it fails
  open on purpose ([docs/flow-analysis.md](docs/flow-analysis.md#fail-open)).
- Anyone who can already write the configuration file or run commands as root.
