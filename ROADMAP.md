# Roadmap

What the project intends to do, and what it will not do. The tool is meant
to stay small: one command, the standard library and iptables.

## Planned

- **Keep up with Python, iptables and the kernel.** Test each new Python
  release and each iptables backend change, and fix what they break.
- **Keep the tracker sources working.** Follow the default lists if they
  move, change their format or stop being maintained.
- **Fix reported bugs and vulnerabilities**, each with a test, as
  [SECURITY.md](SECURITY.md) and [CONTRIBUTING.md](CONTRIBUTING.md) describe.
- **Keep the measures and heuristics honest.** When a client changes what
  its packets look like, or a false positive is reported, capture it again
  ([development.md](docs/development.md#fixtures)) and update the rules, the
  [risk table](docs/risks.md) and the measurements.

## Considered, if asked for

- A native nftables backend, instead of the `iptables-nft` front end.

## Not planned

- Kernel modules or deep packet inspection engines, such as `xt_ndpi`,
  Suricata or Snort rule sets.
- Third-party runtime dependencies.
- Firewalls other than Linux netfilter: Windows, macOS, BSD.
- Blocking that is on by default beyond the tracker lists, or a default
  whitelist of providers ([risks.md](docs/risks.md)).
- Storing or reporting the addresses of the clients whose traffic is
  inspected, beyond `log_flows`
  ([flow-analysis.md](docs/flow-analysis.md#privacy)).
