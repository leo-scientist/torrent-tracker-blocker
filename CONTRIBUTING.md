# Contributing

Bug reports and pull requests are welcome. Report security problems as [SECURITY.md](SECURITY.md) describes, not
in an issue. Everyone taking part follows the [code of conduct](CODE_OF_CONDUCT.md). How decisions are made is in
[GOVERNANCE.md](GOVERNANCE.md), and what is in and out of scope in [ROADMAP.md](ROADMAP.md).

Before opening a pull request:

- Read [docs/development.md](docs/development.md): layout, conventions, how the code is tested.
- Keep to the [rules for changing the code](docs/security.md#rules-for-changing-the-code). A change that breaks
  one is not merged, whatever else it adds.
- Add automated tests with every new feature and bug fix: tests that fail without the change. What needs a real
  firewall goes into the integration tests, behind `TRACKER_BLOCKER_INTEGRATION=1`.
- Run `uv run ruff check`, `uv run ruff format --check`, `uv run mypy` and `uv run pytest`; CI runs the same.
  For a change to the firewall rules or the flow analysis, also run `scripts/integration-test.sh`, which CI does
  not ([docs/development.md](docs/development.md#integration-tests)).
- A new measure, heuristic or setting is off by default, and gets a row in the
  [settings table](docs/configuration.md#settings) and in the [risk table](docs/risks.md).
- When behaviour changes, update the document that [docs/INDEX.md](docs/INDEX.md) lists for the file, and add a
  line under *Unreleased* in [CHANGELOG.md](CHANGELOG.md).
- For what tests cannot cover — a real gateway, its clients, systemd — say which rows of the
  [acceptance checklist](docs/development.md#acceptance-checklist) you ran.
- Never attach captures of other people's traffic. Fixtures come from the local swarm of
  `scripts/capture-fixtures.sh` ([docs/development.md](docs/development.md#fixtures)).
