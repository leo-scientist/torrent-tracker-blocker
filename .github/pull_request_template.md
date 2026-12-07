## What and why

## Checklist

- [ ] Tests added for the new feature or fix
- [ ] `uv run ruff check`, `uv run ruff format --check`, `uv run mypy` and `uv run pytest` pass
- [ ] `scripts/integration-test.sh` passes, if the change touches the firewall rules or the flow analysis
- [ ] No [rule for changing the code](https://github.com/leo-scientist/torrent-tracker-blocker/blob/main/docs/security.md#rules-for-changing-the-code) is broken
- [ ] Docs and `CHANGELOG.md` updated for changed behaviour
- [ ] Acceptance checklist rows run by hand, if the change needs a real gateway, its clients or systemd:
