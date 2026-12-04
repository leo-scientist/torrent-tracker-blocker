"""Build the rule file from tracker lists and load it into the firewall."""

import ipaddress
import logging
from collections.abc import Sequence
from pathlib import Path

from torrent_tracker_blocker.firewall import apply_rules
from torrent_tracker_blocker.flow.settings import NO_FLOW_ANALYSIS, FlowAnalysis
from torrent_tracker_blocker.measures import NO_MEASURES, Measures, Scope
from torrent_tracker_blocker.names import TrackerName, build_names, names_path, read_names, write_names
from torrent_tracker_blocker.parser import build_rules
from torrent_tracker_blocker.rules import (
    InvalidRuleError,
    IpNetwork,
    TrackerRule,
    read_rules,
    without_excluded,
    write_rules,
)
from torrent_tracker_blocker.sources import HTTPS_PREFIX, read_networks, read_source

logger = logging.getLogger(__name__)


def _download(sources: Sequence[str], allow_private: bool) -> tuple[list[TrackerRule], list[TrackerName]]:
    """The rules and the tracker names of every source."""
    rules: list[TrackerRule] = []
    names: list[TrackerName] = []
    for source in sources:
        lines = read_source(source)
        # A remote list is never trusted to name private addresses.
        is_local = not source.startswith(HTTPS_PREFIX)
        rules += build_rules(lines, allow_private=allow_private and is_local)
        names += build_names(lines)
    return list(dict.fromkeys(rules)), sorted(set(names))


def _whitelisted_networks(whitelist: Sequence[str]) -> list[IpNetwork]:
    """Resolve the whitelist: an entry is an address or a range itself, or a list of them to read."""
    networks: list[IpNetwork] = []

    for entry in whitelist:
        try:
            networks.append(ipaddress.ip_network(entry, strict=False))
        except ValueError:
            networks += read_networks(entry)

    return networks


def refresh_rule_file(
    output: Path,
    sources: Sequence[str],
    *,
    whitelist: Sequence[str] = (),
    merge: bool = False,
    allow_private: bool = False,
) -> bool:
    """Write a fresh rule file and the names file next to it; False if there is nothing to block."""
    networks = _whitelisted_networks(whitelist)
    downloaded, names = _download(sources, allow_private)
    rules = without_excluded(downloaded, networks)
    names_file = names_path(output)

    if not rules:
        # Never replace a working list with an empty one, e.g. when DNS is down.
        logger.error("No blockable trackers found; %s not written", output)
        return False

    if merge and output.exists():
        previous = without_excluded(read_rules(output, allow_private), networks)
        rules = list(dict.fromkeys([*previous, *rules]))

    # The whitelist does not apply to names: a name is blocked whatever its address, which is how a
    # tracker behind a whitelisted provider can still be blocked.
    if merge and names_file.exists():
        names = sorted({*read_names(names_file), *names})

    output.parent.mkdir(parents=True, exist_ok=True)
    write_names(names_file, names)
    write_rules(output, rules)
    logger.info("Wrote %d rules to %s and %d tracker names to %s", len(rules), output, len(names), names_file)

    return True


def _tracker_names(rule_file: Path, measures: Measures) -> list[TrackerName]:
    """The names that the tracker_names measure blocks; none, and no names file needed, while it is off."""
    if measures.tracker_names is Scope.OFF:
        return []

    path = names_path(rule_file)

    try:
        names = read_names(path)
    except FileNotFoundError as error:
        # An enabled measure must not silently block nothing.
        raise InvalidRuleError(
            f"{path} not found: tracker_names needs the names file that parse and update write next to {rule_file}"
        ) from error

    if not names:
        logger.warning("No tracker names in %s: tracker_names blocks nothing", path)

    return names


def load_rule_file(
    path: Path,
    chain: str,
    allow_private: bool = False,
    measures: Measures = NO_MEASURES,
    flow_analysis: FlowAnalysis = NO_FLOW_ANALYSIS,
) -> bool:
    """Replace the firewall rules with those from a rule file, the measures and the flow analysis rules.

    False if the file has no rules.
    """
    rules = read_rules(path, allow_private)
    if not rules:
        logger.error("No rules found in %s; firewall not changed", path)
        return False

    apply_rules(chain, rules, measures, _tracker_names(path, measures), flow_analysis)
    logger.info("Applied %d rules to chains %s-*", len(rules), chain)

    return True
