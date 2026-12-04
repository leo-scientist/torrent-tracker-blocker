"""The configuration file: the addresses that are never blocked and the optional measures."""

import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

from torrent_tracker_blocker.flow.settings import NO_FLOW_ANALYSIS, FlowAnalysis, Mode
from torrent_tracker_blocker.measures import NO_MEASURES, ConfigError, Measures, Scope

# Sections and the options each of them accepts.
SECTIONS = {
    "signatures": ("scope",),
    "connection_limit": ("scope", "max_connections"),
    "utp": ("scope",),
    "tracker_names": ("scope",),
    "flow_analysis": (
        "scope",
        "encrypted_handshakes",
        "peer_behavior",
        "peer_threshold",
        "queue",
        "mark_mask",
        "log_flows",
    ),
}
# The options of [flow_analysis] that FlowAnalysis checks itself.
FLOW_ANALYSIS_VALUES = ("peer_threshold", "queue", "mark_mask", "log_flows")
# What to write instead of an option that is not one.
OPTION_HINTS = {
    ("flow_analysis", "mode"): 'each heuristic has a mode of its own, such as encrypted_handshakes = "drop"'
}


@dataclass(frozen=True)
class Config:
    """Everything the configuration file can set; what it leaves out stays at its default."""

    # Addresses, ranges and lists of them (local files or https:// URLs) that never get a blocking rule.
    whitelist: tuple[str, ...] = ()
    measures: Measures = NO_MEASURES
    # Only set here, never on the command line: the daemon and the firewall rules must agree on it.
    flow_analysis: FlowAnalysis = NO_FLOW_ANALYSIS


DEFAULTS = Config()


def _whitelist(document: dict[str, Any]) -> tuple[str, ...]:
    entries: object = document.get("whitelist", [])

    if isinstance(entries, list):
        items = cast("list[object]", entries)
        whitelist = tuple(item for item in items if isinstance(item, str) and item.strip())

        if len(whitelist) == len(items):
            return whitelist

    raise ConfigError(f"whitelist must be a list of addresses, ranges, files or https:// URLs, not {entries!r}")


def _scope(section: dict[str, Any], name: str) -> Scope:
    value = section.get("scope", Scope.OFF.value)

    if not isinstance(value, str) or value not in list(Scope):
        raise ConfigError(f'scope in [{name}] must be "off", "forward" or "all", not {value!r}')

    return Scope(value)


def _mode(section: dict[str, Any], name: str) -> Mode:
    value = section.get(name, Mode.OFF.value)
    expected = f'{name} in [flow_analysis] must be "off", "observe" or "drop"'

    # Switches are true or false elsewhere; a heuristic needs one more value.
    if isinstance(value, bool):
        raise ConfigError(f'{expected}, not {str(value).lower()}: "observe" counts what it finds, "drop" drops it too')

    if not isinstance(value, str) or value not in list(Mode):
        raise ConfigError(f"{expected}, not {value!r}")

    return Mode(value)


def _flow_analysis(section: dict[str, Any]) -> FlowAnalysis:
    return FlowAnalysis(
        scope=_scope(section, "flow_analysis"),
        encrypted_handshakes=_mode(section, "encrypted_handshakes"),
        peer_behavior=_mode(section, "peer_behavior"),
        **{option: section[option] for option in FLOW_ANALYSIS_VALUES if option in section},
    )


def _parse(document: dict[str, Any]) -> Config:
    sections = {name: section for name, section in document.items() if name != "whitelist"}

    for name, section in sections.items():
        # A typo must not silently leave a measure off.
        if name not in SECTIONS:
            raise ConfigError(f"unknown section or option {name!r}")

        if not isinstance(section, dict):
            raise ConfigError(f"{name!r} must be a section: [{name}]")

        unknown = set(cast("dict[str, object]", section)) - set(SECTIONS[name])

        if unknown:
            option = min(unknown)
            hint = OPTION_HINTS.get((name, option))
            raise ConfigError(f"unknown option {option!r} in [{name}]" + (f": {hint}" if hint else ""))

    signatures = sections.get("signatures", {})
    connection_limit = sections.get("connection_limit", {})

    return Config(
        whitelist=_whitelist(document),
        measures=Measures(
            signatures=_scope(signatures, "signatures"),
            connection_limit=_scope(connection_limit, "connection_limit"),
            max_connections=connection_limit.get("max_connections"),
            utp=_scope(sections.get("utp", {}), "utp"),
            tracker_names=_scope(sections.get("tracker_names", {}), "tracker_names"),
        ),
        flow_analysis=_flow_analysis(sections.get("flow_analysis", {})),
    )


def load_config(path: Path) -> Config:
    """Read the configuration from a TOML file."""
    try:
        with path.open("rb") as file:
            return _parse(tomllib.load(file))

    # Covers invalid TOML, text that is not UTF-8 and our own ConfigError.
    except ValueError as error:
        raise ConfigError(f"{path}: {error}") from error
