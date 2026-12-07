"""Command line interface."""

import argparse
import logging
import time
from collections.abc import Callable, Sequence
from dataclasses import replace
from pathlib import Path

from torrent_tracker_blocker.blocklist import load_rule_file, refresh_rule_file
from torrent_tracker_blocker.config import DEFAULTS, Config, load_config
from torrent_tracker_blocker.firewall import (
    BUILTIN_CHAINS,
    ChainStatus,
    FirewallError,
    FlowAnalysisStatus,
    chain_statuses,
    flow_analysis_statuses,
    managed_families,
    remove_rules,
)
from torrent_tracker_blocker.flow import daemon
from torrent_tracker_blocker.flow.settings import Mode
from torrent_tracker_blocker.measures import (
    ConfigError,
    Scope,
)
from torrent_tracker_blocker.rules import InvalidRuleError
from torrent_tracker_blocker.sources import SourceError

logger = logging.getLogger(__name__)

DEFAULT_CHAIN = "tracker-blocker"
DEFAULT_OUTPUT = Path("trackers.csv")
# Where `update` keeps the rules, so that they can be restored at boot.
STATE_FILE = Path("/var/lib/torrent-tracker-blocker/trackers.csv")
# Read when it exists, so that `update` and the restore at boot use the same settings.
DEFAULT_CONFIG = Path("/etc/torrent-tracker-blocker/config.toml")
# Command line options that override a measure setting of the configuration file. Flow analysis has
# none: the daemon reads the file too, and an option given to apply alone would let the firewall rules
# and the daemon disagree on the queue and the mark bits.
MEASURE_OPTIONS = ("signatures", "connection_limit", "max_connections", "utp", "tracker_names")
# Public lists of working trackers, refreshed at least daily.
DEFAULT_SOURCES = (
    "https://raw.githubusercontent.com/ngosang/trackerslist/master/trackers_all.txt",
    "https://newtrackon.com/api/live",
)

Handler = Callable[[argparse.Namespace], int]


def _refresh(args: argparse.Namespace, config: Config) -> bool:
    return refresh_rule_file(
        args.output,
        args.input or DEFAULT_SOURCES,
        whitelist=config.whitelist,
        merge=args.merge,
        allow_private=args.allow_private,
    )


def _config(args: argparse.Namespace) -> Config:
    """The configuration file, each setting overridden by its command line option when that is given."""
    path: Path | None = args.config
    if path is None and DEFAULT_CONFIG.exists():
        path = DEFAULT_CONFIG

    config = load_config(path) if path else DEFAULTS
    # Not every command has every option: `parse` takes no measures and `apply` no whitelist.
    measures = {option: value for option in MEASURE_OPTIONS if (value := getattr(args, option, None)) is not None}
    whitelist: list[str] | None = getattr(args, "whitelist", None)

    return Config(
        whitelist=config.whitelist if whitelist is None else tuple(whitelist),
        measures=replace(config.measures, **measures),
        flow_analysis=config.flow_analysis,
    )


def _load(path: Path, args: argparse.Namespace, config: Config) -> int:
    is_loaded = load_rule_file(path, args.chain, args.allow_private, config.measures, config.flow_analysis)

    return 0 if is_loaded else 1


def _parse(args: argparse.Namespace) -> int:
    return 0 if _refresh(args, _config(args)) else 1


def _apply(args: argparse.Namespace) -> int:
    return _load(args.input, args, _config(args))


def _update(args: argparse.Namespace) -> int:
    # Before anything is downloaded: an invalid configuration must not leave a new rule file behind.
    config = _config(args)
    if not _refresh(args, config):
        return 1
    return _load(args.output, args, config)


def _remove(args: argparse.Namespace) -> int:
    if remove_rules(args.chain):
        logger.info("Removed chains %s-*", args.chain)
    else:
        logger.info("Nothing to remove for chains %s-*", args.chain)
    return 0


def _analyze(args: argparse.Namespace) -> int:
    return daemon.run(_config(args).flow_analysis)


def _measure_drops(status: ChainStatus) -> str:
    measures = (
        (status.signature_drops, "by signatures"),
        (status.connection_limit_drops, "by the connection limit"),
        (status.utp_drops, "by uTP"),
        (status.tracker_name_drops, "by tracker names"),
        (status.flow_analysis_drops, "by flow analysis"),
    )
    return "".join(f", {dropped} more {label}" for dropped, label in measures if dropped is not None)


def _status(args: argparse.Namespace) -> int:
    statuses = chain_statuses(args.chain)
    if not statuses:
        print(f"Not installed: no {args.chain}-* chains")
        return 1

    for status in statuses:
        note = "" if status.is_active else " (inactive: nothing jumps to this chain)"
        print(
            f"IPv{status.ip_version} {status.name}: {status.rules} rules, "
            f"{status.dropped_packets} packets dropped{_measure_drops(status)}{note}"
        )

    expected_chains = len(BUILTIN_CHAINS) * len(managed_families())
    is_complete = len(statuses) == expected_chains and all(s.is_active for s in statuses)
    flow_analysis = flow_analysis_statuses(args.chain)
    # The queue rules let everything through while no daemon runs, so a stopped daemon fails the status too.
    is_inspected = _print_flow_analysis(flow_analysis, statuses) if flow_analysis else True

    return 0 if is_complete and is_inspected else 1


def _print_flow_analysis(flow_analysis: Sequence[FlowAnalysisStatus], statuses: Sequence[ChainStatus]) -> bool:
    """Print what the flow analysis rules and the daemon counted; return whether the daemon runs."""
    for queue in flow_analysis:
        is_dropping = any(s.flow_analysis_drops is not None for s in statuses if s.ip_version == queue.ip_version)
        print(
            f"IPv{queue.ip_version} flow analysis in {Mode.DROP if is_dropping else Mode.OBSERVE} mode: "
            f"{queue.queued_packets} packets queued, {queue.bittorrent_connections} connections taken for BitTorrent"
        )

    is_running, state = _daemon_state(daemon.STATS_FILE, time.time())
    print(f"Flow analysis daemon: {state}")

    return is_running


def _daemon_state(path: Path, now: float) -> tuple[bool, str]:
    """Whether the daemon runs, judged by the age of its stats file, and what the file says."""
    try:
        age = now - path.stat().st_mtime
        stats = daemon.read_stats(path)
    except FileNotFoundError:
        return False, f"not running: no {path}"
    except (OSError, ValueError) as error:
        return False, f"unknown: cannot read {path}: {error}"

    is_running = age <= daemon.STATS_STALE_AFTER
    state = "running" if is_running else f"not running: {path} was last written {age:.0f} seconds ago"
    modes = f"encrypted_handshakes {stats.encrypted_handshakes}, peer_behavior {stats.peer_behavior}"
    counters = (
        f"{stats.packets} packets judged, {stats.flows_bittorrent} connections taken for BitTorrent "
        f"({stats.bittorrent_by_plaintext} by plaintext, {stats.bittorrent_by_handshake} by handshake, "
        f"{stats.bittorrent_by_peer_behavior} by peer behavior), {stats.clients_flagged_now} clients flagged now, "
        f"{stats.errors} errors, {stats.overflows} socket overflows"
    )

    return is_running, f"{state}; {modes}; {counters}"


def _add_refresh_arguments(parser: argparse.ArgumentParser, default_output: Path) -> None:
    parser.add_argument(
        "-i",
        "--input",
        action="append",
        metavar="SOURCE",
        help="file or https:// URL with tracker URLs; repeatable "
        "(default: the ngosang/trackerslist and newTrackon public lists)",
    )

    parser.add_argument(
        "-w",
        "--whitelist",
        action="extend",
        nargs="*",
        metavar="ADDRESSES",
        help="what never to block: an IP address, a CIDR range, or a file or https:// URL listing them; "
        "repeatable. Replaces the whitelist of the configuration file; without a value nothing is "
        "whitelisted, which is also the default",
    )

    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=default_output,
        help=f"CSV file to write (default: {default_output})",
    )

    parser.add_argument(
        "-m",
        "--merge",
        action="store_true",
        help="add the new rules to the existing output file instead of replacing it",
    )


def _common_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("-q", "--quiet", action="store_true", help="only print errors")

    return common


def _chain_parser() -> argparse.ArgumentParser:
    chain = argparse.ArgumentParser(add_help=False)
    chain.add_argument(
        "-c",
        "--chain",
        default=DEFAULT_CHAIN,
        help=f"prefix of the iptables chains (default: {DEFAULT_CHAIN})",
    )

    return chain


def _private_parser() -> argparse.ArgumentParser:
    private = argparse.ArgumentParser(add_help=False)
    private.add_argument(
        "--allow-private",
        action="store_true",
        help="accept private addresses (10/8, 172.16/12, 192.168/16, 100.64/10, fc00::/7) "
        "from local files; never from downloaded lists",
    )

    return private


def _config_parser() -> argparse.ArgumentParser:
    config = argparse.ArgumentParser(add_help=False)
    config.add_argument(
        "--config",
        type=Path,
        metavar="FILE",
        help=f"TOML file with the whitelist and the optional measures (default: {DEFAULT_CONFIG}, if it exists)",
    )

    return config


def _measures_parser() -> argparse.ArgumentParser:
    measures = argparse.ArgumentParser(add_help=False)
    measures.add_argument(
        "--signatures",
        type=Scope,
        choices=list(Scope),
        help="drop unencrypted BitTorrent, DHT and tracker packets: in forwarded traffic or in all of it, "
        "the traffic of this host included; overrides the configuration file",
    )
    measures.add_argument(
        "--connection-limit",
        type=Scope,
        choices=list(Scope),
        help="drop the new connections of an address that has more than --max-connections open: "
        "forwarded ones or all, those opened by this host included; overrides the configuration file",
    )
    measures.add_argument(
        "--max-connections",
        type=int,
        metavar="N",
        help="connections that one address may have open; required with a connection limit, unless the "
        "configuration file sets it, which this option overrides",
    )
    measures.add_argument(
        "--utp",
        type=Scope,
        choices=list(Scope),
        help="drop uTP connection requests, encrypted connections included: in forwarded traffic or in all "
        "of it, the traffic of this host included; overrides the configuration file",
    )
    measures.add_argument(
        "--tracker-names",
        type=Scope,
        choices=list(Scope),
        help="reset TLS connections to the host names of HTTPS trackers, which parse and update write next to "
        "the rule file: forwarded ones or all, those opened by this host included; overrides the configuration "
        "file",
    )

    return measures


def _add_commands(commands: "argparse._SubParsersAction[argparse.ArgumentParser]") -> None:
    common = _common_parser()
    chain = _chain_parser()
    private = _private_parser()
    config = _config_parser()
    measures = _measures_parser()

    update = commands.add_parser(
        "update",
        parents=[common, chain, private, config, measures],
        help="download the tracker lists and load them into iptables",
    )
    _add_refresh_arguments(update, STATE_FILE)
    update.set_defaults(handler=_update)

    parse = commands.add_parser(
        "parse",
        parents=[common, private, config],
        help="download the tracker lists and resolve them into a CSV of rules",
    )
    _add_refresh_arguments(parse, DEFAULT_OUTPUT)
    parse.set_defaults(handler=_parse)

    apply = commands.add_parser(
        "apply",
        parents=[common, chain, private, config, measures],
        help="replace the iptables rules with those from a CSV",
    )
    apply.add_argument("-i", "--input", type=Path, required=True, help="CSV file with rules")
    apply.set_defaults(handler=_apply)

    remove = commands.add_parser("remove", parents=[common, chain], help="remove the iptables rules")
    remove.set_defaults(handler=_remove)

    status = commands.add_parser(
        "status", parents=[common, chain], help="show the installed rules and what they dropped"
    )
    status.set_defaults(handler=_status)

    analyze = commands.add_parser(
        "analyze",
        parents=[common, config],
        help="run the flow analysis daemon in the foreground: judge the packets that the rules of the "
        "[flow_analysis] section of the configuration file queue",
    )
    analyze.set_defaults(handler=_analyze)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tracker-blocker",
        description="Block BitTorrent trackers and, optionally, other BitTorrent traffic with iptables",
    )
    _add_commands(parser.add_subparsers(dest="command", required=True))

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the command line interface and return the exit code."""
    args = _build_parser().parse_args(argv)
    logging.basicConfig(format="%(levelname)s: %(message)s")
    logging.getLogger(__package__).setLevel(logging.ERROR if args.quiet else logging.INFO)
    handler: Handler = args.handler

    try:
        return handler(args)
    except (InvalidRuleError, ConfigError, SourceError, FirewallError, OSError) as error:
        logger.error("%s", error)
        return 1
