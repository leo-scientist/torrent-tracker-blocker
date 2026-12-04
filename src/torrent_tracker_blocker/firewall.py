"""Sync tracker rules and the optional measures into dedicated iptables and ip6tables chains.

Every change to one IP version is one ``iptables-restore --noflush`` run, and
rules outside our chains are never modified. The filter table, where the
blocking rules are, ends up either fully updated or untouched. The flow
analysis has chains of the same names in the mangle table, which come first in
the run and are committed on their own: if the filter table then fails, they
are already updated.
"""

import ipaddress
import logging
import re
import shlex
import shutil
import subprocess
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from itertools import pairwise
from pathlib import Path

from torrent_tracker_blocker.flow.settings import NO_FLOW_ANALYSIS, FlowAnalysis
from torrent_tracker_blocker.measures import NO_MEASURES, Measures, Scope
from torrent_tracker_blocker.names import TrackerName
from torrent_tracker_blocker.rules import TrackerRule

logger = logging.getLogger(__name__)

BUILTIN_CHAINS = ("INPUT", "OUTPUT", "FORWARD")
# iptables limits chain names to 28 characters; the longest suffix is "-forward".
CHAIN_PREFIX_PATTERN = re.compile(r"[A-Za-z0-9_.-]{1,20}")
JUMP_FLAGS = ("-j", "-g")
# Traffic between this host and its own addresses, per built-in chain.
LOCAL_EXEMPTIONS = {"INPUT": "-m addrtype --src-type LOCAL", "OUTPUT": "-m addrtype --dst-type LOCAL"}
# Present whenever the kernel has an IPv6 stack, even if no interface uses it.
IPV6_STACK = Path("/proc/net/if_inet6")
# What gives BitTorrent away in a packet that is not encrypted. Every signature opens the payload,
# so only the start of a packet is searched: --to counts from the IP header and is wide enough
# for IPv6 with TCP options. kmp, unlike bm, also finds a signature that is split between buffers.
SIGNATURE_MATCHES = (
    # Peer handshake, over TCP or uTP.
    '-m string --hex-string "|13|BitTorrent protocol" --algo kmp --to 128',
    # DHT query.
    '-p udp -m string --string "d1:ad2:id20:" --algo kmp --to 64',
    # DHT response. libtorrent puts the BEP 42 "ip" key in front of it, which moves it 26 bytes into
    # an IPv6 payload: 40 + 8 + 26 + 11 = 85.
    '-p udp -m string --string "1:rd2:id20:" --algo kmp --to 85',
    # Connection request to a UDP tracker: the magic number of the protocol and the "connect" action.
    '-p udp -m string --hex-string "|000004172710198000000000|" --algo kmp --to 64',
    # Announce to an HTTP tracker, wherever the parameter stands in the URL.
    '-p tcp -m string --string "info_hash=" --algo kmp --to 512',
)
# uTP connection request (ST_SYN): a UDP payload of exactly 20 bytes, a header without extensions,
# that starts with type 4, version 1 and no extension. The offsets count from the IP header, so each
# IP version has its own rule: the payload starts at 20 + 8 = 28 (IPv4 without options) or 40 + 8 = 48.
# The zero timestamp difference and ack number of the captured SYNs are not required: next to the
# exact length they would hardly prevent a false positive, and clients that were not captured might
# fill them in.
UTP_MATCHES = {
    4: '-p udp -m length --length 48 -m string --hex-string "|4100|" --algo bm --from 28 --to 30',
    6: '-p udp -m length --length 68 -m string --hex-string "|4100|" --algo bm --from 48 --to 50',
}
# The server name in the first message of a TLS connection (ClientHello), with the name type (0, a host
# name) and the two-byte length in front of it, so that tracker.example matches neither nottracker.example
# nor tracker.example.net. The message often takes two segments and the name can stand in either of
# them, up to 1500 bytes in, so the whole of the first packets the client sends is searched: SYN, ACK,
# two segments and one to spare. A name that is split between two segments is missed.
TRACKER_NAME_MATCH = (
    "-p tcp -m tcp --dport {port} -m connbytes --connbytes 0:5 --connbytes-dir original --connbytes-mode packets"
    ' -m string --hex-string "|00{length:04x}|{host}" --algo kmp'
)
# Not DROP: the connection tracker counts a dropped segment too, so a client that sent it again often
# enough would get past the first packets. A reset ends the connection at once.
TRACKER_NAMES_TARGET = "REJECT --reject-with tcp-reset"
# Only connections that are being opened are counted against the limit and dropped: the ones
# that are already established keep working. The limit is per source address.
CONNECTION_LIMIT_MATCH = "-m conntrack --ctstate NEW -m connlimit --connlimit-above {limit} --connlimit-saddr"
# Every measure rule carries a comment that names its measure, which is how status tells the
# measures apart: iptables rewrites the matches themselves when it lists them. Only our own
# chains are searched for it, so the tag needs no chain prefix.
SIGNATURES_TAG = "tracker-blocker:signatures"
CONNECTION_LIMIT_TAG = "tracker-blocker:connection_limit"
UTP_TAG = "tracker-blocker:utp"
TRACKER_NAMES_TAG = "tracker-blocker:tracker_names"
# The chains of the host itself that a measure covers when its scope is not limited to forwarded
# traffic. Connections are limited where they are opened from, so not in INPUT: a limit there
# would cap how many clients a server on this host can have.
SIGNATURE_HOST_CHAINS = ("INPUT", "OUTPUT")
CONNECTION_LIMIT_HOST_CHAINS = ("OUTPUT",)
# The client sends the server name, so INPUT would only see the connections to a server on this host.
TRACKER_NAMES_HOST_CHAINS = ("OUTPUT",)
# Flow analysis: the rules that send the first packets of each connection to the daemon, and keep its
# verdict in the connection mark. They are in the mangle table, not with the others: when no daemon
# listens on the queue, or its queue is full, the kernel lets a queued packet through as if the rule
# had accepted it, which skips the rest of the table. In filter that would skip the user's own rules
# after ours; in mangle it only skips the mangle rules after ours, and filter still sees the packet.
FLOW_ANALYSIS_TABLE = "mangle"
FILTER_TABLE = "filter"
FLOW_ANALYSIS_TAG = "tracker-blocker:flow_analysis"
# The rule that counts the connections found to be BitTorrent.
FLOW_ANALYSIS_BITTORRENT_TAG = "tracker-blocker:flow_analysis:bittorrent"
# The daemon has to see both directions of a connection.
FLOW_ANALYSIS_HOST_CHAINS = ("INPUT", "OUTPUT")
# The heuristic needs the first three payloads of a connection. With the handshake and the
# acknowledgements in between they come within the first 8 packets of both directions together; 4 more
# leave room for retransmissions. Decided connections stop being queued long before.
FLOW_ANALYSIS_PACKETS = 12
# Neither SYN nor SYN-ACK carries a payload. Leaving them out also keeps them from skipping the mangle
# rules after ours, such as MSS clamping, while no daemon runs.
FLOW_ANALYSIS_QUEUE_MATCHES = tuple(
    f"{protocol} -m connbytes --connbytes 0:{FLOW_ANALYSIS_PACKETS} --connbytes-dir both --connbytes-mode packets"
    for protocol in ("-p tcp -m tcp ! --tcp-flags SYN SYN", "-p udp")
)
FLOW_ANALYSIS_QUEUE_TARGET = "NFQUEUE --queue-num {queue} --queue-bypass"
# Drop mode: the filter rules that cut off the connections whose mark says BitTorrent to drop, tagged
# like the rules of the other measures there; they exist while a heuristic is in drop mode. The mangle
# rules have saved the mark by the time filter sees the packet that decided, so that packet goes too.
# TCP gets a reset, as with tracker_names: both ends give up at once instead of resending into the void
# until they time out, and the connection tracker closes the connection instead of keeping it open.
FLOW_ANALYSIS_DROPS = (("-p tcp ", "REJECT --reject-with tcp-reset"), ("", "DROP"))


class FirewallError(Exception):
    """The firewall could not be read or changed."""


@dataclass(frozen=True)
class Family:
    """An IP version and the tools that manage its firewall."""

    ip_version: int
    command: str
    restore_command: str


IPV4 = Family(4, "iptables", "iptables-restore")
IPV6 = Family(6, "ip6tables", "ip6tables-restore")


@dataclass(frozen=True)
class ChainStatus:
    """State of one of our chains as reported by iptables."""

    ip_version: int
    name: str
    rules: int
    dropped_packets: int
    # False when nothing jumps to the chain from its built-in chain, so it sees no traffic.
    is_active: bool
    # Packets dropped by each optional measure; None when the chain does not have it.
    signature_drops: int | None = None
    connection_limit_drops: int | None = None
    utp_drops: int | None = None
    tracker_name_drops: int | None = None
    flow_analysis_drops: int | None = None


@dataclass(frozen=True)
class FlowAnalysisStatus:
    """The flow analysis rules of one IP version, as reported by iptables."""

    ip_version: int
    # Packets that the queue rules sent to the daemon, or let through while none was listening.
    queued_packets: int
    # Connections that the daemon took for BitTorrent.
    bittorrent_connections: int


def chain_name(prefix: str, builtin: str) -> str:
    """Return the name of our chain that a built-in chain jumps to."""
    return f"{prefix}-{builtin.lower()}"


def _own_chains(prefix: str) -> list[str]:
    if not CHAIN_PREFIX_PATTERN.fullmatch(prefix):
        raise FirewallError(f"invalid chain name {prefix!r}: use 1-20 letters, digits, '_', '.' or '-'")
    return [chain_name(prefix, builtin) for builtin in BUILTIN_CHAINS]


def _drop_command(builtin: str, chain: str, rule: TrackerRule) -> str:
    # INPUT sees packets coming from the tracker; OUTPUT/FORWARD see packets going to it.
    address, port = ("-s", "--sport") if builtin == "INPUT" else ("-d", "--dport")
    host = f"{rule.ip}/{ipaddress.ip_address(rule.ip).max_prefixlen}"
    return f"-A {chain} {address} {host} -p {rule.protocol} -m {rule.protocol} {port} {rule.port} -j DROP"


def _jumps_to(line: str, chains: Sequence[str]) -> bool:
    tokens = shlex.split(line)
    return tokens[:1] == ["-A"] and any(flag in JUMP_FLAGS and target in chains for flag, target in pairwise(tokens))


def _delete_jumps(current_rules: str, chains: Sequence[str]) -> list[str]:
    """Commands deleting every existing rule that jumps to one of our chains."""
    return ["-D" + line.removeprefix("-A") for line in current_rules.splitlines() if _jumps_to(line, chains)]


def _scope_builtins(scope: Scope, host_builtins: Sequence[str]) -> tuple[str, ...]:
    """The built-in chains that a measure with this scope applies to."""
    if scope is Scope.OFF:
        return ()

    return ("FORWARD",) if scope is Scope.FORWARD else (*host_builtins, "FORWARD")


def _measure_chains(prefix: str, scope: Scope, host_builtins: Sequence[str]) -> list[str]:
    """Our chains that a measure with this scope adds its rules to."""
    return [chain_name(prefix, builtin) for builtin in _scope_builtins(scope, host_builtins)]


def _measure_drop(chain: str, match: str, tag: str, target: str = "DROP") -> str:
    return f'-A {chain} {match} -m comment --comment "{tag}" -j {target}'


def _tracker_name_match(name: TrackerName) -> str:
    return TRACKER_NAME_MATCH.format(port=name.port, length=len(name.host), host=name.host)


def _measure_commands(
    prefix: str, measures: Measures, ip_version: int, tracker_names: Sequence[TrackerName]
) -> list[str]:
    commands = [
        _measure_drop(chain, match, SIGNATURES_TAG)
        for chain in _measure_chains(prefix, measures.signatures, SIGNATURE_HOST_CHAINS)
        for match in SIGNATURE_MATCHES
    ]
    limit = CONNECTION_LIMIT_MATCH.format(limit=measures.max_connections)
    commands += [
        _measure_drop(chain, limit, CONNECTION_LIMIT_TAG)
        for chain in _measure_chains(prefix, measures.connection_limit, CONNECTION_LIMIT_HOST_CHAINS)
    ]
    commands += [
        _measure_drop(chain, UTP_MATCHES[ip_version], UTP_TAG)
        for chain in _measure_chains(prefix, measures.utp, SIGNATURE_HOST_CHAINS)
    ]
    commands += [
        _measure_drop(chain, _tracker_name_match(name), TRACKER_NAMES_TAG, TRACKER_NAMES_TARGET)
        for chain in _measure_chains(prefix, measures.tracker_names, TRACKER_NAMES_HOST_CHAINS)
        for name in tracker_names
    ]

    return commands


def _bits(bits: int) -> str:
    return f"{bits:#x}/{bits:#x}"


def _flow_analysis_drops(prefix: str, flow_analysis: FlowAnalysis) -> list[str]:
    if not flow_analysis.drops:
        return []

    marks = flow_analysis.marks
    bittorrent = f"-m connmark --mark {_bits(marks.decided | marks.bittorrent | marks.drop)}"

    return [
        _measure_drop(chain, f"{protocol}{bittorrent}", FLOW_ANALYSIS_TAG, target)
        for chain in _measure_chains(prefix, flow_analysis.scope, FLOW_ANALYSIS_HOST_CHAINS)
        for protocol, target in FLOW_ANALYSIS_DROPS
    ]


def _flow_analysis_rules(chain: str, flow_analysis: FlowAnalysis) -> list[str]:
    marks = flow_analysis.marks
    bittorrent = marks.decided | marks.bittorrent
    verdict = bittorrent | marks.drop
    queue = FLOW_ANALYSIS_QUEUE_TARGET.format(queue=flow_analysis.queue)
    rules = [
        # A connection with a final verdict is not queued again.
        (f"-m connmark --mark {_bits(marks.decided)}", FLOW_ANALYSIS_TAG, "RETURN"),
        # Back from the daemon (NF_REPEAT) with a final verdict: keep it in the connection mark.
        (
            f"-m mark --mark {_bits(marks.seen | marks.decided)}",
            FLOW_ANALYSIS_TAG,
            f"CONNMARK --save-mark --nfmask {verdict:#x} --ctmask {verdict:#x}",
        ),
        # Counts the connections found to be BitTorrent, dropped or not; the filter rules drop those that
        # carry the drop bit as well.
        (f"-m mark --mark {_bits(marks.seen | bittorrent)}", FLOW_ANALYSIS_BITTORRENT_TAG, "RETURN"),
        # Judged: on to the rules after ours.
        (f"-m mark --mark {_bits(marks.seen)}", FLOW_ANALYSIS_TAG, "RETURN"),
        *((match, FLOW_ANALYSIS_TAG, queue) for match in FLOW_ANALYSIS_QUEUE_MATCHES),
    ]

    return [_measure_drop(chain, match, tag, target) for match, tag, target in rules]


def _flow_analysis_script(current_rules: str, prefix: str, flow_analysis: FlowAnalysis) -> list[str]:
    """iptables-restore lines for the mangle table: our chains as the flow analysis needs them.

    ``current_rules`` is the output of ``iptables -t mangle -S``. Empty when
    there is nothing to install and nothing of ours to remove.
    """
    chains = _own_chains(prefix)
    builtins = _scope_builtins(flow_analysis.scope, FLOW_ANALYSIS_HOST_CHAINS)
    wanted = [chain_name(prefix, builtin) for builtin in builtins]
    declared = current_rules.splitlines()
    stale = [chain for chain in chains if f"-N {chain}" in declared and chain not in wanted]

    if not wanted and not stale:
        return []

    lines = [f"*{FLOW_ANALYSIS_TABLE}", *(f":{chain} - [0:0]" for chain in wanted)]
    lines += _delete_jumps(current_rules, chains)

    for chain in stale:
        lines += [f"-F {chain}", f"-X {chain}"]

    for builtin, chain in zip(builtins, wanted, strict=True):
        if builtin in LOCAL_EXEMPTIONS:
            lines.append(f"-A {chain} {LOCAL_EXEMPTIONS[builtin]} -j RETURN")

        lines += _flow_analysis_rules(chain, flow_analysis)

    lines += [f"-I {builtin} 1 -j {chain}" for builtin, chain in zip(builtins, wanted, strict=True)]
    lines.append("COMMIT")

    return lines


def build_apply_script(
    current_rules: str,
    prefix: str,
    rules: Sequence[TrackerRule],
    measures: Measures = NO_MEASURES,
    ip_version: int = IPV4.ip_version,
    tracker_names: Sequence[TrackerName] = (),
    flow_analysis: FlowAnalysis = NO_FLOW_ANALYSIS,
    current_mangle_rules: str = "",
) -> str:
    """Build iptables-restore input that replaces our chains with the given rules and measures.

    The script is for the firewall of ``ip_version``: ``current_rules`` is the
    output of its ``iptables -S`` or ``ip6tables -S``, and the rules are of
    that version. ``tracker_names`` are what the tracker_names measure blocks.
    ``current_mangle_rules`` is the listing of the mangle table, where the
    flow analysis has its chains; while a heuristic is in drop mode it adds
    the rules that drop to the filter chains as well.
    """
    chains = _own_chains(prefix)
    lines = [*_flow_analysis_script(current_mangle_rules, prefix, flow_analysis), "*filter"]
    # Declaring a chain creates it, or flushes it if it already exists.
    lines += [f":{chain} - [0:0]" for chain in chains]
    lines += _delete_jumps(current_rules, chains)
    # Whatever the rule file says, never drop traffic between this host and its own addresses.
    lines += [f"-A {chain_name(prefix, builtin)} {match} -j RETURN" for builtin, match in LOCAL_EXEMPTIONS.items()]

    for builtin, chain in zip(BUILTIN_CHAINS, chains, strict=True):
        lines += [_drop_command(builtin, chain, rule) for rule in rules]

    lines += _measure_commands(prefix, measures, ip_version, tracker_names)
    lines += _flow_analysis_drops(prefix, flow_analysis)
    # Jumps go first so that earlier ACCEPT rules cannot bypass the block list.
    lines += [f"-I {builtin} 1 -j {chain}" for builtin, chain in zip(BUILTIN_CHAINS, chains, strict=True)]
    lines.append("COMMIT")

    return "\n".join(lines) + "\n"


def build_remove_script(current_rules: str, prefix: str, current_mangle_rules: str = "") -> str | None:
    """Build iptables-restore input that removes our chains; None if nothing is installed."""
    chains = _own_chains(prefix)
    declared = current_rules.splitlines()
    existing = [chain for chain in chains if f"-N {chain}" in declared]
    commands = _delete_jumps(current_rules, chains)

    for chain in existing:
        commands += [f"-F {chain}", f"-X {chain}"]

    lines = _flow_analysis_script(current_mangle_rules, prefix, NO_FLOW_ANALYSIS)

    if commands:
        lines += ["*filter", *commands, "COMMIT"]

    if not lines:
        return None

    return "\n".join(lines) + "\n"


def _dropped_packets(rules: Iterable[Sequence[str]]) -> int:
    # Counters are printed as "-c PACKETS BYTES".
    return sum(int(tokens[tokens.index("-c") + 1]) for tokens in rules)


def _tag(tokens: Sequence[str]) -> str | None:
    return tokens[tokens.index("--comment") + 1] if "--comment" in tokens else None


def parse_status(verbose_rules: str, prefix: str, ip_version: int) -> list[ChainStatus]:
    """Describe our installed chains from the output of ``iptables -v -S``."""
    lines = [shlex.split(line) for line in verbose_rules.splitlines()]
    statuses: list[ChainStatus] = []

    for builtin, chain in zip(BUILTIN_CHAINS, _own_chains(prefix), strict=True):
        if ["-N", chain] not in lines:
            continue

        own = [tokens for tokens in lines if tokens[:2] == ["-A", chain]]
        drops = [tokens for tokens in own if tokens[-1] == "DROP"]
        signatures = [tokens for tokens in drops if _tag(tokens) == SIGNATURES_TAG]
        limits = [tokens for tokens in drops if _tag(tokens) == CONNECTION_LIMIT_TAG]
        utp = [tokens for tokens in drops if _tag(tokens) == UTP_TAG]
        # Rejected, not dropped.
        tracker_names = [tokens for tokens in own if _tag(tokens) == TRACKER_NAMES_TAG]
        # Rejected (TCP) or dropped.
        flow_analysis = [tokens for tokens in own if _tag(tokens) == FLOW_ANALYSIS_TAG]
        trackers = [tokens for tokens in drops if _tag(tokens) is None]
        statuses.append(
            ChainStatus(
                ip_version=ip_version,
                name=chain,
                rules=len(trackers),
                dropped_packets=_dropped_packets(trackers),
                is_active=any(tokens[:2] == ["-A", builtin] and tokens[-2:] == ["-j", chain] for tokens in lines),
                signature_drops=_dropped_packets(signatures) if signatures else None,
                connection_limit_drops=_dropped_packets(limits) if limits else None,
                utp_drops=_dropped_packets(utp) if utp else None,
                tracker_name_drops=_dropped_packets(tracker_names) if tracker_names else None,
                flow_analysis_drops=_dropped_packets(flow_analysis) if flow_analysis else None,
            )
        )

    return statuses


def _target(tokens: Sequence[str]) -> str | None:
    return tokens[tokens.index("-j") + 1] if "-j" in tokens[:-1] else None


def parse_flow_analysis_status(verbose_mangle_rules: str, prefix: str, ip_version: int) -> FlowAnalysisStatus | None:
    """Describe the flow analysis from the output of ``iptables -t mangle -v -S``; None if it is not installed."""
    chains = _own_chains(prefix)
    own = [
        tokens
        for tokens in map(shlex.split, verbose_mangle_rules.splitlines())
        if len(tokens) > 1 and tokens[0] == "-A" and tokens[1] in chains
    ]
    queues = [tokens for tokens in own if _target(tokens) == "NFQUEUE"]

    if not queues:
        return None

    detections = [tokens for tokens in own if _tag(tokens) == FLOW_ANALYSIS_BITTORRENT_TAG]

    return FlowAnalysisStatus(ip_version, _dropped_packets(queues), _dropped_packets(detections))


def _run(command: list[str], stdin: str | None = None) -> str:
    try:
        result = subprocess.run(command, input=stdin, capture_output=True, text=True, check=True)
    except FileNotFoundError as error:
        raise FirewallError(f"{command[0]} not found: is iptables installed?") from error
    except subprocess.CalledProcessError as error:
        raise FirewallError(f"{command[0]} failed: {error.stderr.strip()}") from error
    return result.stdout


def _ipv6_unavailable_reason() -> str | None:
    if shutil.which(IPV6.command) is None:
        return f"{IPV6.command} is not installed"

    if not IPV6_STACK.exists():
        return "the kernel has no IPv6 support"

    return None


def managed_families() -> list[Family]:
    """Return the IP versions whose firewall can be managed on this host."""
    return [IPV4] if _ipv6_unavailable_reason() else [IPV4, IPV6]


def _current_rules(family: Family, table: str = FILTER_TABLE) -> str:
    return _run([family.command, "-w", "-t", table, "-S"])


def _restore(family: Family, script: str) -> None:
    _run([family.restore_command, "-w", "--noflush"], stdin=script)


def apply_rules(
    prefix: str,
    rules: Sequence[TrackerRule],
    measures: Measures = NO_MEASURES,
    tracker_names: Sequence[TrackerName] = (),
    flow_analysis: FlowAnalysis = NO_FLOW_ANALYSIS,
) -> None:
    """Replace any previously applied rules and measures with the given ones.

    IPv4 and IPv6 are separate transactions, applied in that order. The
    tracker names and the flow analysis apply to both.
    """
    families = managed_families()
    reason = _ipv6_unavailable_reason()

    if reason and any(rule.ip_version == IPV6.ip_version for rule in rules):
        logger.warning("IPv6 trackers are not blocked: %s", reason)

    # Read and build everything first, so that a failure there changes nothing.
    scripts = [
        build_apply_script(
            _current_rules(family),
            prefix,
            [rule for rule in rules if rule.ip_version == family.ip_version],
            measures,
            family.ip_version,
            tracker_names,
            flow_analysis,
            _current_rules(family, FLOW_ANALYSIS_TABLE),
        )
        for family in families
    ]

    for family, script in zip(families, scripts, strict=True):
        _restore(family, script)


def remove_rules(prefix: str) -> bool:
    """Remove our chains and jumps; return False if there was nothing to remove."""
    families = managed_families()
    scripts = [
        build_remove_script(_current_rules(family), prefix, _current_rules(family, FLOW_ANALYSIS_TABLE))
        for family in families
    ]

    for family, script in zip(families, scripts, strict=True):
        if script is not None:
            _restore(family, script)

    return any(script is not None for script in scripts)


def chain_statuses(prefix: str) -> list[ChainStatus]:
    """Status of each installed chain; empty if nothing is installed."""
    return [
        status
        for family in managed_families()
        for status in parse_status(_run([family.command, "-w", "-v", "-S"]), prefix, family.ip_version)
    ]


def flow_analysis_statuses(prefix: str) -> list[FlowAnalysisStatus]:
    """Status of the flow analysis of each IP version that has it installed."""
    listings = [
        (family.ip_version, _run([family.command, "-w", "-t", FLOW_ANALYSIS_TABLE, "-v", "-S"]))
        for family in managed_families()
    ]

    return [
        status
        for ip_version, listing in listings
        if (status := parse_flow_analysis_status(listing, prefix, ip_version)) is not None
    ]
