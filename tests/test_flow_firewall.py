"""The firewall rules of the flow analysis, in the mangle table."""

import shutil
import subprocess
from pathlib import Path

import pytest

from torrent_tracker_blocker import firewall
from torrent_tracker_blocker.firewall import (
    FlowAnalysisStatus,
    build_apply_script,
    build_remove_script,
    parse_flow_analysis_status,
    parse_status,
)
from torrent_tracker_blocker.flow.settings import NO_FLOW_ANALYSIS, FlowAnalysis, Mode
from torrent_tracker_blocker.measures import Measures, Scope
from torrent_tracker_blocker.names import TrackerName
from torrent_tracker_blocker.rules import TrackerRule

RULES = [TrackerRule("tcp", 6969, "46.4.109.148")]
NAMES = [TrackerName("tracker.example.org", 443)]
CLEAN = "-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n"
CLEAN_MANGLE = "-P PREROUTING ACCEPT\n-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n-P POSTROUTING ACCEPT\n"
FORWARD = FlowAnalysis(Scope.FORWARD, encrypted_handshakes=Mode.OBSERVE)
ALL = FlowAnalysis(Scope.ALL, encrypted_handshakes=Mode.OBSERVE, queue=7, mark_mask=0x00000F00)
FORWARD_DROP = FlowAnalysis(Scope.FORWARD, encrypted_handshakes=Mode.DROP)
ALL_DROP = FlowAnalysis(Scope.ALL, peer_behavior=Mode.DROP, peer_threshold=50, queue=7, mark_mask=0x00000F00)
# Every combination of modes in which both heuristics are on.
BOTH = [
    FlowAnalysis(Scope.FORWARD, encrypted_handshakes, peer_behavior, peer_threshold=50)
    for encrypted_handshakes in (Mode.OBSERVE, Mode.DROP)
    for peer_behavior in (Mode.OBSERVE, Mode.DROP)
]
EVERY_MEASURE = Measures(Scope.ALL, Scope.ALL, 100, Scope.ALL, Scope.ALL)
DROP_RULES = """\
-A {chain} -p tcp -m connmark --mark {bits} -m comment --comment "tracker-blocker:flow_analysis" \
-j REJECT --reject-with tcp-reset
-A {chain} -m connmark --mark {bits} -m comment --comment "tracker-blocker:flow_analysis" -j DROP
"""
FLOW_RULES = """\
-A {chain} -m connmark --mark 0x{decided:x}/0x{decided:x} -m comment --comment "tracker-blocker:flow_analysis" -j RETURN
-A {chain} -m mark --mark 0x{seen_decided:x}/0x{seen_decided:x} -m comment --comment "tracker-blocker:flow_analysis" \
-j CONNMARK --save-mark --nfmask 0x{verdict:x} --ctmask 0x{verdict:x}
-A {chain} -m mark --mark 0x{every:x}/0x{every:x} -m comment --comment "tracker-blocker:flow_analysis:bittorrent" \
-j RETURN
-A {chain} -m mark --mark 0x{seen:x}/0x{seen:x} -m comment --comment "tracker-blocker:flow_analysis" -j RETURN
-A {chain} -p tcp -m tcp ! --tcp-flags SYN SYN -m connbytes --connbytes 0:12 --connbytes-dir both --connbytes-mode \
packets -m comment --comment "tracker-blocker:flow_analysis" -j NFQUEUE --queue-num {queue} --queue-bypass
-A {chain} -p udp -m connbytes --connbytes 0:12 --connbytes-dir both --connbytes-mode packets \
-m comment --comment "tracker-blocker:flow_analysis" -j NFQUEUE --queue-num {queue} --queue-bypass
"""
# The mangle table with our chains for the flow analysis in every chain, as iptables lists it.
INSTALLED_MANGLE = (
    CLEAN_MANGLE
    + "-N vpn-input\n-N vpn-output\n-N vpn-forward\n"
    + "-A INPUT -j vpn-input\n-A FORWARD -j vpn-forward\n-A OUTPUT -j vpn-output\n"
    + "-A vpn-forward -m mark --mark 0x1000000/0x1000000 -j RETURN\n"
)


def flow_rules(chain: str, flow_analysis: FlowAnalysis) -> str:
    marks = flow_analysis.marks
    return FLOW_RULES.format(
        chain=chain,
        seen=marks.seen,
        decided=marks.decided,
        seen_decided=marks.seen | marks.decided,
        verdict=marks.decided | marks.bittorrent | marks.drop,
        every=marks.seen | marks.decided | marks.bittorrent,
        queue=flow_analysis.queue,
    )


def test_apply_script_with_flow_analysis_on_forwarded_traffic() -> None:
    script = build_apply_script(CLEAN, "vpn", RULES, flow_analysis=FORWARD, current_mangle_rules=CLEAN_MANGLE)

    assert script == (
        "*mangle\n:vpn-forward - [0:0]\n"
        + flow_rules("vpn-forward", FORWARD)
        + "-I FORWARD 1 -j vpn-forward\nCOMMIT\n"
        + build_apply_script(CLEAN, "vpn", RULES)
    )


def test_apply_script_with_flow_analysis_on_all_traffic() -> None:
    script = build_apply_script(CLEAN, "vpn", RULES, flow_analysis=ALL, current_mangle_rules=CLEAN_MANGLE)

    assert script == (
        "*mangle\n:vpn-input - [0:0]\n:vpn-output - [0:0]\n:vpn-forward - [0:0]\n"
        "-A vpn-input -m addrtype --src-type LOCAL -j RETURN\n"
        + flow_rules("vpn-input", ALL)
        + "-A vpn-output -m addrtype --dst-type LOCAL -j RETURN\n"
        + flow_rules("vpn-output", ALL)
        + flow_rules("vpn-forward", ALL)
        + "-I INPUT 1 -j vpn-input\n-I OUTPUT 1 -j vpn-output\n-I FORWARD 1 -j vpn-forward\nCOMMIT\n"
        + build_apply_script(CLEAN, "vpn", RULES)
    )


def test_the_default_marks_and_queue() -> None:
    script = build_apply_script(CLEAN, "vpn", RULES, flow_analysis=FORWARD)

    assert "-m mark --mark 0x1000000/0x1000000 " in script
    assert "-m connmark --mark 0x2000000/0x2000000 " in script
    assert "--save-mark --nfmask 0xe000000 --ctmask 0xe000000" in script
    assert "-m mark --mark 0x7000000/0x7000000 " in script
    assert script.count("-j NFQUEUE --queue-num 6881 --queue-bypass") == 2


@pytest.mark.parametrize("flow_analysis", [FORWARD, ALL])
@pytest.mark.parametrize("ip_version", [4, 6])
def test_flow_analysis_composes_with_every_other_measure(flow_analysis: FlowAnalysis, ip_version: int) -> None:
    with_flow = build_apply_script(CLEAN, "vpn", RULES, EVERY_MEASURE, ip_version, NAMES, flow_analysis)
    without_flow = build_apply_script(CLEAN, "vpn", RULES, EVERY_MEASURE, ip_version, NAMES)
    mangle, filter_table = with_flow.split("COMMIT\n", 1)

    # The filter table is exactly what it is without the flow analysis, which only adds the mangle table.
    assert filter_table == without_flow
    assert mangle.startswith("*mangle\n")
    assert "tracker-blocker:flow_analysis" not in filter_table


def drop_rules(chain: str, bits: str) -> str:
    return DROP_RULES.format(chain=chain, bits=bits)


def test_drop_mode_on_forwarded_traffic_adds_the_drops_to_the_filter_table() -> None:
    script = build_apply_script(CLEAN, "vpn", RULES, flow_analysis=FORWARD_DROP, current_mangle_rules=CLEAN_MANGLE)
    observe = build_apply_script(CLEAN, "vpn", RULES, flow_analysis=FORWARD, current_mangle_rules=CLEAN_MANGLE)
    jumps = "-I INPUT 1 -j vpn-input\n"

    # The mangle table is the same in both modes.
    assert script == observe.replace(jumps, drop_rules("vpn-forward", "0xe000000/0xe000000") + jumps)


@pytest.mark.parametrize("flow_analysis", BOTH)
def test_the_drops_exist_while_a_heuristic_drops(flow_analysis: FlowAnalysis) -> None:
    script = build_apply_script(CLEAN, "vpn", RULES, flow_analysis=flow_analysis, current_mangle_rules=CLEAN_MANGLE)
    observe = build_apply_script(CLEAN, "vpn", RULES, flow_analysis=FORWARD, current_mangle_rules=CLEAN_MANGLE)
    jumps = "-I INPUT 1 -j vpn-input\n"
    drops = drop_rules("vpn-forward", "0xe000000/0xe000000") if flow_analysis.drops else ""

    # Only the drop bit, which the daemon sets by the mode of what found the connection, tells the modes apart.
    assert script == observe.replace(jumps, drops + jumps)


def test_drop_mode_on_all_traffic_adds_the_drops_to_every_chain() -> None:
    script = build_apply_script(CLEAN, "vpn", RULES, flow_analysis=ALL_DROP, current_mangle_rules=CLEAN_MANGLE)
    mangle, filter_table = script.split("COMMIT\n", 1)
    without_flow = build_apply_script(CLEAN, "vpn", RULES)
    jumps = "-I INPUT 1 -j vpn-input\n"
    drops = "".join(drop_rules(f"vpn-{chain}", "0xe00/0xe00") for chain in ("input", "output", "forward"))

    assert (
        mangle + "COMMIT\n"
        == build_apply_script(CLEAN, "vpn", RULES, flow_analysis=ALL, current_mangle_rules=CLEAN_MANGLE).split(
            "COMMIT\n", 1
        )[0]
        + "COMMIT\n"
    )
    assert filter_table == without_flow.replace(jumps, drops + jumps)


@pytest.mark.parametrize("flow_analysis", [FORWARD_DROP, ALL_DROP])
@pytest.mark.parametrize("ip_version", [4, 6])
def test_drop_mode_composes_with_every_other_measure(flow_analysis: FlowAnalysis, ip_version: int) -> None:
    with_flow = build_apply_script(CLEAN, "vpn", RULES, EVERY_MEASURE, ip_version, NAMES, flow_analysis)
    without_flow = build_apply_script(CLEAN, "vpn", RULES, EVERY_MEASURE, ip_version, NAMES)
    filter_table = with_flow.split("COMMIT\n", 1)[1]
    lines = filter_table.splitlines()
    drops = [line for line in lines if "tracker-blocker:flow_analysis" in line]

    # The other rules stay as they are; the drops come after them, just before the jumps.
    assert [line for line in lines if line not in drops] == without_flow.splitlines()
    assert lines.index(drops[0]) == lines.index("-I INPUT 1 -j vpn-input") - len(drops)
    assert len(drops) == 2 * (1 if flow_analysis.scope is Scope.FORWARD else 3)


def test_drop_mode_leaves_nothing_behind_once_flow_analysis_is_off() -> None:
    script = build_apply_script(
        CLEAN,
        "vpn",
        RULES,
        flow_analysis=FlowAnalysis(encrypted_handshakes=Mode.DROP),
        current_mangle_rules=CLEAN_MANGLE,
    )

    assert script == build_apply_script(CLEAN, "vpn", RULES)


def test_the_drops_of_the_flow_analysis_are_no_tracker_rules_for_status() -> None:
    script = build_apply_script(CLEAN, "vpn", RULES, flow_analysis=FORWARD_DROP)
    listing = CLEAN + "-N vpn-input\n-N vpn-output\n-N vpn-forward\n"
    listing += "".join(
        line.replace(" -j ", " -c 5 300 -j ", 1) + "\n"
        for line in script.split("*filter\n")[1].splitlines()
        if line.startswith("-A vpn-forward")
    )

    [_, _, forward] = parse_status(listing, "vpn", 4)

    assert (forward.rules, forward.dropped_packets) == (1, 5)


def counted(script_lines: str, chain: str, packets: int) -> str:
    """The rules of one chain as ``iptables -v -S`` lists them, each with the given packet count."""
    return "".join(
        line.replace(" -j ", f" -c {packets} {packets * 60} -j ", 1) + "\n"
        for line in script_lines.splitlines()
        if line.startswith(f"-A {chain} ")
    )


@pytest.mark.parametrize("flow_analysis", [FORWARD_DROP, ALL_DROP])
def test_status_counts_what_the_drops_of_the_flow_analysis_cut_off(flow_analysis: FlowAnalysis) -> None:
    script = build_apply_script(CLEAN, "vpn", RULES, EVERY_MEASURE, flow_analysis=flow_analysis)
    filter_rules = script.split("*filter\n")[1]
    listing = CLEAN + "-N vpn-input\n-N vpn-output\n-N vpn-forward\n" + counted(filter_rules, "vpn-forward", 4)

    [_, _, forward] = parse_status(listing, "vpn", 4)

    # Both drop rules, the one that rejects TCP and the one that drops the rest.
    assert forward.flow_analysis_drops == 8
    assert (forward.signature_drops, forward.tracker_name_drops) == (4 * 5, None)


def test_status_has_no_flow_analysis_drops_in_observe_mode() -> None:
    script = build_apply_script(CLEAN, "vpn", RULES, flow_analysis=FORWARD)
    filter_rules = script.split("*filter\n")[1]
    listing = CLEAN + "-N vpn-input\n-N vpn-output\n-N vpn-forward\n" + counted(filter_rules, "vpn-forward", 4)

    assert [status.flow_analysis_drops for status in parse_status(listing, "vpn", 4)] == [None, None, None]


@pytest.mark.parametrize("flow_analysis", [FORWARD, ALL])
def test_flow_analysis_status_counts_the_queued_packets_and_the_detections(flow_analysis: FlowAnalysis) -> None:
    chains = ["vpn-forward"] if flow_analysis.scope is Scope.FORWARD else ["vpn-input", "vpn-output", "vpn-forward"]
    script = build_apply_script(CLEAN, "vpn", RULES, flow_analysis=flow_analysis, current_mangle_rules=CLEAN_MANGLE)
    mangle_rules = script.split("*filter\n")[0]
    listing = CLEAN_MANGLE + "".join(f"-N {chain}\n" for chain in chains)
    listing += "".join(counted(mangle_rules, chain, 3) for chain in chains)

    # Every chain has two queue rules and one that counts the detections.
    assert parse_flow_analysis_status(listing, "vpn", 6) == FlowAnalysisStatus(6, 6 * len(chains), 3 * len(chains))


def test_flow_analysis_status_ignores_the_chains_of_others() -> None:
    script = build_apply_script(CLEAN, "vpn", RULES, flow_analysis=FORWARD, current_mangle_rules=CLEAN_MANGLE)
    listing = CLEAN_MANGLE + "-N vpn-forward\n-N other-forward\n"
    listing += counted(script.split("*filter\n")[0], "vpn-forward", 1)
    listing += counted(script.split("*filter\n")[0].replace("vpn-forward", "other-forward"), "other-forward", 9)

    assert parse_flow_analysis_status(listing, "vpn", 4) == FlowAnalysisStatus(4, 2, 1)


def test_flow_analysis_status_without_flow_analysis() -> None:
    assert parse_flow_analysis_status(CLEAN_MANGLE, "vpn", 4) is None
    # A chain of ours with no queue rule in it, such as one left behind by a failed update.
    assert parse_flow_analysis_status(CLEAN_MANGLE + "-N vpn-forward\n", "vpn", 4) is None


def test_flow_analysis_statuses_read_the_mangle_table_of_each_ip_version(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    script = build_apply_script(CLEAN, "vpn", RULES, flow_analysis=FORWARD, current_mangle_rules=CLEAN_MANGLE)
    listing = CLEAN_MANGLE + "-N vpn-forward\n" + counted(script.split("*filter\n")[0], "vpn-forward", 2)
    commands: list[list[str]] = []

    def run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        commands.append(command)
        return subprocess.CompletedProcess(command, 0, stdout=listing if command[0] == "iptables" else CLEAN_MANGLE)

    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.setattr(shutil, "which", lambda command: f"/usr/sbin/{command}")
    ipv6_stack = tmp_path / "if_inet6"
    ipv6_stack.touch()
    monkeypatch.setattr(firewall, "IPV6_STACK", ipv6_stack)

    assert firewall.flow_analysis_statuses("vpn") == [FlowAnalysisStatus(4, 4, 2)]
    assert commands == [
        ["iptables", "-w", "-t", "mangle", "-v", "-S"],
        ["ip6tables", "-w", "-t", "mangle", "-v", "-S"],
    ]


def test_apply_script_leaves_the_mangle_table_alone_while_flow_analysis_is_off() -> None:
    script = build_apply_script(CLEAN, "vpn", RULES, flow_analysis=NO_FLOW_ANALYSIS, current_mangle_rules=CLEAN_MANGLE)

    assert script == build_apply_script(CLEAN, "vpn", RULES)
    assert "mangle" not in script


def test_apply_script_removes_the_flow_analysis_that_was_turned_off() -> None:
    script = build_apply_script(CLEAN, "vpn", RULES, current_mangle_rules=INSTALLED_MANGLE)

    assert script == (
        "*mangle\n-D INPUT -j vpn-input\n-D FORWARD -j vpn-forward\n-D OUTPUT -j vpn-output\n"
        "-F vpn-input\n-X vpn-input\n-F vpn-output\n-X vpn-output\n-F vpn-forward\n-X vpn-forward\nCOMMIT\n"
        + build_apply_script(CLEAN, "vpn", RULES)
    )


def test_apply_script_removes_the_chains_that_a_narrower_scope_no_longer_needs() -> None:
    script = build_apply_script(CLEAN, "vpn", RULES, flow_analysis=FORWARD, current_mangle_rules=INSTALLED_MANGLE)

    assert script.startswith(
        "*mangle\n:vpn-forward - [0:0]\n-D INPUT -j vpn-input\n-D FORWARD -j vpn-forward\n-D OUTPUT -j vpn-output\n"
        "-F vpn-input\n-X vpn-input\n-F vpn-output\n-X vpn-output\n" + flow_rules("vpn-forward", FORWARD)
    )


def test_remove_script_covers_the_mangle_table() -> None:
    assert build_remove_script(CLEAN, "vpn", INSTALLED_MANGLE) == (
        "*mangle\n-D INPUT -j vpn-input\n-D FORWARD -j vpn-forward\n-D OUTPUT -j vpn-output\n"
        "-F vpn-input\n-X vpn-input\n-F vpn-output\n-X vpn-output\n-F vpn-forward\n-X vpn-forward\nCOMMIT\n"
    )
    assert build_remove_script(CLEAN, "vpn", CLEAN_MANGLE) is None


def test_the_flow_analysis_rules_are_no_tracker_rules_for_status() -> None:
    listing = CLEAN + "-N vpn-input\n-N vpn-output\n-N vpn-forward\n-A FORWARD -c 9 9 -j vpn-forward\n"
    listing += "".join(
        line.replace(" -j ", " -c 5 300 -j ", 1) + "\n" for line in flow_rules("vpn-forward", FORWARD).splitlines()
    )

    [_, _, forward] = parse_status(listing, "vpn", 4)

    assert (forward.rules, forward.dropped_packets, forward.signature_drops) == (0, 0, None)


def test_apply_rules_reads_and_writes_the_mangle_table(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    calls: list[tuple[list[str], str | None]] = []

    def run(command: list[str], input: str | None = None, **kwargs: object) -> subprocess.CompletedProcess[str]:
        calls.append((command, input))
        listing = CLEAN_MANGLE if "mangle" in command else CLEAN
        return subprocess.CompletedProcess(command, 0, stdout=listing if "-S" in command else "", stderr="")

    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.setattr(firewall, "IPV6_STACK", tmp_path / "missing")

    firewall.apply_rules("vpn", RULES, flow_analysis=FORWARD)
    assert [command for command, _ in calls[:2]] == [
        ["iptables", "-w", "-t", "filter", "-S"],
        ["iptables", "-w", "-t", "mangle", "-S"],
    ]
    assert calls[2][1] == build_apply_script(CLEAN, "vpn", RULES, flow_analysis=FORWARD)
