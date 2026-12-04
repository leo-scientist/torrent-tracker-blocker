"""What `status` shows of the flow analysis: its rules, its daemon and the exit code."""

import os
import time
from pathlib import Path

import pytest

from torrent_tracker_blocker import cli
from torrent_tracker_blocker.firewall import IPV4, IPV6, ChainStatus, FlowAnalysisStatus
from torrent_tracker_blocker.flow import daemon
from torrent_tracker_blocker.flow.daemon import Stats
from torrent_tracker_blocker.flow.settings import Mode

STATS = Stats(
    encrypted_handshakes=Mode.DROP,
    peer_behavior=Mode.OBSERVE,
    packets=18210,
    flows_clean=2093,
    flows_bittorrent=41,
    bittorrent_by_plaintext=12,
    bittorrent_by_handshake=21,
    bittorrent_by_peer_behavior=8,
    clients_flagged=3,
    clients_flagged_now=1,
    errors=2,
    overflows=4,
)
COUNTERS = (
    "encrypted_handshakes drop, peer_behavior observe; 18210 packets judged, 41 connections taken for BitTorrent "
    "(12 by plaintext, 21 by handshake, 8 by peer behavior), 1 clients flagged now, 2 errors, 4 socket overflows"
)
FLOW_ANALYSIS = [FlowAnalysisStatus(4, 2093, 41), FlowAnalysisStatus(6, 120, 0)]


def chains(ip_version: int, flow_analysis_drops: int | None = None) -> list[ChainStatus]:
    return [
        ChainStatus(ip_version, "vpn-input", rules=87, dropped_packets=0, is_active=True),
        ChainStatus(ip_version, "vpn-output", rules=87, dropped_packets=0, is_active=True),
        ChainStatus(
            ip_version,
            "vpn-forward",
            rules=87,
            dropped_packets=5,
            is_active=True,
            flow_analysis_drops=flow_analysis_drops,
        ),
    ]


@pytest.fixture
def stats_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Where status looks for the daemon's stats file; it does not exist."""
    path = tmp_path / "flow-stats.json"
    monkeypatch.setattr(daemon, "STATS_FILE", path)
    return path


@pytest.fixture
def installed(monkeypatch: pytest.MonkeyPatch, stats_file: Path) -> dict[str, list[ChainStatus]]:
    """Every chain installed for IPv4 and IPv6, in observe mode unless the test changes the returned chains."""
    state = {"chains": [*chains(4), *chains(6)]}
    monkeypatch.setattr(cli, "chain_statuses", lambda chain: state["chains"])
    monkeypatch.setattr(cli, "managed_families", lambda: [IPV4, IPV6])
    monkeypatch.setattr(cli, "flow_analysis_statuses", lambda chain: FLOW_ANALYSIS)
    return state


def write_stats(path: Path, age: float = 0) -> None:
    daemon.write_stats(path, STATS)
    written = time.time() - age
    os.utime(path, (written, written))


def test_status_shows_the_flow_analysis_and_its_running_daemon(
    installed: dict[str, list[ChainStatus]], stats_file: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    write_stats(stats_file)

    assert cli.main(["status", "-c", "vpn"]) == 0
    assert capsys.readouterr().out.splitlines()[-3:] == [
        "IPv4 flow analysis in observe mode: 2093 packets queued, 41 connections taken for BitTorrent",
        "IPv6 flow analysis in observe mode: 120 packets queued, 0 connections taken for BitTorrent",
        f"Flow analysis daemon: running; {COUNTERS}",
    ]


def test_status_shows_drop_mode_and_what_the_flow_analysis_dropped(
    installed: dict[str, list[ChainStatus]], stats_file: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    installed["chains"] = [*chains(4, flow_analysis_drops=30), *chains(6, flow_analysis_drops=0)]
    write_stats(stats_file)

    assert cli.main(["status", "-c", "vpn"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert "IPv4 vpn-forward: 87 rules, 5 packets dropped, 30 more by flow analysis" in lines
    assert "IPv4 flow analysis in drop mode: 2093 packets queued, 41 connections taken for BitTorrent" in lines
    assert "IPv6 flow analysis in drop mode: 120 packets queued, 0 connections taken for BitTorrent" in lines


def test_status_fails_while_the_daemon_has_not_written_its_stats_file(
    installed: dict[str, list[ChainStatus]], stats_file: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["status", "-c", "vpn"]) == 1
    assert capsys.readouterr().out.splitlines()[-1] == f"Flow analysis daemon: not running: no {stats_file}"


def test_status_fails_once_the_stats_file_is_stale(
    installed: dict[str, list[ChainStatus]], stats_file: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    write_stats(stats_file, age=daemon.STATS_STALE_AFTER + 60)

    assert cli.main(["status", "-c", "vpn"]) == 1
    assert capsys.readouterr().out.splitlines()[-1] == (
        f"Flow analysis daemon: not running: {stats_file} was last written 75 seconds ago; {COUNTERS}"
    )


def test_status_takes_a_stats_file_within_three_intervals_for_a_running_daemon(
    installed: dict[str, list[ChainStatus]], stats_file: Path
) -> None:
    write_stats(stats_file, age=daemon.STATS_STALE_AFTER - 1)

    assert cli.main(["status", "-c", "vpn"]) == 0


@pytest.mark.parametrize("content", ["", "{", '{"packets": 1}', "[1, 2]"])
def test_status_fails_on_a_stats_file_it_cannot_read(
    installed: dict[str, list[ChainStatus]], stats_file: Path, capsys: pytest.CaptureFixture[str], content: str
) -> None:
    stats_file.write_text(content)

    assert cli.main(["status", "-c", "vpn"]) == 1
    assert (
        capsys.readouterr()
        .out.splitlines()[-1]
        .startswith(f"Flow analysis daemon: unknown: cannot read {stats_file}: ")
    )


def test_status_without_flow_analysis_ignores_a_stats_file_left_behind(
    installed: dict[str, list[ChainStatus]],
    stats_file: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(cli, "flow_analysis_statuses", lambda chain: [])
    write_stats(stats_file, age=3600)

    assert cli.main(["status", "-c", "vpn"]) == 0
    assert "flow analysis" not in capsys.readouterr().out.lower()


def test_status_fails_on_missing_chains_even_while_the_daemon_runs(
    installed: dict[str, list[ChainStatus]], stats_file: Path
) -> None:
    installed["chains"] = chains(4)
    write_stats(stats_file)

    assert cli.main(["status", "-c", "vpn"]) == 1
