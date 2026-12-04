"""The command line side of the flow analysis: the analyze command and the rules that apply installs."""

import logging
from pathlib import Path

import pytest

from torrent_tracker_blocker import blocklist, cli
from torrent_tracker_blocker.flow import daemon
from torrent_tracker_blocker.flow.settings import NO_FLOW_ANALYSIS, FlowAnalysis, Mode
from torrent_tracker_blocker.measures import Measures, Scope
from torrent_tracker_blocker.names import TrackerName
from torrent_tracker_blocker.rules import TrackerRule

FLOW_CONFIG = '[flow_analysis]\nscope = "forward"\nencrypted_handshakes = "observe"\nqueue = 12\n'
FLOW_ANALYSIS = FlowAnalysis(Scope.FORWARD, encrypted_handshakes=Mode.OBSERVE, queue=12)


@pytest.fixture(autouse=True)
def default_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Keep the configuration of the machine out of the tests; the returned file does not exist."""
    path = tmp_path / "etc" / "config.toml"
    path.parent.mkdir()
    monkeypatch.setattr(cli, "DEFAULT_CONFIG", path)
    return path


@pytest.fixture
def started(monkeypatch: pytest.MonkeyPatch) -> list[FlowAnalysis]:
    """The settings of every daemon that analyze starts."""
    calls: list[FlowAnalysis] = []

    def run(flow_analysis: FlowAnalysis) -> int:
        calls.append(flow_analysis)
        return 0

    monkeypatch.setattr(daemon, "run", run)
    return calls


@pytest.fixture
def applied(monkeypatch: pytest.MonkeyPatch) -> list[FlowAnalysis]:
    """The flow analysis of every firewall update."""
    calls: list[FlowAnalysis] = []

    def apply_rules(
        chain: str, rules: list[TrackerRule], measures: Measures, names: list[TrackerName], flow: FlowAnalysis
    ) -> None:
        calls.append(flow)

    monkeypatch.setattr(blocklist, "apply_rules", apply_rules)
    return calls


def test_analyze_runs_the_daemon_with_the_default_configuration_file(
    default_config: Path, started: list[FlowAnalysis]
) -> None:
    default_config.write_text(FLOW_CONFIG)

    assert cli.main(["analyze"]) == 0
    assert started == [FLOW_ANALYSIS]


def test_analyze_reads_another_configuration_file(tmp_path: Path, started: list[FlowAnalysis]) -> None:
    (tmp_path / "other.toml").write_text(FLOW_CONFIG)

    assert cli.main(["analyze", "--config", str(tmp_path / "other.toml"), "-q"]) == 0
    assert started == [FLOW_ANALYSIS]


def test_analyze_without_a_configuration_file_does_nothing(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO)

    assert cli.main(["analyze"]) == 0
    assert "Flow analysis is off in the configuration file" in caplog.text


@pytest.mark.parametrize(
    ("content", "message"),
    [
        ('[flow_analysis]\nscope = "forward"\n', "flow_analysis needs a heuristic"),
        ('[flow_analysis]\npeer_behavior = "block"\n', 'must be "off", "observe" or "drop"'),
        ('[flow_analysis]\npeer_behavior = "drop"\n', "peer_behavior needs peer_threshold"),
        ("[flow_analysis]\nqueue = -1\n", "queue must be a whole number"),
    ],
)
def test_analyze_fails_on_an_invalid_configuration(
    default_config: Path, started: list[FlowAnalysis], content: str, message: str, caplog: pytest.LogCaptureFixture
) -> None:
    default_config.write_text(content)

    assert cli.main(["analyze"]) == 1
    assert started == []
    assert message in caplog.text


def test_analyze_reports_a_queue_that_cannot_be_bound(
    default_config: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    def open_socket(timeout: float) -> object:
        raise PermissionError(1, "Operation not permitted")

    default_config.write_text(FLOW_CONFIG)
    monkeypatch.setattr(daemon, "open_socket", open_socket)

    assert cli.main(["analyze"]) == 1
    assert "Operation not permitted" in caplog.text


@pytest.mark.parametrize("option", ["--queue", "--flow-analysis", "--mark-mask", "--signatures"])
def test_analyze_takes_no_setting_on_the_command_line(option: str, capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        cli.main(["analyze", option, "1"])
    assert "unrecognized arguments" in capsys.readouterr().err


@pytest.mark.parametrize("command", ["apply", "update"])
def test_flow_analysis_has_no_command_line_option(command: str, capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        cli.main([command, "-i", "x", "--flow-analysis", "forward"])
    assert "unrecognized arguments" in capsys.readouterr().err


def test_apply_installs_the_flow_analysis_of_the_configuration_file(
    tmp_path: Path, default_config: Path, applied: list[FlowAnalysis]
) -> None:
    (tmp_path / "rules.csv").write_text("tcp,6969,46.4.109.148\n")
    default_config.write_text(FLOW_CONFIG)

    assert cli.main(["apply", "-i", str(tmp_path / "rules.csv"), "--signatures", "all"]) == 0
    assert applied == [FLOW_ANALYSIS]


def test_apply_installs_no_flow_analysis_by_default(tmp_path: Path, applied: list[FlowAnalysis]) -> None:
    (tmp_path / "rules.csv").write_text("tcp,6969,46.4.109.148\n")

    assert cli.main(["apply", "-i", str(tmp_path / "rules.csv")]) == 0
    assert applied == [NO_FLOW_ANALYSIS]
