from itertools import product
from pathlib import Path

import pytest

from torrent_tracker_blocker.config import DEFAULTS, Config, load_config
from torrent_tracker_blocker.flow.settings import (
    DEFAULT_QUEUE,
    MAX_PEER_THRESHOLD,
    NO_FLOW_ANALYSIS,
    FlowAnalysis,
    Marks,
    Mode,
)
from torrent_tracker_blocker.measures import MAX_CONNECTIONS_CEILING, NO_MEASURES, ConfigError, Measures, Scope

SCOPE_COMBINATIONS = list(product(Scope, Scope))
# How the whitelist can be written in the file, and what that means.
WHITELISTS = {
    "": (),
    "whitelist = []\n": (),
    'whitelist = ["10.8.0.5"]\n': ("10.8.0.5",),
    'whitelist = ["https://example.com/ranges.txt", "/etc/own.txt", "2001:db8::/32"]\n': (
        "https://example.com/ranges.txt",
        "/etc/own.txt",
        "2001:db8::/32",
    ),
}


def write_config(tmp_path: Path, content: str | bytes) -> Path:
    path = tmp_path / "config.toml"
    path.write_bytes(content.encode() if isinstance(content, str) else content)
    return path


def test_defaults_whitelist_nothing_and_enable_no_measure() -> None:
    assert Config() == DEFAULTS
    assert DEFAULTS.measures == NO_MEASURES
    assert DEFAULTS.whitelist == ()


@pytest.mark.parametrize(("signatures", "connection_limit"), SCOPE_COMBINATIONS)
@pytest.mark.parametrize("max_connections", [1, 37, MAX_CONNECTIONS_CEILING])
@pytest.mark.parametrize(("utp", "tracker_names"), SCOPE_COMBINATIONS)
@pytest.mark.parametrize("whitelist", WHITELISTS)
def test_load_config_reads_every_combination(
    tmp_path: Path,
    signatures: Scope,
    connection_limit: Scope,
    max_connections: int,
    utp: Scope,
    tracker_names: Scope,
    whitelist: str,
) -> None:
    path = write_config(
        tmp_path,
        f'{whitelist}\n[signatures]\nscope = "{signatures}"\n\n'
        f'[connection_limit]\nscope = "{connection_limit}"\nmax_connections = {max_connections}\n\n'
        f'[utp]\nscope = "{utp}"\n\n[tracker_names]\nscope = "{tracker_names}"\n',
    )

    assert load_config(path) == Config(
        whitelist=WHITELISTS[whitelist],
        measures=Measures(signatures, connection_limit, max_connections, utp, tracker_names),
    )


@pytest.mark.parametrize(
    ("content", "measures"),
    [
        ("", NO_MEASURES),
        ("# nothing is enabled\n", NO_MEASURES),
        ("[signatures]\n", NO_MEASURES),
        ("[connection_limit]\n", NO_MEASURES),
        ('[signatures]\nscope = "forward"\n', Measures(signatures=Scope.FORWARD)),
        ('[connection_limit]\nscope = "off"\n', NO_MEASURES),
        ('[connection_limit]\nscope = "all"\nmax_connections = 5\n', Measures(Scope.OFF, Scope.ALL, 5)),
        ("[connection_limit]\nmax_connections = 50\n", Measures(max_connections=50)),
        ('connection_limit = { scope = "forward", max_connections = 9 }\n', Measures(Scope.OFF, Scope.FORWARD, 9)),
        ("[utp]\n", NO_MEASURES),
        ('[utp]\nscope = "off"\n', NO_MEASURES),
        ('[utp]\nscope = "all"\n', Measures(utp=Scope.ALL)),
        ('utp = { scope = "forward" }\n', Measures(utp=Scope.FORWARD)),
        ("[tracker_names]\n", NO_MEASURES),
        ('[tracker_names]\nscope = "off"\n', NO_MEASURES),
        ('[tracker_names]\nscope = "all"\n', Measures(tracker_names=Scope.ALL)),
        ('tracker_names = { scope = "forward" }\n', Measures(tracker_names=Scope.FORWARD)),
    ],
)
def test_load_config_leaves_what_is_not_configured_at_its_default(
    tmp_path: Path, content: str, measures: Measures
) -> None:
    assert load_config(write_config(tmp_path, content)) == Config(measures=measures)


@pytest.mark.parametrize(
    ("content", "message"),
    [
        ('scope = "all"\n', "unknown section or option 'scope'"),
        ('whitelists = ["10.8.0.5"]\n', "unknown section or option 'whitelists'"),
        ('[signature]\nscope = "all"\n', "unknown section or option 'signature'"),
        ("[trackers]\nmerge = true\n", "unknown section or option 'trackers'"),
        ('signatures = "all"\n', r"'signatures' must be a section: \[signatures\]"),
        ("connection_limit = 200\n", r"'connection_limit' must be a section"),
        ('[signatures]\nscop = "all"\n', r"unknown option 'scop' in \[signatures\]"),
        ("[signatures]\nmax_connections = 5\n", r"unknown option 'max_connections' in \[signatures\]"),
        ('[signatures]\nwhitelist = ["10.8.0.5"]\n', r"unknown option 'whitelist' in \[signatures\]"),
        ("[connection_limit]\nmax = 5\n", r"unknown option 'max' in \[connection_limit\]"),
        ('[signatures]\nscope = "everything"\n', r"scope in \[signatures\] must be .* not 'everything'"),
        ('[signatures]\nscope = "ALL"\n', r"scope in \[signatures\] must be .* not 'ALL'"),
        ('[signatures]\nscope = ""\n', r"scope in \[signatures\] must be .* not ''"),
        ("[signatures]\nscope = true\n", r"scope in \[signatures\] must be .* not True"),
        ("[signatures]\nscope = 1\n", r"scope in \[signatures\] must be .* not 1"),
        ('[signatures]\nscope = ["all"]\n', r"scope in \[signatures\] must be"),
        ('[connection_limit]\nscope = "on"\n', r"scope in \[connection_limit\] must be .* not 'on'"),
        ('[uTP]\nscope = "all"\n', "unknown section or option 'uTP'"),
        ('utp = "all"\n', r"'utp' must be a section: \[utp\]"),
        ("[utp]\nmax_connections = 5\n", r"unknown option 'max_connections' in \[utp\]"),
        ('[utp]\nscope = "on"\n', r"scope in \[utp\] must be .* not 'on'"),
        ("[utp]\nscope = true\n", r"scope in \[utp\] must be .* not True"),
        ('[tracker-names]\nscope = "all"\n', "unknown section or option 'tracker-names'"),
        ('tracker_names = "all"\n', r"'tracker_names' must be a section: \[tracker_names\]"),
        ('[tracker_names]\nnames = ["tracker.example.org"]\n', r"unknown option 'names' in \[tracker_names\]"),
        ('[tracker_names]\nscope = "on"\n', r"scope in \[tracker_names\] must be .* not 'on'"),
        ('[connection_limit]\nscope = "forward"\n', "connection_limit needs max_connections"),
        ('[connection_limit]\nscope = "all"\n', "connection_limit needs max_connections"),
        (
            "[connection_limit]\nmax_connections = 0\n",
            "max_connections must be a whole number from 1 to 4294967295, not 0",
        ),
        ("[connection_limit]\nmax_connections = -5\n", "max_connections must be .* not -5"),
        ("[connection_limit]\nmax_connections = 4294967296\n", "max_connections must be .* not 4294967296"),
        ('[connection_limit]\nmax_connections = "200"\n', "max_connections must be .* not '200'"),
        ("[connection_limit]\nmax_connections = 1.5\n", "max_connections must be .* not 1.5"),
        ("[connection_limit]\nmax_connections = true\n", "max_connections must be .* not True"),
        ('whitelist = "10.8.0.5"\n', "whitelist must be a list of .* not '10.8.0.5'"),
        ("whitelist = true\n", "whitelist must be a list of .* not True"),
        ("whitelist = [1, 2]\n", "whitelist must be a list of"),
        ('whitelist = ["10.8.0.5", ""]\n', "whitelist must be a list of"),
        ('whitelist = ["  "]\n', "whitelist must be a list of"),
        ('whitelist = [["10.8.0.5"]]\n', "whitelist must be a list of"),
        ("[whitelist]\naddresses = []\n", "whitelist must be a list of"),
        ("[signatures\n", "config.toml: "),
        ('[signatures]\nscope = "all"\nscope = "off"\n', "config.toml: "),
        (b'[signatures]\nscope = "\xff"\n', "config.toml: "),
    ],
)
def test_load_config_rejects_an_invalid_file(tmp_path: Path, content: str | bytes, message: str) -> None:
    path = write_config(tmp_path, content)

    with pytest.raises(ConfigError, match=message) as error:
        load_config(path)
    assert str(error.value).startswith(f"{path}: ")


def test_load_config_reports_a_missing_file(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        load_config(tmp_path / "missing.toml")


FLOW_ANALYSIS_ON = FlowAnalysis(Scope.FORWARD, encrypted_handshakes=Mode.OBSERVE)
HEURISTICS = 'set encrypted_handshakes, peer_behavior or both to "observe" or "drop"'
THRESHOLD = "to how many remote addresses a client may talk at once"
MODES = '"off", "observe" or "drop"'
MEANINGS = '"observe" counts what it finds, "drop" drops it too'


def heuristics(encrypted_handshakes: Mode, peer_behavior: Mode) -> str:
    return f'encrypted_handshakes = "{encrypted_handshakes}"\npeer_behavior = "{peer_behavior}"\n'


@pytest.mark.parametrize(
    ("content", "flow_analysis"),
    [
        ("", NO_FLOW_ANALYSIS),
        ("[flow_analysis]\n", NO_FLOW_ANALYSIS),
        ('[flow_analysis]\nscope = "off"\nencrypted_handshakes = "off"\n', NO_FLOW_ANALYSIS),
        ('[flow_analysis]\nscope = "forward"\nencrypted_handshakes = "observe"\n', FLOW_ANALYSIS_ON),
        (
            '[flow_analysis]\nscope = "all"\nencrypted_handshakes = "observe"\nqueue = 0\n'
            "mark_mask = 0x0000000f\nlog_flows = true\n",
            FlowAnalysis(Scope.ALL, Mode.OBSERVE, Mode.OFF, None, 0, 15, True),
        ),
        (
            '[flow_analysis]\nscope = "all"\npeer_behavior = "drop"\npeer_threshold = 50\n',
            FlowAnalysis(Scope.ALL, peer_behavior=Mode.DROP, peer_threshold=50),
        ),
        (
            '[flow_analysis]\nscope = "forward"\nencrypted_handshakes = "drop"\npeer_threshold = 1\n',
            FlowAnalysis(Scope.FORWARD, encrypted_handshakes=Mode.DROP, peer_threshold=1),
        ),
        (
            '[flow_analysis]\npeer_behavior = "observe"\npeer_threshold = 7\n',
            FlowAnalysis(peer_behavior=Mode.OBSERVE, peer_threshold=7),
        ),
        ("[flow_analysis]\nqueue = 65535\nmark_mask = 0xffffffff\n", FlowAnalysis(queue=65535, mark_mask=2**32 - 1)),
        # Settings for later, while the analysis is off.
        (
            '[flow_analysis]\nencrypted_handshakes = "drop"\nlog_flows = false\n',
            FlowAnalysis(encrypted_handshakes=Mode.DROP),
        ),
        ('flow_analysis = { scope = "forward", encrypted_handshakes = "observe" }\n', FLOW_ANALYSIS_ON),
    ],
)
def test_load_config_reads_the_flow_analysis(tmp_path: Path, content: str, flow_analysis: FlowAnalysis) -> None:
    assert load_config(write_config(tmp_path, content)) == Config(flow_analysis=flow_analysis)


# All but both off, which is no flow analysis: see the errors below.
@pytest.mark.parametrize(("encrypted_handshakes", "peer_behavior"), list(product(Mode, Mode))[1:])
def test_load_config_reads_every_combination_of_heuristic_modes(
    tmp_path: Path, encrypted_handshakes: Mode, peer_behavior: Mode
) -> None:
    content = f'[flow_analysis]\nscope = "forward"\n{heuristics(encrypted_handshakes, peer_behavior)}'
    content += "peer_threshold = 20\n"

    flow_analysis = load_config(write_config(tmp_path, content)).flow_analysis

    assert (flow_analysis.encrypted_handshakes, flow_analysis.peer_behavior) == (encrypted_handshakes, peer_behavior)
    assert flow_analysis.drops is (Mode.DROP in (encrypted_handshakes, peer_behavior))


def test_flow_analysis_defaults() -> None:
    assert DEFAULTS.flow_analysis == NO_FLOW_ANALYSIS
    assert FlowAnalysis(Scope.OFF, Mode.OFF, Mode.OFF, None, DEFAULT_QUEUE, 0x0F000000, False) == NO_FLOW_ANALYSIS
    assert DEFAULT_QUEUE != 0
    assert NO_FLOW_ANALYSIS.marks == Marks(seen=0x01000000, decided=0x02000000, bittorrent=0x04000000, drop=0x08000000)
    assert not NO_FLOW_ANALYSIS.drops


@pytest.mark.parametrize(
    ("mark_mask", "marks"),
    [
        (0b1111, Marks(1, 2, 4, 8)),
        (0xF0000000, Marks(0x10000000, 0x20000000, 0x40000000, 0x80000000)),
        (0x80110100, Marks(0x100, 0x10000, 0x100000, 0x80000000)),
        (0xFF, Marks(1, 2, 4, 8)),
    ],
)
def test_the_mark_bits_are_the_lowest_of_the_mask(mark_mask: int, marks: Marks) -> None:
    assert FlowAnalysis(mark_mask=mark_mask).marks == marks


@pytest.mark.parametrize(
    ("content", "message"),
    [
        ('[flow-analysis]\nscope = "all"\n', "unknown section or option 'flow-analysis'"),
        ('flow_analysis = "all"\n', r"'flow_analysis' must be a section: \[flow_analysis\]"),
        ("[flow_analysis]\npeer_behaviour = true\n", r"unknown option 'peer_behaviour' in \[flow_analysis\]$"),
        ("[flow_analysis]\nqueues = 5\n", r"unknown option 'queues' in \[flow_analysis\]$"),
        (
            '[flow_analysis]\nmode = "drop"\n',
            r"unknown option 'mode' in \[flow_analysis\]: each heuristic has a mode of its own, such as "
            'encrypted_handshakes = "drop"',
        ),
        ('[flow_analysis]\nscope = "on"\n', r"scope in \[flow_analysis\] must be .* not 'on'"),
        ('[flow_analysis]\nscope = "forward"\n', f"flow_analysis needs a heuristic: {HEURISTICS}"),
        (
            f'[flow_analysis]\nscope = "all"\n{heuristics(Mode.OFF, Mode.OFF)}peer_threshold = 5\n',
            f"needs a heuristic: {HEURISTICS}",
        ),
        (
            "[flow_analysis]\nencrypted_handshakes = true\n",
            rf"^.*: encrypted_handshakes in \[flow_analysis\] must be {MODES}, not true: {MEANINGS}$",
        ),
        (
            '[flow_analysis]\nscope = "forward"\nencrypted_handshakes = false\n',
            f"encrypted_handshakes .* must be {MODES}, not false: {MEANINGS}",
        ),
        ("[flow_analysis]\npeer_behavior = true\n", f"peer_behavior .* must be {MODES}, not true: {MEANINGS}"),
        ('[flow_analysis]\nencrypted_handshakes = "yes"\n', f"encrypted_handshakes .* must be {MODES}, not 'yes'$"),
        ('[flow_analysis]\nencrypted_handshakes = "DROP"\n', f"encrypted_handshakes .* must be {MODES}, not 'DROP'"),
        ("[flow_analysis]\nencrypted_handshakes = 1\n", f"encrypted_handshakes .* must be {MODES}, not 1$"),
        ('[flow_analysis]\npeer_behavior = "block"\n', r"peer_behavior in \[flow_analysis\] .* not 'block'$"),
        ('[flow_analysis]\npeer_behavior = ""\n', "peer_behavior .* not ''$"),
        ('[flow_analysis]\npeer_behavior = ["drop"]\n', r"peer_behavior .* not \['drop'\]$"),
        ('[flow_analysis]\npeer_behavior = "observe"\n', f"peer_behavior needs peer_threshold: {THRESHOLD}"),
        (
            f'[flow_analysis]\nscope = "all"\n{heuristics(Mode.DROP, Mode.DROP)}',
            f"peer_behavior needs peer_threshold: {THRESHOLD}",
        ),
        (
            "[flow_analysis]\npeer_threshold = 0\n",
            f"peer_threshold must be a whole number from 1 to {MAX_PEER_THRESHOLD}, not 0",
        ),
        (
            f'[flow_analysis]\npeer_behavior = "drop"\npeer_threshold = {MAX_PEER_THRESHOLD + 1}\n',
            f"peer_threshold must be .* not {MAX_PEER_THRESHOLD + 1}",
        ),
        ('[flow_analysis]\npeer_behavior = "drop"\npeer_threshold = -3\n', "peer_threshold must be .* not -3"),
        ('[flow_analysis]\npeer_behavior = "drop"\npeer_threshold = "50"\n', "peer_threshold must be .* not '50'"),
        ('[flow_analysis]\npeer_behavior = "drop"\npeer_threshold = 50.0\n', "peer_threshold must be .* not 50.0"),
        ('[flow_analysis]\npeer_behavior = "drop"\npeer_threshold = true\n', "peer_threshold must be .* not True"),
        ("[flow_analysis]\nlog_flows = 0\n", "log_flows must be true or false, not 0"),
        ("[flow_analysis]\nqueue = -1\n", "queue must be a whole number from 0 to 65535, not -1"),
        ("[flow_analysis]\nqueue = 65536\n", "queue must be a whole number from 0 to 65535, not 65536"),
        ('[flow_analysis]\nqueue = "5"\n', "queue must be .* not '5'"),
        ("[flow_analysis]\nqueue = true\n", "queue must be .* not True"),
        ("[flow_analysis]\nqueue = 1.0\n", "queue must be .* not 1.0"),
        ("[flow_analysis]\nmark_mask = 0\n", "mark_mask must be a 32-bit number with at least 4 bits set, .* not 0"),
        ("[flow_analysis]\nmark_mask = 0x7\n", "mark_mask must be .* not 7"),
        ("[flow_analysis]\nmark_mask = 0x100000000\n", "mark_mask must be .* not 4294967296"),
        ("[flow_analysis]\nmark_mask = -7\n", "mark_mask must be .* not -7"),
        ('[flow_analysis]\nmark_mask = "0x0f000000"\n', "mark_mask must be .* such as 0x0f000000, not '0x0f000000'"),
        ("[flow_analysis]\nmark_mask = true\n", "mark_mask must be .* not True"),
    ],
)
def test_load_config_rejects_invalid_flow_analysis(tmp_path: Path, content: str, message: str) -> None:
    path = write_config(tmp_path, content)

    with pytest.raises(ConfigError, match=message) as error:
        load_config(path)
    assert str(error.value).startswith(f"{path}: ")
