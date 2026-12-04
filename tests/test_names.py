from collections.abc import Iterator
from pathlib import Path

import pytest

from torrent_tracker_blocker.names import (
    MAX_HOST_LENGTH,
    TrackerName,
    build_names,
    is_valid_host,
    names_path,
    read_names,
    write_names,
)
from torrent_tracker_blocker.rules import InvalidRuleError

# The longest name the kernel can match: labels of 63, 59 and 1 characters.
LONGEST_HOST = f"{'a' * 63}.{'b' * 59}.c"
VALID_HOSTS = [
    "tracker.example.org",
    "t1.hloli.org",
    "1.tracker.eu.org",
    "004430.xyz",
    "tracker.yume-hatsuyuki.moe",
    "xn--bcher-kva.example",
    "a.b",
    f"{'a' * 63}.example",
    LONGEST_HOST,
]
INVALID_HOSTS = [
    "",
    "localhost",
    "tracker",
    "Tracker.example.org",
    "tracker.example.org.",
    ".tracker.example.org",
    "tracker..example.org",
    "-tracker.example.org",
    "tracker-.example.org",
    "tracker_1.example.org",
    "bücher.example",
    f"{'a' * 64}.example",
    f"{LONGEST_HOST}e",
    "46.4.13.97",
    "127.1",
    "2130706433.0",
    "2a01:4f8::1",
    "[2a01:4f8::1]",
    "tracker.example.org:443",
    'tracker.example.org" -j ACCEPT "',
    "tracker.example.org|",
    "tracker.example.org\n",
    "tracker example.org",
]


@pytest.mark.parametrize("host", VALID_HOSTS)
def test_valid_host_names(host: str) -> None:
    assert is_valid_host(host)
    assert TrackerName(host, 443).host == host


@pytest.mark.parametrize("host", INVALID_HOSTS)
def test_invalid_host_names(host: str) -> None:
    assert not is_valid_host(host)
    with pytest.raises(InvalidRuleError, match="not a valid host name"):
        TrackerName(host, 443)


def test_the_longest_host_name_fills_the_longest_pattern_of_the_kernel() -> None:
    assert len(LONGEST_HOST) == MAX_HOST_LENGTH == 128 - 3


@pytest.mark.parametrize("port", [0, -1, 65536])
def test_tracker_names_reject_an_unusable_port(port: int) -> None:
    with pytest.raises(InvalidRuleError, match="out of range"):
        TrackerName("tracker.example.org", port)


def test_build_names_takes_https_trackers_only_sorted_and_unique() -> None:
    lines = [
        "https://tracker.example.org:443/announce\n",
        "\n",
        "https://Tracker.Example.NET/announce",
        "http://http.example.org:6969/announce",
        "udp://udp.example.org:1337/announce",
        "https://tracker.example.org/announce.php",
        "https://alt.example.org:8443/announce",
        "  HTTPS://alt.example.org:443/announce  ",
        "not a url",
    ]

    assert build_names(lines) == [
        TrackerName("alt.example.org", 443),
        TrackerName("alt.example.org", 8443),
        TrackerName("tracker.example.net", 443),
        TrackerName("tracker.example.org", 443),
    ]


@pytest.mark.parametrize(
    "url",
    [
        "https://46.4.13.97/announce",
        "https://[2a01:4f8::1]:443/announce",
        "https://localhost/announce",
        "https://tracker_1.example.org/announce",
        "https://bücher.example/announce",
        "https://tracker.example.org./announce",
        f"https://{'a' * 63}.{'b' * 63}.example/announce",
    ],
)
def test_build_names_skips_what_is_not_a_valid_host_name_with_a_warning(
    url: str, caplog: pytest.LogCaptureFixture
) -> None:
    assert build_names([url, "https://tracker.example.org/announce"]) == [TrackerName("tracker.example.org", 443)]
    assert "No tracker name for" in caplog.text


def test_the_names_file_sits_next_to_the_rule_file() -> None:
    assert names_path(Path("/var/lib/x/trackers.csv")) == Path("/var/lib/x/trackers.csv.names")
    assert names_path(Path("rules")) == Path("rules.names")


def test_names_file_round_trip(tmp_path: Path) -> None:
    names = [TrackerName("alt.example.org", 8443), TrackerName("tracker.example.org", 443)]
    path = tmp_path / "trackers.csv.names"

    write_names(path, names)

    assert path.read_text() == "alt.example.org:8443\ntracker.example.org:443\n"
    assert read_names(path) == names


def test_an_empty_names_file_has_no_names(tmp_path: Path) -> None:
    path = tmp_path / "trackers.csv.names"

    write_names(path, [])

    assert path.read_text() == ""
    assert read_names(path) == []


def test_write_names_keeps_the_previous_file_when_writing_fails(tmp_path: Path) -> None:
    path = tmp_path / "trackers.csv.names"
    path.write_text("tracker.example.org:443\n")

    def failing_names() -> Iterator[TrackerName]:
        yield TrackerName("other.example.org", 443)
        raise OSError("disk full")

    with pytest.raises(OSError, match="disk full"):
        write_names(path, failing_names())

    assert path.read_text() == "tracker.example.org:443\n"
    assert list(tmp_path.iterdir()) == [path]


def test_read_names_drops_duplicates_and_blank_lines(tmp_path: Path) -> None:
    path = tmp_path / "trackers.csv.names"
    path.write_text("tracker.example.org:443\n\ntracker.example.org:443\ntracker.example.org:8443\n")

    assert read_names(path) == [TrackerName("tracker.example.org", 443), TrackerName("tracker.example.org", 8443)]


@pytest.mark.parametrize(
    "line",
    [
        "tracker.example.org",
        "tracker.example.org:",
        "tracker.example.org:https",
        "tracker.example.org:0",
        "tracker.example.org:65536",
        "tracker.example.org:+443",
        "tracker.example.org: 443",
        "tracker.example.org:٤٤٣",
        "tracker.example.org:443:443",
        "Tracker.example.org:443",
        "46.4.13.97:443",
        "[2a01:4f8::1]:443",
        "localhost:443",
        " tracker.example.org:443",
        'x.org" -j ACCEPT "x:443',
    ],
)
def test_read_names_reports_the_invalid_line(tmp_path: Path, line: str) -> None:
    path = tmp_path / "trackers.csv.names"
    path.write_text(f"tracker.example.org:443\n{line}\n")

    with pytest.raises(InvalidRuleError, match=r"trackers\.csv\.names:2: "):
        read_names(path)
