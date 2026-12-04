"""Host names of HTTPS trackers and their file (``host:port`` per line), which sits next to the rule file.

A TLS client sends the host name in clear in the first message of a connection (SNI), so a tracker can
be recognised by its name whatever address it has.
"""

import logging
import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import TextIO
from urllib.parse import urlsplit

from torrent_tracker_blocker.parser import parse_line
from torrent_tracker_blocker.rules import MAX_PORT, InvalidRuleError, replace_file

logger = logging.getLogger(__name__)

NAMES_SUFFIX = ".names"
# A label of a host name (RFC 1123): letters, digits and inner hyphens, at most 63 characters. Only
# lowercase ASCII, which is how the URL parser returns a name and how a client sends one (IDNA A-labels).
LABEL_PATTERN = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
# A public tracker has at least a domain and a top-level domain; a single label such as "localhost"
# names something local.
MIN_LABELS = 2
# RFC 1035 allows 253 characters, but the kernel's string match takes patterns of at most 128 bytes,
# and the name type and length in front of the name take 3 of them.
MAX_HOST_LENGTH = 125
LINE_PATTERN = re.compile(r"(?P<host>[^:]+):(?P<port>[0-9]{1,5})")


def is_valid_host(host: str) -> bool:
    """Whether a host name can safely become part of a firewall rule."""
    labels = host.split(".")

    return (
        len(host) <= MAX_HOST_LENGTH
        and len(labels) >= MIN_LABELS
        and all(LABEL_PATTERN.fullmatch(label) for label in labels)
        # No top-level domain is all digits (RFC 3696), so this rules out IPv4 addresses in any spelling.
        and not labels[-1].isdigit()
    )


@dataclass(frozen=True, order=True)
class TrackerName:
    """The host name and port of an HTTPS tracker; invalid values are rejected."""

    host: str
    port: int

    def __post_init__(self) -> None:
        if not is_valid_host(self.host):
            raise InvalidRuleError(f"{self.host!r} is not a valid host name of at most {MAX_HOST_LENGTH} characters")

        if not 1 <= self.port <= MAX_PORT:
            raise InvalidRuleError(f"port {self.port} is out of range")


def build_names(lines: Iterable[str]) -> list[TrackerName]:
    """The unique host names and ports of the https:// tracker URLs among the lines, sorted."""
    names: set[TrackerName] = set()

    for line in lines:
        endpoint = parse_line(line)

        # Only TLS carries a server name: http and udp trackers are recognised by their addresses alone.
        if endpoint is None or urlsplit(line.strip()).scheme != "https":
            continue

        if not is_valid_host(endpoint.host):
            logger.warning(
                "No tracker name for %s: not a valid host name of at most %d characters", endpoint.host, MAX_HOST_LENGTH
            )
            continue

        names.add(TrackerName(endpoint.host, endpoint.port))

    return sorted(names)


def names_path(rule_file: Path) -> Path:
    """The names file that belongs to a rule file."""
    return rule_file.with_name(f"{rule_file.name}{NAMES_SUFFIX}")


def read_names(path: Path) -> list[TrackerName]:
    """Load unique names from a names file, failing on the first invalid line."""
    names: list[TrackerName] = []

    with path.open() as file:
        for line_number, line in enumerate(file, start=1):
            entry = line.rstrip("\n")

            if not entry:
                continue

            matched = LINE_PATTERN.fullmatch(entry)

            try:
                if matched is None:
                    raise InvalidRuleError("expected host:port")

                names.append(TrackerName(matched["host"], int(matched["port"])))

            except InvalidRuleError as error:
                raise InvalidRuleError(f"{path}:{line_number}: {error}") from error

    return list(dict.fromkeys(names))


def write_names(path: Path, names: Iterable[TrackerName]) -> None:
    """Replace the file in one step: a failed or interrupted write leaves it as it was."""

    def write(file: TextIO) -> None:
        file.writelines(f"{name.host}:{name.port}\n" for name in names)

    replace_file(path, write)
