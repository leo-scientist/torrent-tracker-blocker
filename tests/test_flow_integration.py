"""The flow analysis against a real iptables and a real NFQUEUE, on traffic this host forwards.

Two network namespaces, a client and a server, talk through this host, which
routes between them: forwarded traffic, which the flow analysis inspects and
the exemption of local traffic does not cover. Like tests/test_integration.py,
they rewrite the firewall of the machine they run on and only run when
explicitly enabled: see scripts/integration-test.sh, which gives the
container what namespaces and forwarding need.
"""

import json
import os
import shlex
import signal
import subprocess
import sys
import time
from collections.abc import Callable, Iterator
from itertools import count
from pathlib import Path

import pytest

from torrent_tracker_blocker.firewall import apply_rules, remove_rules
from torrent_tracker_blocker.flow.daemon import STATS_FILE
from torrent_tracker_blocker.flow.settings import FlowAnalysis
from torrent_tracker_blocker.measures import Scope
from torrent_tracker_blocker.rules import TrackerRule

pytestmark = pytest.mark.skipif(
    os.environ.get("TRACKER_BLOCKER_INTEGRATION") != "1",
    reason="set TRACKER_BLOCKER_INTEGRATION=1 to run against a real iptables",
)

PREFIX = "tb-flow"
QUEUE = 7
FLOW_ANALYSIS = FlowAnalysis(Scope.FORWARD, encrypted_handshakes=True, queue=QUEUE)
RULES = [TrackerRule("tcp", 6969, "46.4.109.148")]
DATA = Path(__file__).parent / "data"
IP_VERSIONS = [4, 6]
NAMESPACES = {"client": "tb-client", "server": "tb-server"}
# Per IP version and namespace: the address of the namespace, the address of this host on its link and
# the prefix length of the link.
NETWORKS = {
    4: {"client": ("10.99.1.2", "10.99.1.1", 24), "server": ("10.99.2.2", "10.99.2.1", 24)},
    6: {
        "client": ("2001:db8:99:1::2", "2001:db8:99:1::1", 64),
        "server": ("2001:db8:99:2::2", "2001:db8:99:2::1", 64),
    },
}
SERVER_PORT = 6881
# Above the kernel's range of ephemeral ports, and a block of its own for every run: the connection
# tracker remembers the connections of the previous run in the same container.
CLIENT_PORTS = count(61000 + os.getpid() % 40 * 100)
SECONDS = 10
# Replays one side of a .flow fixture: sends its own payloads and waits for each of the other side's.
REPLAY = """
import socket, sys
role, path, host, port, client_port = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4]), int(sys.argv[5])
flow = [(line[0], bytes.fromhex(line[2:])) for line in open(path).read().splitlines()]
family = socket.AF_INET6 if ":" in host else socket.AF_INET
if role == "server":
    server = socket.create_server((host, port), family=family)
    print("ready", flush=True)
    connection = server.accept()[0]
else:
    connection = socket.create_connection((host, port), timeout=10, source_address=("", client_port))
connection.settimeout(10)
connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
for side, payload in flow:
    if (side == ">") == (role == "client"):
        connection.sendall(payload)
        continue
    data = b""
    while len(data) < len(payload):
        data += connection.recv(len(payload) - len(data)) or sys.exit("closed early")
    if data != payload:
        sys.exit("payload changed")
connection.close()
"""

Stop = Callable[[], dict[str, int]]


def run(*command: str) -> str:
    return subprocess.run(command, check=True, capture_output=True, text=True).stdout


def in_namespace(name: str, *command: str) -> list[str]:
    """The command to run in one of the namespaces, or on this host itself for "host"."""
    return list(command) if name == "host" else ["ip", "netns", "exec", NAMESPACES[name], *command]


@pytest.fixture
def topology() -> Iterator[None]:
    """client <-> this host <-> server, over IPv4 and IPv6."""
    try:
        for name, namespace in NAMESPACES.items():
            run("ip", "netns", "add", namespace)
            run("ip", "link", "add", f"{namespace}0", "type", "veth", "peer", "name", "eth0", "netns", namespace)
            run("ip", "link", "set", f"{namespace}0", "up")
            run(*in_namespace(name, "ip", "link", "set", "lo", "up"))
            run(*in_namespace(name, "ip", "link", "set", "eth0", "up"))

            for networks in NETWORKS.values():
                address, router, length = networks[name]
                family = "-6" if ":" in address else "-4"
                run("ip", family, "addr", "add", f"{router}/{length}", "dev", f"{namespace}0", "nodad")
                run(*in_namespace(name, "ip", family, "addr", "add", f"{address}/{length}", "dev", "eth0", "nodad"))
                run(*in_namespace(name, "ip", family, "route", "add", "default", "via", router))

        yield
    finally:
        # The link first: a namespace goes away only once nothing uses it, which can take a while.
        for namespace in NAMESPACES.values():
            subprocess.run(["ip", "link", "del", f"{namespace}0"], check=False, capture_output=True)
            subprocess.run(["ip", "netns", "del", namespace], check=False, capture_output=True)


@pytest.fixture
def flow_analysis() -> FlowAnalysis:
    return FLOW_ANALYSIS


@pytest.fixture
def rules(flow_analysis: FlowAnalysis) -> Iterator[None]:
    apply_rules(PREFIX, RULES, flow_analysis=flow_analysis)
    yield
    remove_rules(PREFIX)


def queue_is_bound() -> bool:
    lines = Path("/proc/net/netfilter/nfnetlink_queue").read_text().splitlines()
    return any(line.split()[:1] == [str(QUEUE)] for line in lines)


@pytest.fixture
def analyzer(tmp_path: Path, flow_analysis: FlowAnalysis) -> Iterator[Stop]:
    """Run `tracker-blocker analyze`; the returned function stops it and gives its final counters."""
    config = tmp_path / "config.toml"
    config.write_text(
        f'[flow_analysis]\nscope = "{flow_analysis.scope}"\nencrypted_handshakes = true\nqueue = {QUEUE}\n'
    )
    STATS_FILE.unlink(missing_ok=True)
    command = "import sys; from torrent_tracker_blocker.cli import main; sys.exit(main())"
    process = subprocess.Popen([sys.executable, "-c", command, "analyze", "--config", str(config)])
    deadline = time.monotonic() + SECONDS

    while not queue_is_bound():
        assert process.poll() is None and time.monotonic() < deadline, "the daemon did not bind its queue"
        time.sleep(0.05)

    def stop() -> dict[str, int]:
        process.send_signal(signal.SIGTERM)
        assert process.wait(SECONDS) == 0
        stats: dict[str, int] = json.loads(STATS_FILE.read_text())
        return stats

    yield stop

    if process.poll() is None:
        process.kill()


def replay(name: str, ip_version: int, source: str = "client") -> None:
    """Replay a .flow fixture from the client (or the host) to the server; fails unless every byte arrives."""
    server_address = NETWORKS[ip_version]["server"][0]
    arguments = [str(DATA / name), server_address, str(SERVER_PORT), str(next(CLIENT_PORTS))]
    server_command = in_namespace("server", sys.executable, "-c", REPLAY, "server", *arguments)

    with subprocess.Popen(server_command, stdout=subprocess.PIPE, text=True) as server:
        try:
            assert server.stdout is not None and server.stdout.readline() == "ready\n"
            client = subprocess.run(
                in_namespace(source, sys.executable, "-c", REPLAY, "client", *arguments), timeout=SECONDS, check=False
            )
            assert client.returncode == 0, f"client of {name} failed"
            assert server.wait(SECONDS) == 0, f"server of {name} failed"
        finally:
            server.kill()


def counters(ip_version: int, chains: tuple[str, ...] = ("forward",)) -> dict[str, int]:
    """Packets per kind of flow analysis rule in our chains."""
    command = "iptables" if ip_version == 4 else "ip6tables"
    found = {"decided": 0, "bittorrent": 0, "queued": 0}

    listing = [
        line
        for chain in chains
        for line in run(command, "-w", "-t", "mangle", "-v", "-S", f"{PREFIX}-{chain}").splitlines()
    ]

    for line in listing:
        tokens = shlex.split(line)
        packets = int(tokens[tokens.index("-c") + 1]) if "-c" in tokens else 0

        if "connmark" in tokens:
            found["decided"] += packets
        elif "tracker-blocker:flow_analysis:bittorrent" in tokens:
            found["bittorrent"] += packets
        elif "NFQUEUE" in tokens:
            found["queued"] += packets

    return found


@pytest.mark.parametrize("ip_version", IP_VERSIONS)
def test_observe_mode_finds_an_encrypted_handshake_and_drops_nothing(
    topology: None, rules: None, analyzer: Stop, ip_version: int
) -> None:
    replay("mse-libtorrent-to-transmission.flow", ip_version)

    stats = analyzer()
    found = counters(ip_version)

    assert (stats["flows_bittorrent"], stats["flows_clean"], stats["errors"]) == (1, 0, 0)
    assert found["bittorrent"] == 1
    # The packets after the verdict skip the queue: the connection mark has it.
    assert found["decided"] >= 1
    assert found["queued"] == stats["packets"]


@pytest.mark.parametrize("ip_version", IP_VERSIONS)
def test_observe_mode_finds_tls_clean(topology: None, rules: None, analyzer: Stop, ip_version: int) -> None:
    replay("tls-clienthello-curl.flow", ip_version)

    stats = analyzer()
    found = counters(ip_version)

    assert (stats["flows_bittorrent"], stats["flows_clean"], stats["errors"]) == (0, 1, 0)
    assert found["bittorrent"] == 0
    assert found["decided"] >= 1


@pytest.mark.parametrize("ip_version", IP_VERSIONS)
def test_traffic_passes_while_no_daemon_runs(topology: None, rules: None, ip_version: int) -> None:
    assert not queue_is_bound()

    replay("mse-libtorrent-to-transmission.flow", ip_version)

    found = counters(ip_version)
    assert found["queued"] >= 4
    assert (found["decided"], found["bittorrent"]) == (0, 0)


@pytest.mark.parametrize("flow_analysis", [FlowAnalysis(Scope.ALL, encrypted_handshakes=True, queue=QUEUE)])
@pytest.mark.parametrize("ip_version", IP_VERSIONS)
def test_scope_all_covers_the_connections_of_the_host(
    topology: None, rules: None, analyzer: Stop, ip_version: int
) -> None:
    replay("mse-transmission-to-aria2.flow", ip_version, source="host")

    stats = analyzer()
    found = counters(ip_version, ("input", "output", "forward"))

    assert (stats["flows_bittorrent"], stats["flows_clean"], stats["errors"]) == (1, 0, 0)
    assert found["bittorrent"] == 1
    assert found["queued"] == stats["packets"]
