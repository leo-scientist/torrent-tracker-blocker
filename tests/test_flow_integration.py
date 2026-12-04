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

from torrent_tracker_blocker.firewall import (
    FlowAnalysisStatus,
    apply_rules,
    chain_statuses,
    flow_analysis_statuses,
    remove_rules,
)
from torrent_tracker_blocker.flow.daemon import STATS_FILE
from torrent_tracker_blocker.flow.settings import FlowAnalysis, Mode
from torrent_tracker_blocker.measures import Scope
from torrent_tracker_blocker.rules import TrackerRule

pytestmark = pytest.mark.skipif(
    os.environ.get("TRACKER_BLOCKER_INTEGRATION") != "1",
    reason="set TRACKER_BLOCKER_INTEGRATION=1 to run against a real iptables",
)

PREFIX = "tb-flow"
QUEUE = 7
FLOW_ANALYSIS = FlowAnalysis(Scope.FORWARD, encrypted_handshakes=Mode.OBSERVE, queue=QUEUE)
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
# More addresses of the server, for a client that talks to many: peer_behavior counts addresses.
PEER_ADDRESSES = {
    4: [f"10.99.2.{10 + index}" for index in range(5)],
    6: [f"2001:db8:99:2::{10 + index:x}" for index in range(5)],
}
PEER_THRESHOLD = 3
PEER_PORT = 40000
# Neither BitTorrent nor any protocol the classifier knows.
UNKNOWN = bytes(range(1, 33))
# Above the kernel's range of ephemeral ports, and a block of its own for every run: the connection
# tracker remembers the connections of the previous run in the same container.
CLIENT_PORTS = count(61000 + os.getpid() % 40 * 100)
SECONDS = 10
# How long a replay that the firewall cuts off waits for the payload that never comes. Connecting may take
# longer: neighbour discovery on a new IPv6 link sometimes loses the first SYN.
CUT_SECONDS = 2
# Replays one side of a .flow fixture: sends its own payloads and waits for each of the other side's,
# printing how many payloads it is through.
REPLAY = """
import socket, sys
role, path, host, port, client_port = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4]), int(sys.argv[5])
timeout = float(sys.argv[6])
flow = [(line[0], bytes.fromhex(line[2:])) for line in open(path).read().splitlines()]
family = socket.AF_INET6 if ":" in host else socket.AF_INET
if role == "server":
    server = socket.create_server((host, port), family=family)
    server.settimeout(10)
    print("ready", flush=True)
    connection = server.accept()[0]
else:
    connection = socket.create_connection((host, port), timeout=10, source_address=("", client_port))
connection.settimeout(timeout)
connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
for index, (side, payload) in enumerate(flow):
    if (side == ">") == (role == "client"):
        connection.sendall(payload)
    else:
        data = b""
        while len(data) < len(payload):
            data += connection.recv(len(payload) - len(data)) or sys.exit("closed early")
        if data != payload:
            sys.exit("payload changed")
    print(index + 1, flush=True)
connection.close()
"""
# Sends one datagram to each of the given addresses, from one socket.
SEND = """
import socket, sys
payload, port, addresses = bytes.fromhex(sys.argv[1]), int(sys.argv[2]), sys.argv[3:]
with socket.socket(socket.AF_INET6 if ":" in addresses[0] else socket.AF_INET, socket.SOCK_DGRAM) as sock:
    for address in addresses:
        sock.sendto(payload, (address, port))
"""
# More datagrams than the kernel queues by default (1024), sent faster than the daemon judges them.
BURST = 4000
FIRST_BURST_PORT = 1024
# Sends one datagram to each of many ports of an address, from one socket: a connection of its own each.
SEND_BURST = """
import socket, sys
payload, address, first_port, count = bytes.fromhex(sys.argv[1]), sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
with socket.socket(socket.AF_INET6 if ":" in address else socket.AF_INET, socket.SOCK_DGRAM) as sock:
    for port in range(first_port, first_port + count):
        sock.sendto(payload, (address, port))
"""

Stop = Callable[[], dict[str, object]]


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

        for addresses in PEER_ADDRESSES.values():
            for address in addresses:
                length = NETWORKS[6 if ":" in address else 4]["server"][2]
                run(*in_namespace("server", "ip", "addr", "add", f"{address}/{length}", "dev", "eth0", "nodad"))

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


def config_text(flow_analysis: FlowAnalysis) -> str:
    """The [flow_analysis] section of a configuration file."""
    lines = [
        f'scope = "{flow_analysis.scope}"',
        f'encrypted_handshakes = "{flow_analysis.encrypted_handshakes}"',
        f'peer_behavior = "{flow_analysis.peer_behavior}"',
        f"queue = {flow_analysis.queue}",
    ]

    if flow_analysis.peer_threshold is not None:
        lines.append(f"peer_threshold = {flow_analysis.peer_threshold}")

    return "[flow_analysis]\n" + "\n".join(lines) + "\n"


def queue_lengths() -> list[int]:
    """How many packets wait for a verdict in our queue: one number while a daemon has it, none otherwise."""
    lines = Path("/proc/net/netfilter/nfnetlink_queue").read_text().splitlines()
    # Queue number, port id, packets waiting, and more.
    return [int(fields[2]) for fields in map(str.split, lines) if fields[:1] == [str(QUEUE)]]


def queue_is_bound() -> bool:
    return bool(queue_lengths())


@pytest.fixture
def analyzer(tmp_path: Path, flow_analysis: FlowAnalysis) -> Iterator[Stop]:
    """Run `tracker-blocker analyze`; the returned function stops it and gives its final counters."""
    config = tmp_path / "config.toml"
    config.write_text(config_text(flow_analysis))
    STATS_FILE.unlink(missing_ok=True)
    command = "import sys; from torrent_tracker_blocker.cli import main; sys.exit(main())"
    process = subprocess.Popen([sys.executable, "-c", command, "analyze", "--config", str(config)])
    deadline = time.monotonic() + SECONDS

    while not queue_is_bound():
        assert process.poll() is None and time.monotonic() < deadline, "the daemon did not bind its queue"
        time.sleep(0.05)

    def stop() -> dict[str, object]:
        process.send_signal(signal.SIGTERM)
        assert process.wait(SECONDS) == 0
        stats: dict[str, object] = json.loads(STATS_FILE.read_text())
        return stats

    yield stop

    if process.poll() is None:
        process.kill()


def start_replay(name: str | Path, ip_version: int, source: str, seconds: float) -> tuple[int, int, int, int]:
    """Replay a .flow fixture from the client (or the host) to the server.

    Returns the exit code of the client and how many payloads it got
    through, then the same for the server.
    """
    server_address = NETWORKS[ip_version]["server"][0]
    arguments = [str(DATA / name), server_address, str(SERVER_PORT), str(next(CLIENT_PORTS)), str(seconds)]
    server_command = in_namespace("server", sys.executable, "-c", REPLAY, "server", *arguments)

    with subprocess.Popen(server_command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True) as server:
        try:
            assert server.stdout is not None and server.stdout.readline() == "ready\n"
            client = subprocess.run(
                in_namespace(source, sys.executable, "-c", REPLAY, "client", *arguments),
                timeout=SECONDS + seconds,
                check=False,
                capture_output=True,
                text=True,
            )
            server_output, _ = server.communicate(timeout=SECONDS + seconds)
        finally:
            server.kill()

    return client.returncode, len(client.stdout.split()), server.returncode, len(server_output.split())


def replay(name: str | Path, ip_version: int, source: str = "client") -> None:
    """Replay a .flow fixture from the client (or the host) to the server; fails unless every byte arrives."""
    client, _, server, _ = start_replay(name, ip_version, source, SECONDS)

    assert client == 0, f"client of {name} failed"
    assert server == 0, f"server of {name} failed"


def replay_cut(name: str | Path, ip_version: int) -> int:
    """Replay a .flow fixture that the firewall cuts off; return how many payloads the server got through."""
    client, _, server, server_payloads = start_replay(name, ip_version, "client", CUT_SECONDS)

    assert client != 0, f"client of {name} got through"
    assert server != 0, f"server of {name} got through"

    return server_payloads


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


def dropped(ip_version: int) -> int:
    """Packets that the drop rules of the flow analysis dropped or rejected in our filter chain."""
    command = "iptables" if ip_version == 4 else "ip6tables"
    listing = [shlex.split(line) for line in run(command, "-w", "-v", "-S", f"{PREFIX}-forward").splitlines()]

    return sum(int(tokens[tokens.index("-c") + 1]) for tokens in listing if "tracker-blocker:flow_analysis" in tokens)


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
    assert dropped(ip_version) == 0
    # What status shows.
    assert FlowAnalysisStatus(ip_version, found["queued"], 1) in flow_analysis_statuses(PREFIX)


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


@pytest.mark.parametrize("flow_analysis", [FlowAnalysis(Scope.ALL, encrypted_handshakes=Mode.OBSERVE, queue=QUEUE)])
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


DROP = FlowAnalysis(Scope.FORWARD, encrypted_handshakes=Mode.DROP, queue=QUEUE)


@pytest.mark.parametrize("flow_analysis", [DROP])
@pytest.mark.parametrize("ip_version", IP_VERSIONS)
def test_drop_mode_cuts_an_encrypted_handshake_off_at_the_packet_that_decides(
    topology: None, rules: None, analyzer: Stop, ip_version: int
) -> None:
    # The server gets the client's key and sends its own; the client's third payload decides, and never arrives.
    assert replay_cut("mse-transmission-to-aria2.flow", ip_version) == 2

    stats = analyzer()

    assert (stats["flows_bittorrent"], stats["bittorrent_by_handshake"], stats["errors"]) == (1, 1, 0)
    assert counters(ip_version)["bittorrent"] == 1
    assert dropped(ip_version) >= 1
    [forward] = [
        status
        for status in chain_statuses(PREFIX)
        if (status.ip_version, status.name) == (ip_version, f"{PREFIX}-forward")
    ]
    assert forward.flow_analysis_drops == dropped(ip_version)


@pytest.mark.parametrize("flow_analysis", [DROP])
@pytest.mark.parametrize("ip_version", IP_VERSIONS)
def test_drop_mode_lets_tls_through(topology: None, rules: None, analyzer: Stop, ip_version: int) -> None:
    replay("tls-clienthello-curl.flow", ip_version)

    stats = analyzer()

    assert (stats["flows_bittorrent"], stats["flows_clean"], stats["errors"]) == (0, 1, 0)
    assert dropped(ip_version) == 0


def unknown_flow(tmp_path: Path) -> Path:
    """A .flow fixture of an unknown TCP exchange: one payload each way."""
    path = tmp_path / "unknown.flow"
    path.write_text(f"> {UNKNOWN.hex()}\n< {UNKNOWN.hex()}\n")

    return path


def talk_to_many(ip_version: int) -> None:
    """Send an unknown datagram from the client to one more address than the threshold."""
    addresses = PEER_ADDRESSES[ip_version][: PEER_THRESHOLD + 1]
    run(*in_namespace("client", sys.executable, "-c", SEND, UNKNOWN.hex(), str(PEER_PORT), *addresses))


@pytest.mark.parametrize(
    "flow_analysis",
    [
        FlowAnalysis(Scope.FORWARD, peer_behavior=mode, peer_threshold=PEER_THRESHOLD, queue=QUEUE)
        for mode in (Mode.OBSERVE, Mode.DROP)
    ],
)
@pytest.mark.parametrize("ip_version", IP_VERSIONS)
def test_peer_behavior_takes_the_unknown_connections_of_a_busy_client_for_bittorrent(
    topology: None, rules: None, analyzer: Stop, flow_analysis: FlowAnalysis, tmp_path: Path, ip_version: int
) -> None:
    unknown = unknown_flow(tmp_path)
    talk_to_many(ip_version)

    if flow_analysis.peer_behavior is Mode.DROP:
        assert replay_cut(unknown, ip_version) == 0
    else:
        replay(unknown, ip_version)

    replay("tls-clienthello-curl.flow", ip_version)
    stats = analyzer()

    # The datagram that crossed the threshold and the TCP connection.
    assert (stats["clients_flagged"], stats["bittorrent_by_peer_behavior"], stats["flows_clean"]) == (1, 2, 1)
    assert stats["errors"] == 0
    assert (dropped(ip_version) > 0) is (flow_analysis.peer_behavior is Mode.DROP)


HANDSHAKES_DROP = FlowAnalysis(Scope.FORWARD, Mode.DROP, Mode.OBSERVE, peer_threshold=PEER_THRESHOLD, queue=QUEUE)


@pytest.mark.parametrize("flow_analysis", [HANDSHAKES_DROP])
@pytest.mark.parametrize("ip_version", IP_VERSIONS)
def test_handshakes_drop_while_peer_behavior_only_counts(
    topology: None, rules: None, analyzer: Stop, tmp_path: Path, ip_version: int
) -> None:
    talk_to_many(ip_version)

    # The flagged client's unknown connection arrives; its encrypted handshake, which peer_behavior would
    # only count, is cut off at the packet that decides it.
    replay(unknown_flow(tmp_path), ip_version)
    assert replay_cut("mse-transmission-to-aria2.flow", ip_version) == 2

    stats = analyzer()

    assert (stats["bittorrent_by_handshake"], stats["bittorrent_by_peer_behavior"], stats["errors"]) == (1, 2, 0)
    assert (stats["encrypted_handshakes"], stats["peer_behavior"]) == ("drop", "observe")
    # Every detection is counted, dropped or not.
    assert counters(ip_version)["bittorrent"] == 3
    assert dropped(ip_version) >= 1


@pytest.mark.parametrize(
    "flow_analysis",
    [FlowAnalysis(Scope.FORWARD, Mode.OBSERVE, Mode.DROP, peer_threshold=PEER_THRESHOLD, queue=QUEUE)],
)
@pytest.mark.parametrize("ip_version", IP_VERSIONS)
def test_peer_behavior_drops_while_handshakes_only_count(
    topology: None, rules: None, analyzer: Stop, tmp_path: Path, ip_version: int
) -> None:
    # Before the client is flagged, its encrypted handshake is only counted.
    replay("mse-transmission-to-aria2.flow", ip_version)
    talk_to_many(ip_version)
    assert replay_cut(unknown_flow(tmp_path), ip_version) == 0

    stats = analyzer()

    # The server's address counts too, so the third datagram crosses the threshold.
    assert (stats["bittorrent_by_handshake"], stats["bittorrent_by_peer_behavior"], stats["errors"]) == (1, 3, 0)
    assert counters(ip_version)["bittorrent"] == 4


@pytest.mark.parametrize("ip_version", IP_VERSIONS)
def test_a_burst_longer_than_the_default_queue_is_judged_whole(
    topology: None, rules: None, analyzer: Stop, ip_version: int
) -> None:
    server = NETWORKS[ip_version]["server"][0]
    sender = [sys.executable, "-c", SEND_BURST, UNKNOWN.hex(), server, str(FIRST_BURST_PORT), str(BURST)]
    run(*in_namespace("client", *sender))
    deadline = time.monotonic() + SECONDS

    # Stopping the daemon drops the packets still waiting.
    while queue_lengths() != [0]:
        assert time.monotonic() < deadline, "the daemon did not catch up"
        time.sleep(0.05)

    stats = analyzer()

    assert counters(ip_version)["queued"] == BURST
    assert (stats["packets"], stats["overflows"], stats["errors"]) == (BURST, 0, 0)
