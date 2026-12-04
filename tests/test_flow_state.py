import pytest
from packets import CLIENT, CLIENT_PORT, SERVER, SERVER_PORT, TCP, UDP, build

from torrent_tracker_blocker.flow.classify import Segment, parse_packet
from torrent_tracker_blocker.flow.state import FlowKey, FlowTable, flow_key

KEYS: list[FlowKey] = [(TCP, bytes([10, 0, 0, index]), 1000 + index, bytes([10, 0, 1, 1]), 443) for index in range(10)]


def segment(protocol: int, ip_version: int, is_reply: bool, client_port: int = CLIENT_PORT) -> Segment:
    client, server = (CLIENT[ip_version], client_port), (SERVER[ip_version], SERVER_PORT)
    parsed = parse_packet(build(b"x", protocol, ip_version, *((server, client) if is_reply else (client, server))))
    assert parsed is not None
    return parsed


@pytest.mark.parametrize("protocol", [TCP, UDP])
@pytest.mark.parametrize("ip_version", [4, 6])
def test_both_directions_of_a_flow_have_one_key_and_two_sides(protocol: int, ip_version: int) -> None:
    key, side = flow_key(segment(protocol, ip_version, is_reply=False))
    reply_key, reply_side = flow_key(segment(protocol, ip_version, is_reply=True))

    assert key == reply_key
    assert {side, reply_side} == {0, 1}


def test_flows_differ_by_protocol_and_port() -> None:
    keys = {
        flow_key(segment(TCP, 4, is_reply=False))[0],
        flow_key(segment(UDP, 4, is_reply=False))[0],
        flow_key(segment(TCP, 4, is_reply=False, client_port=CLIENT_PORT + 1))[0],
        flow_key(segment(TCP, 6, is_reply=False))[0],
    }

    assert len(keys) == 4


def test_the_table_keeps_the_latest_value_of_each_flow() -> None:
    table: FlowTable[FlowKey, str] = FlowTable()

    assert table.get(KEYS[0]) is None
    assert table.put(KEYS[0], "first", 1.0) == []
    assert table.put(KEYS[0], "second", 2.0) == []
    assert table.get(KEYS[0]) == "second"
    assert len(table) == 1


def test_a_full_table_drops_the_flow_seen_least_recently() -> None:
    table: FlowTable[FlowKey, int] = FlowTable(max_flows=3)

    for index in range(3):
        table.put(KEYS[index], index, float(index))
    # Seen again, so no longer the oldest.
    table.put(KEYS[0], 0, 3.0)

    assert table.put(KEYS[3], 3, 4.0) == [1]
    assert table.put(KEYS[4], 4, 5.0) == [2]
    assert [table.get(key) for key in KEYS[:5]] == [0, None, None, 3, 4]
    assert len(table) == 3


def test_the_table_never_grows_beyond_its_bound() -> None:
    table: FlowTable[FlowKey, int] = FlowTable(max_flows=4)
    evicted = [value for index, key in enumerate(KEYS) for value in table.put(key, index, float(index))]

    assert evicted == list(range(6))
    assert len(table) == 4


def test_quiet_flows_expire() -> None:
    table: FlowTable[FlowKey, str] = FlowTable(ttl=10.0)
    table.put(KEYS[0], "old", 0.0)
    table.put(KEYS[1], "older but seen again", 1.0)
    table.put(KEYS[2], "new", 5.0)
    table.put(KEYS[1], "older but seen again", 6.0)

    assert table.expire(10.0) == []
    assert table.expire(10.5) == ["old"]
    assert table.expire(16.5) == ["new", "older but seen again"]
    assert len(table) == 0
    assert table.expire(100.0) == []
