"""
Tests for features.py (assignment 2, sections 12-13).
Per-direction counts and bytes were checked with tshark, e.g.
  tshark -r scenario1_server_only.pcapng -Y "tcp.srcport==59434" -T fields -e frame.len
"""

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from features import WINDOW, basic_features, first_packets  # noqa: E402
from flows import find_flows, packets_of_flow  # noqa: E402
from pcap_analyzer import analyze_pcap  # noqa: E402

CAPTURES = ROOT / "captures"


def flow_packets(name, flow_id):
    _, packets = find_flows(analyze_pcap(CAPTURES / name))
    return packets_of_flow(packets, flow_id)


@pytest.fixture(scope="module")
def scenario1_flow():
    """The only flow of scenario 1: 19 packets, client 59434 -> server 5555."""
    return flow_packets("scenario1_server_only.pcapng", 0)


@pytest.fixture(scope="module")
def refused_flow():
    """Scenario 3, flow 4: 5 x (SYN from the proxy, RST from the stopped server)."""
    return flow_packets("scenario3_server_down.pcapng", 4)


def test_vector_has_fixed_length(scenario1_flow, refused_flow):
    a, b = basic_features(scenario1_flow), basic_features(refused_flow)
    assert list(a) == list(b)                     # same keys, same order
    assert len(a) == 3 * WINDOW + 6


def test_scenario1_per_direction_totals(scenario1_flow):
    f = basic_features(scenario1_flow)
    assert f["real_packets"] == 19
    assert (f["pkts_c2s"], f["bytes_c2s"]) == (10, 684)      # tshark: srcport 59434
    assert (f["pkts_s2c"], f["bytes_s2c"]) == (9, 623)       # tshark: dstport 59434


def test_scenario1_first_packets(scenario1_flow):
    table = first_packets(scenario1_flow)
    assert len(table) == WINDOW
    head = table.head(4)
    assert head["frame"].tolist() == [1, 2, 3, 4]
    assert head["size"].tolist() == [56, 56, 44, 116]        # SYN, SYN/ACK, ACK, request
    assert head["direction"].tolist() == [1, -1, 1, 1]
    assert table["iat"].iloc[0] == 0
    assert table["iat"].iloc[1] == pytest.approx(0.000078, abs=2e-6)
    # IATs add up to the duration of the window
    f = basic_features(scenario1_flow)
    assert table["iat"].sum() == pytest.approx(f["duration"])


def test_padding_when_fewer_than_30_packets(refused_flow):
    table = first_packets(refused_flow)
    real, padded = table[~table["padded"]], table[table["padded"]]
    assert len(real) == 10 and len(padded) == WINDOW - 10
    assert (padded["size"] == 0).all() and (padded["direction"] == 0).all()
    assert (padded["iat"] == 0).all() and padded["frame"].isna().all()
    assert (real["direction"] != 0).all()

    f = basic_features(refused_flow)
    assert (f["pkts_c2s"], f["bytes_c2s"]) == (5, 280)       # 5 SYN of 56 bytes
    assert (f["pkts_s2c"], f["bytes_s2c"]) == (5, 220)       # 5 RST of 44 bytes
    assert f["size_11"] == 0 and f["dir_11"] == 0
    # Windows retries the SYN about every 0.5 s
    assert f["duration"] == pytest.approx(2.06, abs=0.01)


def test_long_flow_is_cut_to_30_packets():
    """A V1 flow with many packets: only the first 30 are used, for every feature."""
    flows, packets = find_flows(analyze_pcap(CAPTURES / "הקלטה 1.pcapng"))
    big = flows[flows["packets"] > 100].iloc[0]
    pk = packets_of_flow(packets, big.flow)
    f = basic_features(pk)
    assert f["real_packets"] == WINDOW
    assert f["pkts_c2s"] + f["pkts_s2c"] == WINDOW
    assert f["bytes_c2s"] + f["bytes_s2c"] == pk["length"].head(WINDOW).sum()
    assert f["duration"] == pytest.approx(pk["time"].iloc[WINDOW - 1] - pk["time"].iloc[0])
    assert f["duration"] < big.duration
