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

from features import (EXTRA_FEATURES, WINDOW, basic_features, extra_features,  # noqa: E402
                      first_packets, json_messages)
from flows import find_flows, flow_payload, packets_of_flow  # noqa: E402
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


# ---------------------------------------------------------------------------
# Our own features (section 13)
# ---------------------------------------------------------------------------

def extras_of(name):
    """extra_features() of every flow in a recording: [(features, note), ...]."""
    analysis = analyze_pcap(CAPTURES / name)
    flows, packets = find_flows(analysis)
    return [extra_features(packets_of_flow(packets, row.flow), flow_payload(analysis, row))
            for _, row in flows.iterrows()]


def test_every_extra_feature_has_an_explanation():
    features, _ = extras_of("scenario1_server_only.pcapng")[0]
    assert set(features) == set(EXTRA_FEATURES)
    for what, why in EXTRA_FEATURES.values():
        assert what and why


def test_scenario1_application_features():
    """Same calc request twice, then a different one; the second answer is from the cache."""
    (f, note), = extras_of("scenario1_server_only.pcapng")
    assert note is None
    assert (f["messages_c2s"], f["messages_s2c"]) == (3, 3)
    assert f["repeated_requests"] == 1 and f["cache_hits"] == 1
    assert f["error_responses"] == 0 and f["modes"] == "calc: 3"
    # request -> response frames 4->6, 8->10, 12->14 (times from tshark)
    expected = ((0.0018862 - 0.0004343) + (0.0048789 - 0.0046617)
                + (0.0052982 - 0.0051023)) / 3 * 1000
    assert f["mean_response_ms"] == pytest.approx(expected, abs=0.002)
    # request, response, request, response, request, response: 5 turns, bursts of 1
    assert f["direction_changes"] == 5 and f["max_burst"] == 1
    assert f["outcome"] == "closed" and f["syn_attempts"] == 1


def test_scenario2_cache_saves_a_request_to_the_server():
    (client_proxy, _), (proxy_server, _) = extras_of("scenario2_server_proxy.pcapng")
    assert client_proxy["messages_c2s"] == 3 and client_proxy["repeated_requests"] == 1
    assert client_proxy["cache_hits"] == 1
    # the repeated request never reached the server
    assert proxy_server["messages_c2s"] == 2 and proxy_server["repeated_requests"] == 0
    assert client_proxy["modes"] == "calc: 2, gpt: 1"


def test_scenario2_response_time_per_mode():
    """The mean mixes two fast calc answers with one slow GPT answer; per mode it does not."""
    (client_proxy, _), _ = extras_of("scenario2_server_proxy.pcapng")
    # request -> response frames (times from tshark): calc 4->13 and 15->17, gpt 19->25
    calc_ms = ((0.0288334 - 0.0234799) + (0.0315165 - 0.0312385)) / 2 * 1000
    gpt_ms = (3.4842636 - 0.0316219) * 1000
    assert client_proxy["mean_response_ms"] == pytest.approx((2 * calc_ms + gpt_ms) / 3, abs=0.002)
    assert client_proxy["response_ms_by_mode"] == f"calc: {calc_ms:,.3f} ms, gpt: {gpt_ms:,.3f} ms"


def test_scenario3_refused_flow_and_error():
    results = extras_of("scenario3_server_down.pcapng")
    refused, note = results[4]
    assert refused["outcome"] == "refused" and refused["syn_attempts"] == 5
    assert refused["direction_changes"] == 0 and refused["payload_ratio_s2c_c2s"] is None
    assert refused["messages_c2s"] is None and note == "no application data in this flow"
    # the client's last request: answered by the proxy with an error, after the retries
    last, _ = results[3]
    assert last["error_responses"] == 1 and last["mean_response_ms"] > 2000
    # the request answered from the proxy's cache while the server was down
    assert results[2][0]["cache_hits"] == 1


def test_encrypted_flow_has_no_application_features():
    """V1 recording 3: TLS flows are not our protocol; metadata features still work."""
    analysis = analyze_pcap(CAPTURES / "הקלטה 3.pcapng")
    flows, packets = find_flows(analysis)
    tls = flows[flows["app_protocol"] == "TLS"].iloc[0]
    f, note = extra_features(packets_of_flow(packets, tls.flow), flow_payload(analysis, tls))
    assert "not our JSON-lines protocol" in note
    assert f["messages_c2s"] is None
    assert f["direction_changes"] >= 0 and f["outcome"] in {"open", "closed", "reset"}


def test_json_message_split_over_two_segments():
    """TCP is a byte stream: a message counts once, at the frame of its last byte."""
    data = b'{"mode": "calc", "data": {"expr": "1+1"}}\n{"mode": "ca'
    cut = 20
    chunks = [(0, cut, 7, 1.0), (cut, len(data), 9, 1.5)]
    messages = json_messages(data, chunks)
    assert len(messages) == 1                     # the second line is not complete
    assert messages[0]["frame"] == 9 and messages[0]["time"] == 1.5
    assert messages[0]["json"]["data"] == {"expr": "1+1"}
