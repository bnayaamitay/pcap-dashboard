"""
Tests for flows.py on the client / proxy / server captures (scenario1-3).
Expected values were checked in Wireshark (Statistics -> Conversations -> TCP).
"""

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from flows import CLIENT_TO_SERVER, SERVER_TO_CLIENT, find_flows, packets_of_flow  # noqa: E402
from pcap_analyzer import analyze_pcap  # noqa: E402

CAPTURES = ROOT / "captures"


def flows_of(name):
    return find_flows(analyze_pcap(CAPTURES / name))


@pytest.fixture(scope="module")
def scenario1():
    """Client -> server directly (port 5555), 3 requests on one connection."""
    return flows_of("scenario1_server_only.pcapng")


@pytest.fixture(scope="module")
def scenario2():
    """Client -> proxy (5554) and proxy -> server (5555)."""
    return flows_of("scenario2_server_proxy.pcapng")


@pytest.fixture(scope="module")
def scenario3():
    """Server shut down: the last proxy -> server connect() is refused."""
    return flows_of("scenario3_server_down.pcapng")


def endpoints(flow):
    return (flow.client_port, flow.server_port)


def test_scenario1_single_flow(scenario1):
    flows, packets = scenario1
    assert len(flows) == 1
    flow = flows.iloc[0]
    assert endpoints(flow) == (59434, 5555)
    assert flow.transport == "TCP"
    assert flow.client_ip == flow.server_ip == "127.0.0.1"
    assert flow.packets == 19 and flow.bytes == 1307
    assert flow.client_rule == "SYN"
    assert len(packets) == 19


def test_scenario1_directions(scenario1):
    _, packets = scenario1
    flow = packets_of_flow(packets, 0)
    # handshake: SYN (client), SYN/ACK (server), ACK (client)
    assert flow["direction"].head(3).tolist() == [CLIENT_TO_SERVER, SERVER_TO_CLIENT,
                                                 CLIENT_TO_SERVER]
    # frame 4 is the first request (client), frame 6 its response (server)
    by_frame = flow.set_index("frame")["direction"]
    assert by_frame[4] == CLIENT_TO_SERVER and by_frame[6] == SERVER_TO_CLIENT


def test_scenario2_two_flows_client_proxy_and_proxy_server(scenario2):
    flows, _ = scenario2
    assert len(flows) == 2
    assert endpoints(flows.iloc[0]) == (59437, 5554)     # client -> proxy
    assert endpoints(flows.iloc[1]) == (59438, 5555)     # proxy -> server
    assert flows["packets"].tolist() == [19, 15]
    # the proxy's connection to the server starts after the client's request reached it
    assert flows.iloc[1].start_rel > flows.iloc[0].start_rel


def test_scenario3_refused_connect_is_one_flow(scenario3):
    """5 SYN->RST attempts from port 59447 = one connect() = one flow (Wireshark: 5 streams)."""
    flows, packets = scenario3
    assert len(flows) == 5
    refused = flows.iloc[4]
    assert endpoints(refused) == (59447, 5555)
    assert refused.packets == 10
    pk = packets_of_flow(packets, 4)
    assert pk["direction"].tolist() == [CLIENT_TO_SERVER, SERVER_TO_CLIENT] * 5
    assert (pk["payload_len"] == 0).all()
    assert pk.loc[pk["direction"] == SERVER_TO_CLIENT, "tcp_flags"].str.contains("RST").all()


def test_times_and_duration(scenario3):
    flows, _ = scenario3
    for flow in flows.itertuples():
        assert flow.end_rel >= flow.start_rel
        assert flow.duration == pytest.approx(flow.end_rel - flow.start_rel)
        assert flow.start <= flow.end


def test_udp_flow_uses_well_known_port_rule():
    """V1 recording 1 has DNS over UDP: the side on port 53 is the server."""
    flows, packets = flows_of("הקלטה 1.pcapng")
    dns = flows[(flows["transport"] == "UDP") & (flows["server_port"] == 53)]
    assert not dns.empty
    assert set(dns["client_rule"]) == {"well-known"}
    # every packet of a flow is in exactly one direction, and packet counts add up
    assert set(packets["direction"]) <= {CLIENT_TO_SERVER, SERVER_TO_CLIENT}
    assert flows["packets"].sum() == len(packets)
