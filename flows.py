"""
flows.py - Dashboard V2: general traffic analysis, part 1 (assignment 2, section 11)
===================================================================================
Splits a capture into flows and decides, for every flow, who is the client and
who is the server, so each packet gets a direction.

Flow definition
---------------
A flow is a **bidirectional 5-tuple**: the two endpoints (IP address, port) and
the transport protocol (TCP or UDP). Packets A->B and B->A belong to the same
flow. Packets without ports (ARP, ICMP, ...) are not part of any flow.

Note: one TCP 5-tuple can hold several connection attempts. In scenario 3 the
proxy calls connect() once, and Windows retries the SYN by itself, 5 times from
the same source port (59447), each answered by RST. By the pure 5-tuple this is
ONE flow (10 packets), which matches the one action of the application.
Wireshark instead starts a new tcp.stream on every new SYN after an RST, so it
shows the same packets as 5 streams (tcp.stream 4-8).
The price of the pure 5-tuple: if the operating system later reuses the same
source port for a separate connection to the same server, that connection
joins the same flow. Ending a flow at FIN / RST (like tcp.stream) would avoid
that, but would split one connect() of the application into 5 flows.

Client / server
---------------
Decided by the first rule that applies (the rule is kept in "client_rule"):
  1. "SYN"        - the side that sent the first SYN without ACK (TCP opens the connection);
  2. "well-known" - the side whose port is NOT a well-known port (< 1024), when exactly
                    one side uses such a port (e.g. a DNS query to port 53);
  3. "first"      - the side that sent the first packet of the flow.

Direction of a packet: +1 = client -> server, -1 = server -> client.
"""

from __future__ import annotations

from datetime import datetime

import pandas as pd

from pcap_analyzer import CaptureAnalysis

CLIENT_TO_SERVER = 1
SERVER_TO_CLIENT = -1
WELL_KNOWN_PORT_LIMIT = 1024

FLOW_COLUMNS = ["flow", "transport", "tcp_stream", "client_ip", "client_port", "server_ip", "server_port",
                "start", "end", "start_rel", "end_rel", "duration", "packets", "bytes",
                "client_rule", "app_protocol"]

# An (IP address, port) pair.
Endpoint = tuple[str, int]


def _transport(packet) -> str | None:
    """
    The transport protocol of a packet, if it has ports.

    Args:
        packet: a row of the packet table (with tcp_stream, sport and dport).
    Returns:
        "TCP", "UDP", or None for packets without ports (ARP, ICMP, ...).
    """
    if pd.notna(packet.tcp_stream):
        return "TCP"
    if pd.notna(packet.sport) and pd.notna(packet.dport):
        return "UDP"
    return None


def _format_time(epoch: float) -> str:
    """Seconds since 1970 -> local "YYYY-MM-DD HH:MM:SS.mmm"."""
    return datetime.fromtimestamp(epoch).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]


def _pick_client(first: pd.Series, packets: pd.DataFrame) -> tuple[Endpoint, Endpoint, str]:
    """
    Decide which side of a flow is the client.

    Args:
        first: the first packet of the flow.
        packets: all the packets of the flow.
    Returns:
        (client endpoint, server endpoint, the rule that decided: "SYN",
        "well-known" or "first").

    Pseudocode:
        if some packet has SYN without ACK: its sender is the client
        else if exactly one side uses a port below 1024: that side is the server
        else: the sender of the first packet is the client
    """
    first_sender = (first.src, int(first.sport))
    first_receiver = (first.dst, int(first.dport))

    syn_packets = packets[packets["tcp_flags"].str.contains("SYN") &
                          ~packets["tcp_flags"].str.contains("ACK")]
    if not syn_packets.empty:
        syn = syn_packets.iloc[0]
        client = (syn.src, int(syn.sport))
        return client, (first_receiver if client == first_sender else first_sender), "SYN"

    sender_well_known = first_sender[1] < WELL_KNOWN_PORT_LIMIT
    receiver_well_known = first_receiver[1] < WELL_KNOWN_PORT_LIMIT
    if sender_well_known != receiver_well_known:
        if sender_well_known:
            return first_receiver, first_sender, "well-known"
        return first_sender, first_receiver, "well-known"

    return first_sender, first_receiver, "first"


def _packets_with_ports(packets: pd.DataFrame) -> pd.DataFrame:
    """
    The TCP and UDP packets of the capture.

    Args:
        packets: the packet table of the capture.
    Returns:
        A copy of the TCP / UDP rows, with a new "transport" column.
    """
    with_transport = packets.copy()
    with_transport["transport"] = [_transport(packet) for packet in
                                   with_transport[["tcp_stream", "sport", "dport"]].itertuples()]
    return with_transport[with_transport["transport"].notna()].copy()


def _number_flows(packets: pd.DataFrame) -> pd.Series:
    """
    Give every packet the number of its flow.

    Both directions get the same key (transport + the two endpoints, sorted), so
    A->B and B->A are one flow. Flows are numbered 0, 1, ... in the order of
    their first packet.

    Args:
        packets: TCP / UDP packets with a "transport" column.
    Returns:
        The flow number of every packet (same index as packets).
    """
    keys = [(transport, *sorted([(src, int(sport)), (dst, int(dport))]))
            for transport, src, sport, dst, dport
            in packets[["transport", "src", "sport", "dst", "dport"]].itertuples(index=False)]
    return pd.Series(pd.factorize(pd.Series(keys, index=packets.index))[0], index=packets.index)


def _describe_flow(flow_id: int, packets: pd.DataFrame) -> tuple[dict, list[int]]:
    """
    One row of the flows table, and the direction of each of its packets.

    Args:
        flow_id: the flow number.
        packets: the packets of this flow, in capture order.
    Returns:
        (row, directions): the row has the columns of FLOW_COLUMNS; directions
        has +1 / -1 for every packet.
    """
    first = packets.iloc[0]
    client, server, rule = _pick_client(first, packets)
    directions = [CLIENT_TO_SERVER if (src, int(sport)) == client else SERVER_TO_CLIENT
                  for src, sport in zip(packets["src"], packets["sport"])]
    # the most common application label (e.g. TLS, DNS); else the transport
    labels = packets["protocol"][packets["protocol"] != packets["transport"]]
    row = {
        "flow": int(flow_id), "transport": first.transport,
        # V1's stream number (same 4-tuple), used to get the reassembled payload
        "tcp_stream": int(first.tcp_stream) if pd.notna(first.tcp_stream) else None,
        "client_ip": client[0], "client_port": client[1],
        "server_ip": server[0], "server_port": server[1],
        "start": _format_time(packets["time"].iloc[0]),
        "end": _format_time(packets["time"].iloc[-1]),
        "start_rel": float(packets["rel_time"].iloc[0]),
        "end_rel": float(packets["rel_time"].iloc[-1]),
        "duration": float(packets["time"].iloc[-1] - packets["time"].iloc[0]),
        "packets": len(packets), "bytes": int(packets["length"].sum()),
        "client_rule": rule,
        "app_protocol": labels.mode().iloc[0] if not labels.empty else first.transport,
    }
    return row, directions


def find_flows(analysis: CaptureAnalysis) -> tuple[pd.DataFrame, pd.DataFrame]:
    """
    Split the capture into flows.

    Args:
        analysis: the analysed capture.
    Returns:
        (flows, flow_packets):
          flows        - one row per flow (FLOW_COLUMNS), numbered 0.. in order of first packet;
          flow_packets - the packets that belong to a flow, with the columns of
                         analysis.packets plus "transport", "flow" and "direction" (+1 / -1).

    Pseudocode:
        keep only TCP / UDP packets
        give each packet the number of its flow (same number for both directions)
        for each flow: decide client and server, the direction of every packet,
                       and the flow's start, end, duration, packet and byte counts
    """
    packets = _packets_with_ports(analysis.packets)
    if packets.empty:
        return pd.DataFrame(columns=FLOW_COLUMNS), packets.assign(flow=[], direction=[])

    packets["flow"] = _number_flows(packets)
    rows, directions = [], pd.Series(0, index=packets.index)
    for flow_id, flow_packets in packets.groupby("flow", sort=True):
        row, flow_directions = _describe_flow(flow_id, flow_packets)
        rows.append(row)
        directions[flow_packets.index] = flow_directions

    packets["direction"] = directions.astype(int)
    return pd.DataFrame(rows, columns=FLOW_COLUMNS), packets.reset_index(drop=True)


def packets_of_flow(flow_packets: pd.DataFrame, flow_id: int) -> pd.DataFrame:
    """
    The packets of one flow.

    Args:
        flow_packets: the second table returned by find_flows.
        flow_id: the flow number.
    Returns:
        Its packets in capture order, numbered from 0.
    """
    return flow_packets[flow_packets["flow"] == flow_id].reset_index(drop=True)


def flow_payload(analysis: CaptureAnalysis, flow: pd.Series) -> dict[str, tuple[bytes, list]]:
    """
    The reassembled application bytes of a TCP flow, per direction.

    Args:
        analysis: the analysed capture (its tcp_data).
        flow: one row of the flows table.
    Returns:
        {"c2s": (data, chunks), "s2c": (data, chunks)}, where chunks are
        (start, end, frame, time) as returned by pcap_analyzer.reassemble().
        Both are empty for UDP flows.
    """
    empty = (b"", [])
    if flow.transport != "TCP" or flow.tcp_stream is None or pd.isna(flow.tcp_stream):
        return {"c2s": empty, "s2c": empty}
    by_sender = analysis.tcp_data.get(int(flow.tcp_stream), {})
    client = (flow.client_ip, int(flow.client_port))
    server = (flow.server_ip, int(flow.server_port))
    return {"c2s": by_sender.get(client, empty), "s2c": by_sender.get(server, empty)}
