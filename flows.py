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


def _transport(row) -> str | None:
    """TCP / UDP for packets that have ports, None for everything else."""
    if pd.notna(row.tcp_stream):
        return "TCP"
    if pd.notna(row.sport) and pd.notna(row.dport):
        return "UDP"
    return None


def _format_time(epoch: float) -> str:
    return datetime.fromtimestamp(epoch).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]


def _pick_client(first: pd.Series, packets: pd.DataFrame) -> tuple[tuple, tuple, str]:
    """Return (client endpoint, server endpoint, rule used) for the packets of one flow."""
    a = (first.src, int(first.sport))
    b = (first.dst, int(first.dport))

    syn = packets[packets["tcp_flags"].str.contains("SYN") &
                  ~packets["tcp_flags"].str.contains("ACK")]
    if not syn.empty:
        s = syn.iloc[0]
        client = (s.src, int(s.sport))
        return client, (b if client == a else a), "SYN"

    a_known, b_known = a[1] < WELL_KNOWN_PORT_LIMIT, b[1] < WELL_KNOWN_PORT_LIMIT
    if a_known != b_known:
        return (b, a, "well-known") if a_known else (a, b, "well-known")

    return a, b, "first"


def find_flows(analysis: CaptureAnalysis) -> tuple[pd.DataFrame, pd.DataFrame]:
    """
    Split the capture into flows.

    Returns (flows, flow_packets):
      flows        - one row per flow (FLOW_COLUMNS), numbered 0.. in order of first packet;
      flow_packets - the packets that belong to a flow, with the columns of
                     analysis.packets plus "flow" and "direction" (+1 / -1).
    """
    pk = analysis.packets.copy()
    pk["transport"] = [_transport(r) for r in pk[["tcp_stream", "sport", "dport"]].itertuples()]
    pk = pk[pk["transport"].notna()].copy()
    if pk.empty:
        return pd.DataFrame(columns=FLOW_COLUMNS), pk.assign(flow=[], direction=[])

    # the same key for both directions: sorted endpoints + transport
    pk["key"] = [(t, *sorted([(s, int(sp)), (d, int(dp))]))
                 for t, s, sp, d, dp in pk[["transport", "src", "sport", "dst", "dport"]]
                 .itertuples(index=False)]
    pk["flow"] = pd.factorize(pk["key"])[0]          # numbered by first appearance

    flows, directions = [], pd.Series(0, index=pk.index)
    for flow_id, group in pk.groupby("flow", sort=True):
        first = group.iloc[0]
        client, server, rule = _pick_client(first, group)
        from_client = [(s, int(p)) == client for s, p in zip(group["src"], group["sport"])]
        directions[group.index] = [CLIENT_TO_SERVER if c else SERVER_TO_CLIENT
                                   for c in from_client]
        labels = group["protocol"][group["protocol"] != group["transport"]]
        flows.append({
            "flow": int(flow_id), "transport": first.transport,
            # V1's stream number (same 4-tuple), used to get the reassembled payload
            "tcp_stream": int(first.tcp_stream) if pd.notna(first.tcp_stream) else None,
            "client_ip": client[0], "client_port": client[1],
            "server_ip": server[0], "server_port": server[1],
            "start": _format_time(group["time"].iloc[0]),
            "end": _format_time(group["time"].iloc[-1]),
            "start_rel": float(group["rel_time"].iloc[0]),
            "end_rel": float(group["rel_time"].iloc[-1]),
            "duration": float(group["time"].iloc[-1] - group["time"].iloc[0]),
            "packets": len(group), "bytes": int(group["length"].sum()),
            "client_rule": rule,
            # the most common application label (e.g. TLS, DNS); else the transport
            "app_protocol": labels.mode().iloc[0] if not labels.empty else first.transport,
        })

    pk["direction"] = directions.astype(int)
    return (pd.DataFrame(flows, columns=FLOW_COLUMNS),
            pk.drop(columns=["key"]).reset_index(drop=True))


def packets_of_flow(flow_packets: pd.DataFrame, flow_id: int) -> pd.DataFrame:
    """The packets of one flow, in capture order."""
    return flow_packets[flow_packets["flow"] == flow_id].reset_index(drop=True)


def flow_payload(analysis: CaptureAnalysis, flow: pd.Series) -> dict[str, tuple[bytes, list]]:
    """
    The reassembled application bytes of a TCP flow, per direction:
    {"c2s": (data, chunks), "s2c": (data, chunks)}; chunks = (start, end, frame, time).
    Empty for UDP flows.
    """
    empty = (b"", [])
    if flow.transport != "TCP" or flow.tcp_stream is None or pd.isna(flow.tcp_stream):
        return {"c2s": empty, "s2c": empty}
    by_sender = analysis.tcp_data.get(int(flow.tcp_stream), {})
    client = (flow.client_ip, int(flow.client_port))
    server = (flow.server_ip, int(flow.server_port))
    return {"c2s": by_sender.get(client, empty), "s2c": by_sender.get(server, empty)}
