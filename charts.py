"""
charts.py
=========
Plotly charts used by the dashboard. All charts read only from the data frames
produced by pcap_analyzer.py.
"""

from __future__ import annotations

import math

import pandas as pd
import plotly.graph_objects as go

# A small, colour-blind-safe palette. One hue is used for "normal" data;
# red is reserved for problems (errors / missing responses) and is always
# paired with a text label, so colour is never the only signal.
COLOR_MAIN = "#0071E3"       # Apple system blue
COLOR_SECOND = "#FF9F0A"     # Apple system orange
COLOR_PROBLEM = "#FF3B30"    # Apple system red
COLOR_OTHER = "#8E8E93"      # Apple system grey

FONT = "Inter, -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif"
GRID = "rgba(60, 60, 67, .12)"

# Transparent backgrounds, so the charts sit on the page's glass cards.
BASE_LAYOUT = dict(
    margin=dict(l=10, r=10, t=48, b=10),
    hoverlabel=dict(font_size=13, font_family=FONT, bgcolor="white", bordercolor=GRID),
    height=340,
    paper_bgcolor="rgba(0,0,0,0)",
    plot_bgcolor="rgba(0,0,0,0)",
    font=dict(family=FONT, color="#1D1D1F", size=13),
    title_font=dict(size=16, color="#1D1D1F"),
    # axis colours go in a template, so charts can still pass their own xaxis / yaxis
    template=go.layout.Template(layout=dict(
        xaxis=dict(gridcolor=GRID, zerolinecolor=GRID, linecolor=GRID),
        yaxis=dict(gridcolor=GRID, zerolinecolor=GRID, linecolor=GRID))),
)


def _nice_bin_size(duration: float, target_bins: int = 80) -> float:
    """
    Pick a round time-bin size for a traffic chart.

    Args:
        duration: the length of the capture in seconds.
        target_bins: about how many bins the chart should have.
    Returns:
        A round size in seconds (0.1, 0.2, 0.5, 1, 2, 5 ...).
    """
    raw = max(duration / target_bins, 0.001)
    magnitude = 10 ** math.floor(math.log10(raw))
    for step in (1, 2, 5, 10):
        if raw <= step * magnitude:
            return step * magnitude
    return 10 * magnitude


def traffic_over_time(packets: pd.DataFrame) -> go.Figure:
    """
    Bytes per time bin across the capture (an area chart, one series).

    Args:
        packets: the packet table (rel_time, length, frame).
    Returns:
        The chart; empty bins are drawn as zero, so quiet periods are visible.
    """
    duration = float(packets["rel_time"].max())
    bin_size = _nice_bin_size(duration)
    bins = (packets["rel_time"] // bin_size) * bin_size
    volume = packets.groupby(bins).agg(bytes=("length", "sum"), packets=("frame", "count"))
    # include empty bins so quiet periods are visible as zero
    full_index = pd.Index([i * bin_size for i in range(int(duration // bin_size) + 1)])
    volume = volume.reindex(full_index, fill_value=0)

    fig = go.Figure(go.Scatter(
        x=volume.index, y=volume["bytes"], mode="lines", fill="tozeroy",
        line=dict(color=COLOR_MAIN, width=2),
        customdata=volume["packets"],
        hovertemplate=("t = %{x:.2f}s<br>%{y:,} bytes<br>%{customdata} packets"
                       "<extra></extra>"),
    ))
    fig.update_layout(title=f"Traffic volume over time (bytes per {bin_size:g}s)",
                      xaxis_title="Seconds from capture start", yaxis_title="Bytes",
                      hovermode="x", **BASE_LAYOUT)
    return fig


def protocol_distribution(protocol_counts: dict, top_n: int = 10) -> go.Figure:
    """
    Horizontal bar chart of packets per protocol (largest first).

    Args:
        protocol_counts: protocol -> number of packets.
        top_n: how many protocols get their own bar; the rest are added up as "Other".
    Returns:
        The chart.
    """
    counts = pd.Series(protocol_counts).sort_values(ascending=False)
    if len(counts) > top_n:                       # fold the tail into "Other"
        counts = pd.concat([counts.head(top_n),
                            pd.Series({"Other": counts.iloc[top_n:].sum()})])
    counts = counts[::-1]                         # largest on top
    total = counts.sum()
    fig = go.Figure(go.Bar(
        x=counts.values, y=counts.index, orientation="h",
        marker=dict(color=COLOR_MAIN, cornerradius=4),
        text=[f"{count:,} ({count / total:.0%})" for count in counts.values], textposition="outside",
        cliponaxis=False,
        hovertemplate="%{y}: %{x:,} packets<extra></extra>",
    ))
    fig.update_layout(title="Packets per protocol", xaxis_title="Packets",
                      **{**BASE_LAYOUT, "height": max(260, 32 * len(counts) + 80)})
    return fig


def response_times(transactions: pd.DataFrame) -> go.Figure:
    """
    One bar per HTTP transaction: its response time.

    Args:
        transactions: the HTTP transactions table.
    Returns:
        The chart. Errors (status 400 and up) and requests without a response
        are red and labelled, so colour is not the only signal.
    """
    rows = transactions.copy()
    rows["label"] = [f"#{tx_id} {method} {host}{(path or '')[:30]}"
                     for tx_id, method, host, path
                     in zip(rows["id"], rows["method"], rows["host"], rows["path"])]
    rows["is_problem"] = rows["status"].isna() | (rows["status"] >= 400)
    rows["value"] = rows["response_time_ms"].fillna(0)
    rows["note"] = [("no response" if pd.isna(status) else f"{int(status)}")
                    for status in rows["status"]]

    fig = go.Figure(go.Bar(
        x=rows["value"], y=rows["label"], orientation="h",
        marker=dict(color=[COLOR_PROBLEM if problem else COLOR_MAIN for problem in rows["is_problem"]],
                    cornerradius=4),
        text=[f"{ms:.1f} ms · {note}" if ms else note for ms, note in zip(rows["value"], rows["note"])],
        textposition="outside", cliponaxis=False,
        customdata=rows[["request_frame", "response_frame"]].fillna(-1).astype(int),
        hovertemplate=("%{y}<br>%{x:.3f} ms<br>request frame %{customdata[0]}, "
                       "response frame %{customdata[1]}<extra></extra>"),
    ))
    fig.update_layout(title="HTTP response time per transaction (red = error / no response)",
                      xaxis_title="Response time (ms)",
                      yaxis=dict(autorange="reversed"),
                      **{**BASE_LAYOUT, "height": max(260, 30 * len(rows) + 90)})
    return fig


ENCRYPTED, CLEAR_HTTP, OTHER = ("Encrypted (TLS / QUIC)", "Clear-text HTTP",
                                "Other (TCP control, DNS, ARP, ...)")


def _visibility(packet, http_streams: set[int]) -> str:
    """
    What an eavesdropper sees of a packet: ENCRYPTED, CLEAR_HTTP or OTHER.

    Args:
        packet: a row of the packet table (protocol, tcp_stream, payload_len).
        http_streams: the numbers of the TCP streams that carry HTTP.
    """
    if packet.protocol in ("TLS", "QUIC"):
        return ENCRYPTED
    # every packet with payload in an HTTP stream is readable, not only the
    # frame where Wireshark shows the HTTP message
    if packet.protocol == "HTTP" or (packet.tcp_stream in http_streams and packet.payload_len > 0):
        return CLEAR_HTTP
    return OTHER


def encrypted_vs_plain(packets: pd.DataFrame, http_streams: set[int]) -> go.Figure:
    """
    Share of bytes that were encrypted (TLS / QUIC), readable (HTTP) or other.

    Args:
        packets: the packet table.
        http_streams: the numbers of the TCP streams that carry HTTP.
    Returns:
        A bar chart with one bar per category.
    """
    categories = [_visibility(packet, http_streams)
                  for packet in packets[["protocol", "tcp_stream", "payload_len"]].itertuples()]
    share = packets.groupby(categories)["length"].sum()
    share = share.reindex([ENCRYPTED, CLEAR_HTTP, OTHER], fill_value=0)
    total = share.sum() or 1
    fig = go.Figure(go.Bar(
        x=share.values, y=share.index, orientation="h",
        marker=dict(color=[COLOR_MAIN, COLOR_SECOND, COLOR_OTHER], cornerradius=4),
        text=[f"{size:,} B ({size / total:.0%})" for size in share.values],
        textposition="outside", cliponaxis=False,
        hovertemplate="%{y}: %{x:,} bytes<extra></extra>",
    ))
    fig.update_layout(title="Bytes by visibility to an eavesdropper",
                      xaxis_title="Bytes", yaxis=dict(autorange="reversed"),
                      **{**BASE_LAYOUT, "height": 230})
    return fig


# ---------------------------------------------------------------------------
# V2: flow charts (first 30 packets of one flow, from features.first_packets)
# ---------------------------------------------------------------------------

def _shade_padding(fig: go.Figure, table: pd.DataFrame) -> None:
    """
    Draw a grey band over the padded positions, so padding is not read as data.

    Args:
        fig: the chart to draw on.
        table: the window table from features.first_packets.
    """
    padded = table[table["padded"]]
    if not padded.empty:
        fig.add_vrect(x0=padded["position"].min() - 0.5, x1=padded["position"].max() + 0.5,
                      fillcolor=COLOR_OTHER, opacity=0.08, line_width=0,
                      annotation_text="padding", annotation_position="top left",
                      annotation_font_color=COLOR_OTHER)


def flow_sizes(table: pd.DataFrame) -> go.Figure:
    """
    Size x direction of each packet in the window.

    Args:
        table: the window table from features.first_packets.
    Returns:
        A bar chart: bars up = client→server, down = server→client.
    """
    real = table[~table["padded"]]
    fig = go.Figure()
    for direction, name, color in ((1, "client → server (+1)", COLOR_MAIN),
                                   (-1, "server → client (−1)", COLOR_SECOND)):
        part = real[real["direction"] == direction]
        fig.add_bar(x=part["position"], y=part["size"] * direction, name=name,
                    marker=dict(color=color, cornerradius=3),
                    customdata=part[["frame", "size"]],
                    hovertemplate=("packet %{x} · frame %{customdata[0]}<br>"
                                   "%{customdata[1]} bytes<extra>" + name + "</extra>"))
    _shade_padding(fig, table)
    fig.update_layout(title="Packet size × direction (first 30 packets)",
                      xaxis_title="Packet position in the flow", yaxis_title="Bytes × direction",
                      barmode="relative", legend=dict(orientation="h", y=-0.25),
                      xaxis=dict(range=[0.5, len(table) + 0.5], dtick=5),
                      **BASE_LAYOUT)
    return fig


def flow_iat(table: pd.DataFrame) -> go.Figure:
    """
    The inter-arrival time (IAT) before each packet of the window.

    Args:
        table: the window table from features.first_packets.
    Returns:
        A bar chart in milliseconds, coloured by the packet's direction.
    """
    real = table[~table["padded"]]
    fig = go.Figure(go.Bar(
        x=real["position"], y=real["iat"] * 1000,
        marker=dict(color=[COLOR_MAIN if direction == 1 else COLOR_SECOND
                           for direction in real["direction"]],
                    cornerradius=3),
        customdata=real["frame"],
        hovertemplate="packet %{x} · frame %{customdata}<br>IAT %{y:.3f} ms<extra></extra>",
    ))
    _shade_padding(fig, table)
    fig.update_layout(title="IAT: time since the previous packet (ms)",
                      xaxis_title="Packet position in the flow", yaxis_title="Milliseconds",
                      xaxis=dict(range=[0.5, len(table) + 0.5], dtick=5),
                      **BASE_LAYOUT)
    return fig
