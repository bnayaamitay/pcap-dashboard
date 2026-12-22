"""
app.py - PCAP Dashboard V2 (Streamlit)
=====================================
Run with:   streamlit run app.py

Layout
------
Sidebar  : choose a capture (from the captures/ folder or upload), AI settings.
Tab bar  : Overview | Packets | HTTP Transactions | TCP Streams | Flows | Ask AI | Exposure Report
           (Flows = V2: general traffic analysis, flows.py + features.py)
           (a floating iOS-style bar at the bottom; only the open tab is drawn)
Look     : style.css (Apple-style glass) + .streamlit/config.toml (theme colours)

Streamlit runs this whole file again after every click. main() (at the bottom)
draws the sidebar and the header, then only the tab that is open; every tab is
one show_..._page function.
"""

from __future__ import annotations

import re
import tempfile
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote

import pandas as pd
import streamlit as st
from dotenv import load_dotenv

import charts
from ai_assistant import (DEFAULT_MODEL, AiAnswer, ask_gemini, build_context, describe_stream,
                          get_api_key, mask_personal_data, verify_evidence)
from features import EXTRA_FEATURES, WINDOW, basic_features, extra_features, first_packets
from flows import find_flows, flow_payload, packets_of_flow
from pcap_analyzer import CaptureAnalysis, analyze_pcap, stream_timeline

load_dotenv(override=True)      # reads GEMINI_API_KEY from .env (re-read on every rerun)
CAPTURES_DIR = Path(__file__).parent / "captures"
CAPTURE_SUFFIXES = (".pcap", ".pcapng", ".cap")

st.set_page_config(page_title="PCAP Dashboard", page_icon="📡", layout="wide")

# ---------------------------------------------------------------------------
# Look: Apple-style glass (style.css) and the bottom tab bar with one icon per tab
# ---------------------------------------------------------------------------

# key -> (label in the bar, title on the page, SVG icon drawn with 24x24 strokes)
PAGES = {
    "overview": ("Overview", "Overview",
                 '<path d="M3.5 20.5h17"/><rect x="5" y="11" width="3.2" height="7" rx="1"/>'
                 '<rect x="10.4" y="5" width="3.2" height="13" rx="1"/>'
                 '<rect x="15.8" y="8.5" width="3.2" height="9.5" rx="1"/>'),
    "packets": ("Packets", "Packets",
                '<path d="M12 3l8 4.5v9L12 21l-8-4.5v-9Z"/><path d="M4 7.5l8 4.5 8-4.5M12 12v9"/>'),
    "http": ("HTTP", "HTTP Transactions",
             '<circle cx="12" cy="12" r="8.5"/><path d="M3.5 12h17"/>'
             '<path d="M12 3.5c2.3 2.4 3.5 5.2 3.5 8.5s-1.2 6.1-3.5 8.5c-2.3-2.4-3.5-5.2-3.5-8.5s1.2-6.1 3.5-8.5Z"/>'),
    "tcp": ("TCP", "TCP Streams",
            '<path d="M4 8h15m-4-4 4 4-4 4"/><path d="M20 16H5m4-4-4 4 4 4"/>'),
    "flows": ("Flows", "Flows",
              '<circle cx="6" cy="5.5" r="2.5"/><circle cx="18" cy="18.5" r="2.5"/>'
              '<path d="M8.5 5.5H15a3.5 3.5 0 0 1 0 7H9a3.5 3.5 0 0 0 0 7h6.5"/>'),
    "ai": ("Ask AI", "Ask AI",
           '<path d="M11 3.5l1.8 4.7 4.7 1.8-4.7 1.8L11 16.5l-1.8-4.7L4.5 10l4.7-1.8Z"/>'
           '<path d="M18 14.5l.8 2 2 .8-2 .8-.8 2-.8-2-2-.8 2-.8Z"/>'),
    "exposure": ("Exposure", "Exposure Report",
                 '<path d="M12 3l7.5 3v5.5c0 4.6-3.1 8.3-7.5 9.5-4.4-1.2-7.5-4.9-7.5-9.5V6Z"/>'
                 '<path d="M12 8v5M12 16.3v.2"/>'),
}

# the keys of the tables whose selected row is cleared when the tab or the capture changes
TABLE_KEYS = ("tx_table", "stream_table", "flow_table")


def _icon_url(paths: str) -> str:
    """
    Turn the drawing of a tab icon into something CSS can use.

    Args:
        paths: SVG elements (paths, circles...) drawn on a 24 x 24 grid.
    Returns:
        A CSS url("data:image/svg+xml,...") value with the full SVG image.
    """
    svg = ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="black" '
           f'stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">{paths}</svg>')
    return f'url("data:image/svg+xml,{quote(svg)}")'


def inject_style() -> None:
    """Add style.css to the page, plus one icon per tab and the position of the sliding pill behind the open tab."""
    css = (Path(__file__).parent / "style.css").read_text(encoding="utf-8")
    rules = [f".st-key-page [role=radiogroup] {{ --tab-n: {len(PAGES)}; }}"]
    for i, (_, _, icon) in enumerate(PAGES.values(), start=1):
        rules.append(f'.st-key-page button[role="radio"]:nth-of-type({i}) {{ --icon: {_icon_url(icon)}; }}')
        rules.append(f'.st-key-page [role=radiogroup]:has(button:nth-of-type({i})[aria-checked="true"])'
                     f' {{ --tab-i: {i - 1}; }}')
    icon_css = "\n".join(rules)
    st.html(f"<style>{css}\n{icon_css}</style>")


# ---------------------------------------------------------------------------
# Loading (cached, so switching tabs does not re-parse the file)
# ---------------------------------------------------------------------------

@st.cache_data(show_spinner="Parsing capture…")
def load_from_path(path: str, _mtime: float) -> CaptureAnalysis:
    """
    Analyse a capture file from disk.

    Args:
        path: the file.
        _mtime: its modification time; it is part of the cache key, so the
            cache refreshes when the file changes.
    Returns:
        The analysed capture.
    """
    return analyze_pcap(path)


@st.cache_data(show_spinner="Parsing uploaded capture…")
def load_from_bytes(data: bytes, name: str) -> CaptureAnalysis:
    """
    Analyse an uploaded capture (it is written to a temporary file first).

    Args:
        data: the bytes of the uploaded file.
        name: its original file name.
    Returns:
        The analysed capture, named after the uploaded file.
    """
    suffix = Path(name).suffix or ".pcap"
    with tempfile.NamedTemporaryFile(suffix=suffix, delete=False) as tmp:
        tmp.write(data)
        tmp_path = tmp.name
    try:
        analysis = analyze_pcap(tmp_path)
    finally:
        Path(tmp_path).unlink(missing_ok=True)
    analysis.file_name = name
    analysis.summary["file"] = name
    return analysis


@st.cache_data(show_spinner="Splitting into flows…")
def load_flows(_analysis: CaptureAnalysis, cache_key: tuple) -> tuple[pd.DataFrame, pd.DataFrame]:
    """
    Split the capture into flows (flows.find_flows), once per capture.

    Args:
        _analysis: the analysed capture (not hashed by the cache).
        cache_key: identifies the capture, see capture_key().
    Returns:
        (flows, flow_packets), as returned by find_flows.
    """
    return find_flows(_analysis)


def capture_key(analysis: CaptureAnalysis) -> tuple:
    """A value that identifies the capture: file name, packet count and start time."""
    return analysis.file_name, analysis.summary["packet_count"], analysis.summary["start"]


def format_bytes(size: float) -> str:
    """A byte count as short text, e.g. 1,307 B, 3.2 KB or 13.1 MB."""
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024:
            return f"{size:,.0f} {unit}" if unit == "B" else f"{size:,.1f} {unit}"
        size /= 1024
    return f"{size:.1f} TB"


def format_seconds(seconds: float) -> str:
    """A duration as short text: milliseconds under one second, else seconds."""
    return f"{seconds * 1000:.3f} ms" if seconds < 1 else f"{seconds:.3f} s"


# ---------------------------------------------------------------------------
# Sidebar and header
# ---------------------------------------------------------------------------

@dataclass
class AiSettings:
    """What the user chose in the "AI settings" part of the sidebar."""
    api_key: str | None
    model_name: str
    mask_pii: bool          # mask e-mails / phone numbers before sending
    include_facts: bool     # send the facts pre-computed by Python


def choose_capture() -> CaptureAnalysis | None:
    """
    The "Capture file" part of the sidebar: pick a file from captures/ or upload one.

    Returns:
        The analysed capture, or None if no file was chosen or it could not be read.
    """
    st.header("Capture file")
    source = st.radio("Source", ["captures/ folder", "Upload a file"], horizontal=True)
    try:
        if source == "captures/ folder":
            files = sorted(path for path in CAPTURES_DIR.glob("*")
                           if path.suffix.lower() in CAPTURE_SUFFIXES)
            if not files:
                st.info("No .pcap / .pcapng files in the captures/ folder.")
                return None
            chosen = st.selectbox("Choose a capture", files, format_func=lambda path: path.name)
            return load_from_path(str(chosen), chosen.stat().st_mtime)
        uploaded = st.file_uploader("PCAP / PCAPNG", type=["pcap", "pcapng", "cap"])
        if uploaded is not None:
            return load_from_bytes(uploaded.getvalue(), uploaded.name)
    except Exception as exc:                     # corrupt / unsupported file
        st.error(f"Could not read the capture: {exc}")
    return None


def choose_ai_settings() -> AiSettings:
    """
    The "AI settings" part of the sidebar.

    Returns:
        The API key (from .env, or typed in), the model and the two options.
    """
    st.header("AI settings")
    api_key = get_api_key()
    if api_key:
        st.success("Gemini API key loaded from .env")
    else:
        api_key = st.text_input("Gemini API key", type="password",
                                help="Not saved anywhere. Better: put GEMINI_API_KEY in a .env file.")
    # A single, fixed model: the lightest one, to keep token usage low.
    model_name = DEFAULT_MODEL
    st.caption(f"Model: `{model_name}`")
    mask_pii = st.checkbox("Mask e-mails / phone numbers before sending to the AI", value=True)
    include_facts = st.checkbox("Give the AI pre-computed facts", value=True,
                                help="Exact values computed by Python (slowest request, counts…). "
                                     "Turn off to see how the model does on its own.")
    return AiSettings(api_key, model_name, mask_pii, include_facts)


def show_sidebar() -> tuple[CaptureAnalysis | None, AiSettings]:
    """
    Draw the sidebar.

    Returns:
        (the chosen capture or None, the AI settings).
    """
    with st.sidebar:
        analysis = choose_capture()
        st.divider()
        ai_settings = choose_ai_settings()
    return analysis, ai_settings


def show_welcome() -> None:
    """The page shown before a capture is chosen."""
    st.markdown('<p class="eyebrow">PCAP Dashboard</p>', unsafe_allow_html=True)
    st.title("Network capture analysis")
    st.write("Choose or upload a capture file in the sidebar to begin.")


def show_header(analysis: CaptureAnalysis) -> None:
    """The file name and the capture-level metrics above every tab (assignment 1, item 24)."""
    summary = analysis.summary
    st.markdown('<p class="eyebrow">PCAP Dashboard</p>', unsafe_allow_html=True)
    st.title(analysis.file_name)
    columns = st.columns(6)
    columns[0].metric("Packets", f"{summary['packet_count']:,}")
    columns[1].metric("Duration", f"{summary['duration_s']:.3f} s")
    columns[2].metric("Total size", format_bytes(summary["total_bytes"]))
    columns[3].metric("TCP streams", summary["tcp_streams"])
    columns[4].metric("HTTP transactions", summary["http_transactions"])
    columns[5].metric("Protocols", len(summary["protocols"]))
    st.caption(f"**Start:** {summary['start']}  ·  **End:** {summary['end']}  (local time)")


def forget_selections() -> None:
    """
    Clear the rows picked in the tables.

    Called when another tab is opened, so nothing stays selected when the user
    comes back to a tab. (Only the open tab is drawn, so Streamlit would also
    drop them; this makes it explicit.)
    """
    for key in TABLE_KEYS:
        st.session_state.pop(key, None)


def forget_selections_on_new_capture(analysis: CaptureAnalysis) -> None:
    """
    Start with nothing selected when another capture is chosen.

    A selected row number would point at a different row of the new capture
    (or past its end), so every selection, and the TCP stream attached to the
    next AI question, is cleared.

    Args:
        analysis: the capture shown now.
    """
    if st.session_state.get("capture_id") != capture_key(analysis):
        forget_selections()
        st.session_state.pop("ai_stream", None)
        st.session_state["capture_id"] = capture_key(analysis)


def choose_page() -> str:
    """
    The bottom tab bar (style.css turns this segmented control into a floating glass bar).

    Returns:
        The key of the open tab (a key of PAGES).
    """
    page = st.segmented_control(
        "Section", list(PAGES), format_func=lambda key: PAGES[key][0], default="overview",
        required=True, key="page", on_change=forget_selections, label_visibility="collapsed")
    st.subheader(PAGES[page][1])
    return page


# ---------------------------------------------------------------------------
# Tab 1 - Overview (assignment 1, items 25-26)
# ---------------------------------------------------------------------------

def show_overview_page(analysis: CaptureAnalysis) -> None:
    """Traffic over time, packets per protocol, the main endpoints and conversations."""
    summary = analysis.summary
    st.plotly_chart(charts.traffic_over_time(analysis.packets), width="stretch")

    left, right = st.columns([1, 1])
    with left:
        st.plotly_chart(charts.protocol_distribution(summary["protocols"]),
                        width="stretch")
    with right:
        st.subheader("Main endpoints")
        st.caption(f"Most active address (probably this computer): "
                   f"**{summary['likely_local_host']}**")
        endpoints = pd.DataFrame(summary["top_endpoints"])
        if not endpoints.empty:
            endpoints["names"] = endpoints["names"].map(lambda names: ", ".join(names[:3]))
            endpoints["bytes"] = endpoints["bytes"].map(format_bytes)
            st.dataframe(endpoints, hide_index=True, width="stretch",
                         column_config={"names": "Known names (DNS / SNI / Host)"})

    st.subheader("Top conversations (IP pairs)")
    conversations = pd.DataFrame(summary["top_conversations"])
    if not conversations.empty:
        conversations["bytes"] = conversations["bytes"].map(format_bytes)
        st.dataframe(conversations, hide_index=True, width="stretch")


# ---------------------------------------------------------------------------
# Tab 2 - Packet list with interactive filters
# ---------------------------------------------------------------------------

def filter_packets(packets: pd.DataFrame, protocols: list[str], address: str,
                   port: str) -> pd.DataFrame:
    """
    Keep the packets that match every filter that was filled in.

    Args:
        packets: the packet table.
        protocols: keep only these protocols (an empty list keeps all).
        address: keep packets whose source or destination contains this text.
        port: keep packets with this source or destination port (ignored if not a number).
    Returns:
        The matching rows.
    """
    view = packets
    if protocols:
        view = view[view["protocol"].isin(protocols)]
    if address:
        view = view[view["src"].str.contains(address, regex=False) |
                    view["dst"].str.contains(address, regex=False)]
    if port.strip().isdigit():
        port_number = int(port)
        view = view[(view["sport"] == port_number) | (view["dport"] == port_number)]
    return view


def show_packets_page(analysis: CaptureAnalysis) -> None:
    """The packet list, with protocol, address and port filters (like Wireshark's display filters)."""
    packets = analysis.packets
    st.caption("Like Wireshark's display filters: combine protocol, address and port filters.")
    protocol_column, address_column, port_column = st.columns([2, 2, 1])
    protocols = protocol_column.multiselect("Protocol", sorted(packets["protocol"].unique()))
    address = address_column.text_input("IP address (source or destination contains)")
    port = port_column.text_input("Port (source or destination)")

    view = filter_packets(packets, protocols, address, port)
    st.write(f"Showing **{len(view):,}** of {len(packets):,} packets")
    st.dataframe(view[["frame", "rel_time", "src", "dst", "protocol", "length", "info"]],
                 hide_index=True, width="stretch", height=500,
                 column_config={"rel_time": st.column_config.NumberColumn("time (s)", format="%.6f")})


# ---------------------------------------------------------------------------
# Tab 3 - HTTP transactions (assignment 1, items 27-29)
# ---------------------------------------------------------------------------

def show_request(tx: pd.Series) -> None:
    """The request half of a transaction: endpoints, headers, URL and form parameters, body."""
    st.markdown("**Request** (client → server)")
    st.write(f"`{tx['client_ip']}:{tx['client_port']}` → "
             f"`{tx['server_ip']}:{tx['server_port']}` · TCP stream {tx['stream']}")
    st.write(f"Version: `{tx['http_version']}` · "
             f"{tx['request_segments']} TCP segment(s): {tx['request_segment_frames']}")
    st.code(tx["request_headers"], language="http")
    if tx["query_params"]:
        st.markdown("Parameters in the **URL query string**:")
        st.json(tx["query_params"])
    if tx["form_params"]:
        st.markdown("Parameters in the **request body** (form):")
        st.json(tx["form_params"])
    elif tx["request_body"]:
        st.markdown("Request body:")
        st.code(tx["request_body"])


def show_response(tx: pd.Series) -> None:
    """The response half of a transaction: headers, the segments it came in, body."""
    st.markdown("**Response** (server → client)")
    if pd.isna(tx["response_frame"]):
        st.warning("No response was captured for this request "
                   "(see the TCP Streams tab for what happened on the connection).")
        return
    st.write(f"Content-Type: `{tx['content_type']}` · "
             f"Content-Length: `{tx['content_length']}` · "
             f"Server: `{tx['server_header'] or 'not present'}`")
    st.write(f"Reassembled from **{tx['response_segments']} TCP segment(s)**: "
             f"frames {tx['response_segment_frames']}")
    if not tx["response_complete"]:
        st.warning("The response body was not fully captured.")
    st.code(tx["response_headers"], language="http")
    if tx["response_body"]:
        with st.expander("Response body"):
            st.code(tx["response_body"])


def show_transaction(tx: pd.Series) -> None:
    """
    The details of one HTTP transaction.

    Args:
        tx: one row of analysis.transactions.
    """
    st.subheader(f"Transaction #{tx['id']}: {tx['method']} {tx['host']}{tx['path']}")
    answered = pd.notna(tx["response_frame"])
    columns = st.columns(4)
    columns[0].metric("Request frame", int(tx["request_frame"]))
    columns[1].metric("Response frame", int(tx["response_frame"]) if answered else "—")
    columns[2].metric("Status", f"{int(tx['status'])} {tx['reason']}"
                      if pd.notna(tx["status"]) else "no response")
    columns[3].metric("Response time", f"{tx['response_time_ms']:.3f} ms"
                      if pd.notna(tx["response_time_ms"]) else "—")

    request_column, response_column = st.columns(2)
    with request_column:
        show_request(tx)
    with response_column:
        show_response(tx)


def show_http_page(analysis: CaptureAnalysis) -> None:
    """The HTTP transactions table, response times, and the details of the selected transaction."""
    transactions = analysis.transactions
    if transactions.empty:
        st.info("No clear-text HTTP traffic was found in this capture. "
                "(HTTPS traffic is encrypted, so its requests cannot be read.)")
        return
    st.caption("Each row is a request matched with its response on the same TCP "
               "connection. Frames are the frames where Wireshark shows the message. "
               "**Click a row** to see its details.")
    table = transactions[["id", "request_frame", "response_frame", "method", "host", "uri",
                          "client_ip", "client_port", "server_ip", "server_port",
                          "status", "response_time_ms", "stream"]]
    event = st.dataframe(
        table, hide_index=True, width="stretch",
        on_select="rerun", selection_mode="single-row", key="tx_table",
        column_config={
            "response_frame": st.column_config.NumberColumn(format="%d"),
            "status": st.column_config.NumberColumn(format="%d"),
            "response_time_ms": st.column_config.NumberColumn("response time (ms)", format="%.3f"),
            "uri": st.column_config.TextColumn(width="medium"),
        })

    st.plotly_chart(charts.response_times(transactions), width="stretch")

    if event.selection.rows:
        show_transaction(transactions.iloc[event.selection.rows[0]])


# ---------------------------------------------------------------------------
# Tab 4 - TCP streams ("Follow TCP stream" view)
# ---------------------------------------------------------------------------

def show_tcp_page(analysis: CaptureAnalysis) -> None:
    """
    Every TCP connection; the selected one is described and its packets listed.
    The selected stream is also attached to the next question in the Ask AI tab.
    """
    streams = analysis.streams
    if streams.empty:
        st.info("No TCP streams in this capture.")
        return
    st.caption("Every TCP connection in the capture. Click a row to see its packets.")
    event = st.dataframe(
        streams[["stream", "client", "server", "app_protocol", "sni", "packets", "bytes",
                 "start_rel", "duration", "syn", "fin", "rst", "http_requests"]],
        hide_index=True, width="stretch", height=300,
        on_select="rerun", selection_mode="single-row", key="stream_table",
        column_config={"start_rel": st.column_config.NumberColumn("start (s)", format="%.3f"),
                       "duration": st.column_config.NumberColumn("duration (s)", format="%.3f")})
    if not event.selection.rows:
        return

    stream_index = int(streams.iloc[event.selection.rows[0]]["stream"])
    st.session_state["ai_stream"] = stream_index          # pre-select it in the AI tab
    description = describe_stream(analysis, stream_index)
    st.subheader(f"TCP stream {stream_index}: {description['client']} → {description['server']}")
    for event_text in description["events"]:
        st.write("• " + event_text)
    st.dataframe(stream_timeline(analysis, stream_index), hide_index=True,
                 width="stretch",
                 column_config={"rel_time": st.column_config.NumberColumn("time (s)", format="%.6f")})


# ---------------------------------------------------------------------------
# Tab 5 - Flows (V2, assignment 2 part C: sections 11-13)
# ---------------------------------------------------------------------------

# the first seven of EXTRA_FEATURES come from packet metadata, the rest from our JSON messages
METADATA_FEATURES = list(EXTRA_FEATURES)[:7]
APPLICATION_FEATURES = list(EXTRA_FEATURES)[7:]


def show_feature_card(name: str, value, what: str, why: str) -> None:
    """
    One of our features: its value, what it describes and why it is useful.

    Args:
        name: the feature name (a key of EXTRA_FEATURES).
        value: its value for the selected flow (None = not available).
        what, why: the two explanations from EXTRA_FEATURES.
    """
    if value is None:
        shown = "n/a"
    elif name.startswith("iat_"):
        shown = format_seconds(value)
    elif name == "mean_response_ms":
        shown = f"{value:,.3f} ms"
    else:
        shown = str(value)
    with st.container(border=True):
        st.html(f'<div class="feat-name">{name}</div><div class="feat-value">{shown}</div>')
        st.caption(f"**What:** {what}")
        st.caption(f"**Why:** {why}")


def show_feature_cards(names: list[str], values: dict) -> None:
    """
    Feature cards, three per row.

    Args:
        names: the features to show, in order.
        values: feature name -> value.
    """
    for start in range(0, len(names), 3):
        columns = st.columns(3)
        for column, name in zip(columns, names[start:start + 3]):
            with column:
                show_feature_card(name, values[name], *EXTRA_FEATURES[name])


def show_flow_definition() -> None:
    """A folded box that explains how flows, clients and directions are defined."""
    with st.expander("How a flow is defined", icon=":material/info:"):
        st.markdown(
            "- **Flow** = bidirectional 5-tuple: the two endpoints (IP, port) and the transport "
            "protocol (TCP / UDP). Packets without ports (ARP, ICMP) are not in a flow.\n"
            "- **Client** is decided by the first rule that applies (`client_rule`): "
            "`SYN` = sent the first SYN without ACK · `well-known` = the side that is *not* on a "
            "port below 1024 · `first` = sent the first packet.\n"
            "- **Direction:** `+1` client → server, `−1` server → client.\n"
            "- Repeated SYN attempts on the same 5-tuple are **one flow** (one `connect()` of the "
            "application), although Wireshark shows each attempt as its own `tcp.stream`. "
            "The price: a later, separate connection that reuses the same source port would "
            "join the same flow.\n"
            "- Flows are numbered from 0, in the order of their first packet.")


def choose_flow(flows: pd.DataFrame) -> pd.Series | None:
    """
    The flows table (section 11), where the user picks a flow.

    Args:
        flows: one row per flow, from find_flows.
    Returns:
        The selected flow, or None if no row is selected.
    """
    st.caption(f"{len(flows)} flow{'s' if len(flows) != 1 else ''}. "
               "**Click a row** to see its features. (Times are local; the date is in "
               "the header above.)")
    table = flows.assign(
        client=flows["client_ip"] + ":" + flows["client_port"].astype(str),
        server=flows["server_ip"] + ":" + flows["server_port"].astype(str),
        start=flows["start"].str[11:], end=flows["end"].str[11:])    # time of day only
    event = st.dataframe(
        table[["flow", "transport", "client", "server", "app_protocol", "start", "end",
               "duration", "packets", "bytes", "client_rule"]],
        hide_index=True, width="stretch", height=min(320, 38 + 35 * len(flows)),
        on_select="rerun", selection_mode="single-row", key="flow_table",
        column_config={"duration": st.column_config.NumberColumn("duration (s)", format="%.6f"),
                       "app_protocol": "app protocol", "client_rule": "client rule"})
    if not event.selection.rows:
        return None
    return flows.iloc[event.selection.rows[0]]


def show_flow_summary(flow: pd.Series) -> None:
    """Section 11: client and server, packets, duration, start and end of the selected flow."""
    st.markdown(f"#### Flow {flow['flow']} · {flow['transport']}")
    columns = st.columns([3, 3, 2, 2])
    columns[0].metric("Client (source)", f"{flow['client_ip']}:{flow['client_port']}")
    columns[1].metric("Server (destination)", f"{flow['server_ip']}:{flow['server_port']}")
    columns[2].metric("Packets", int(flow["packets"]))
    columns[3].metric("Duration", format_seconds(flow["duration"]))
    st.caption(f"**Start:** {flow['start']} · **End:** {flow['end']} (local time) · "
               f"client decided by rule `{flow['client_rule']}` · "
               f"{format_bytes(flow['bytes'])} in total")


def show_basic_features(flow_packets: pd.DataFrame) -> dict:
    """
    Section 12: the basic features of the first WINDOW packets, two charts and the packet table.

    Args:
        flow_packets: the packets of the selected flow.
    Returns:
        The basic feature vector (from features.basic_features).
    """
    st.markdown(f"#### Basic features · first {WINDOW} packets")
    window = first_packets(flow_packets)
    basic = basic_features(flow_packets)
    columns = st.columns(5)
    columns[0].metric("Packets client → server", basic["pkts_c2s"])
    columns[1].metric("Packets server → client", basic["pkts_s2c"])
    columns[2].metric("Bytes client → server", f"{basic['bytes_c2s']:,}")
    columns[3].metric("Bytes server → client", f"{basic['bytes_s2c']:,}")
    columns[4].metric("Duration (window)", format_seconds(basic["duration"]))
    if basic["real_packets"] < WINDOW:
        st.caption(f"The flow has only **{basic['real_packets']}** packets: positions "
                   f"{basic['real_packets'] + 1}–{WINDOW} are padding (size 0, direction 0, "
                   "IAT 0). Direction 0 means \"no packet\".")
    left, right = st.columns(2)
    left.plotly_chart(charts.flow_sizes(window), width="stretch")
    right.plotly_chart(charts.flow_iat(window), width="stretch")
    with st.expander(f"The {WINDOW} packets (size, direction, IAT)"):
        st.dataframe(window, hide_index=True, width="stretch", height=38 + 35 * WINDOW,
                     column_config={"iat": st.column_config.NumberColumn("IAT (s)",
                                                                         format="%.6f")})
    return basic


def show_extra_features(analysis: CaptureAnalysis, flow: pd.Series,
                        flow_packets: pd.DataFrame) -> dict:
    """
    Section 13: our own features, as cards (metadata first, then application layer).

    Args:
        analysis: the capture (for the reassembled payload of the flow).
        flow: the selected flow.
        flow_packets: its packets.
    Returns:
        Our feature values (from features.extra_features).
    """
    st.markdown("#### Our features")
    extra, note = extra_features(flow_packets, flow_payload(analysis, flow))
    st.markdown("##### Metadata")
    st.caption(f"From packet headers and timing, so they work on encrypted traffic too. "
               f"The first five use the {WINDOW}-packet window; `syn_attempts` and "
               "`outcome` look at the whole flow.")
    show_feature_cards(METADATA_FEATURES, extra)
    st.markdown("##### Application layer")
    if note:
        st.info(f"Not available for this flow: {note}. The metadata features above "
                "still apply.", icon=":material/info:")
        with st.expander("What these features would show"):
            show_feature_cards(APPLICATION_FEATURES, extra)
    else:
        st.caption("From our protocol's JSON messages (one per line), read from the "
                   "reassembled TCP stream of the whole flow.")
        show_feature_cards(APPLICATION_FEATURES, extra)
    return extra


def offer_feature_download(analysis: CaptureAnalysis, flow: pd.Series, basic: dict,
                           extra: dict) -> None:
    """A button that downloads the flow's whole feature vector (basic + ours) as a one-row CSV."""
    vector = {"file": analysis.file_name, "flow": int(flow["flow"]),
              "client": f"{flow['client_ip']}:{flow['client_port']}",
              "server": f"{flow['server_ip']}:{flow['server_port']}",
              "transport": flow["transport"], **basic, **extra}
    st.download_button(
        "Download the feature vector (CSV)", pd.DataFrame([vector]).to_csv(index=False),
        file_name=f"{Path(analysis.file_name).stem}_flow{flow['flow']}_features.csv",
        mime="text/csv", icon=":material/download:")


def show_flows_page(analysis: CaptureAnalysis) -> None:
    """The flows of the capture; for the selected flow, sections 11, 12 and 13 of the assignment."""
    flows, flow_packets = load_flows(analysis, capture_key(analysis))
    show_flow_definition()
    if flows.empty:
        st.info("No TCP or UDP flows in this capture.")
        return

    flow = choose_flow(flows)
    if flow is None:
        st.caption(":material/touch_app: Select a flow in the table to see its features.")
        return
    packets = packets_of_flow(flow_packets, int(flow["flow"]))
    show_flow_summary(flow)
    basic = show_basic_features(packets)
    extra = show_extra_features(analysis, flow, packets)
    offer_feature_download(analysis, flow, basic, extra)


# ---------------------------------------------------------------------------
# Tab 6 - Ask AI (assignment 1, items 30-34)
# ---------------------------------------------------------------------------

HEBREW_LETTER = re.compile(r"[֐-׿]")
LATIN_LETTER = re.compile(r"[A-Za-z]")
STREAM_IN_QUESTION = re.compile(r"(?i)(?:stream|סטרים|זרם)\s*#?\s*(\d+)")
CONFIDENCE_BADGES = {"high": "🟢 high", "medium": "🟡 medium", "low": "🔴 low"}


def is_rtl(text: str) -> bool:
    """
    True when the text is mainly Hebrew.

    Hebrew answers contain many English technical terms (GET, frame,
    httpbin.org...), so Hebrew only needs to be at least half as frequent as
    Latin letters to count as a Hebrew text.
    """
    hebrew = len(HEBREW_LETTER.findall(text))
    latin = len(LATIN_LETTER.findall(text))
    return hebrew > 0 and hebrew >= latin * 0.5


def show_text(text: str) -> None:
    """Show markdown, right-aligned and right-to-left when the text is Hebrew."""
    if is_rtl(text):
        # blank lines around the text keep markdown (bold, `code`, lists) working
        st.markdown(f'<div dir="rtl" style="text-align: right">\n\n{text}\n\n</div>',
                    unsafe_allow_html=True)
    else:
        st.markdown(text)


def known_stream_numbers(analysis: CaptureAnalysis) -> set:
    """The TCP stream numbers of the capture."""
    return set(analysis.streams["stream"]) if not analysis.streams.empty else set()


def stream_for_question(text: str, analysis: CaptureAnalysis) -> int | None:
    """
    Decide which TCP stream a question is about.

    Args:
        text: the question.
        analysis: the capture.
    Returns:
        1) a stream number written in the question ("stream 23" / "סטרים 23"), or
        2) the row selected in the TCP Streams tab, or
        None. Numbers that are not streams of this capture are ignored.
    """
    known = known_stream_numbers(analysis)
    match = STREAM_IN_QUESTION.search(text)
    if match and int(match.group(1)) in known:
        return int(match.group(1))
    selected = st.session_state.get("ai_stream")
    return selected if selected in known else None    # may be left from another capture


def show_attached_stream(analysis: CaptureAnalysis, stream_index: int) -> None:
    """
    The chip inside the question box that shows which TCP stream is sent with the
    next question (like an attached file); its ✕ button detaches it.
    """
    description = describe_stream(analysis, stream_index)
    with st.container(horizontal=True, vertical_alignment="center", gap="small",
                      width="content", key="stream_chip"):
        st.markdown(f":material/link: **TCP stream {stream_index}** · "
                    f"`{description['client']}` → `{description['server']}`")
        st.button("✕", key="clear_ai_stream", type="tertiary",
                  help="Detach: don't send this stream with the question",
                  on_click=lambda: st.session_state.pop("ai_stream", None))


def ai_error_message(exc: Exception, model_name: str) -> str:
    """
    A friendly explanation of a failed Gemini request.

    Args:
        exc: the exception raised by the request.
        model_name: the model that was asked.
    Returns:
        The text to show to the user.
    """
    message = str(exc)
    if "429" in message or "RESOURCE_EXHAUSTED" in message:
        return "Gemini free-tier rate limit reached — wait a minute and try again."
    if "timed out" in message.lower() or "timeout" in message.lower():
        return "Gemini did not answer in time. Try again in a moment."
    if "503" in message or "UNAVAILABLE" in message:
        return ("Gemini is temporarily overloaded (error 503, on Google's side). "
                "Wait a few seconds and send the question again.")
    if "404" in message or "not found" in message.lower():
        return (f"Model '{model_name}' is not available for this API key. "
                "Change DEFAULT_MODEL in ai_assistant.py.")
    return f"AI request failed: {message}"


def answer_question(question: str, analysis: CaptureAnalysis, settings: AiSettings) -> None:
    """
    Ask Gemini a question, check its evidence, and add the answer to the history.

    Args:
        question: the user's question.
        analysis: the capture the question is about.
        settings: the AI settings from the sidebar.
    """
    selected_stream = stream_for_question(question, analysis)
    context = build_context(analysis, selected_stream, settings.include_facts)
    if not settings.api_key:
        st.error("Add a Gemini API key in the sidebar or in the .env file.")
        return
    try:
        with st.spinner("Asking Gemini…"):
            result = ask_gemini(question, context, settings.api_key, settings.model_name,
                                settings.mask_pii)
        result = verify_evidence(result, analysis)
        st.session_state.setdefault("history", []).insert(0, (question, result, selected_stream))
    except Exception as exc:
        st.error(ai_error_message(exc, settings.model_name))


def show_answer(question: str, result: AiAnswer, used_stream: int | None) -> None:
    """
    One question and its answer, with the model's confidence, warnings and the
    evidence checked against the capture.
    """
    with st.container(border=True):
        show_text(f"**❓ {question}**")
        show_text(result.answer)
        stream_note = (f" · included details of TCP stream {used_stream}"
                       if used_stream is not None else "")
        st.caption(f"Model confidence: {CONFIDENCE_BADGES.get(result.confidence, result.confidence)}"
                   f"{stream_note}")
        for warning in result.warnings:
            st.warning(warning)
        if result.caveats:
            show_text(f"ℹ️ *{result.caveats}*")
        if result.verification:
            st.markdown("**Evidence (verified against the capture):**")
            evidence = pd.DataFrame(result.verification)
            evidence.insert(2, "model_says",
                            [e.get("description", "") for e in result.evidence][:len(evidence)])
            st.dataframe(evidence, hide_index=True, width="stretch")


def show_ai_page(analysis: CaptureAnalysis, settings: AiSettings) -> None:
    """
    Free-text questions about the capture, answered by Gemini.

    st.chat_input enables its send button while typing (no need to click outside
    the box) and sends on Enter. Inside a container it stays in the page instead
    of being pinned to the bottom, where the tab bar is. (Its RTL typing is in
    style.css.) A stream number written in the question ("stream 23") wins over
    the attached stream.
    """
    attached = st.session_state.get("ai_stream")
    has_attached = attached in known_stream_numbers(analysis)
    if not has_attached:
        st.caption(":material/link_off: No TCP stream attached. To attach one, select a row in the "
                   "TCP tab, or write its number in the question (\"stream 23\").")

    with st.container(key="ask_box", gap=None):
        if has_attached:
            show_attached_stream(analysis, attached)
        question = st.chat_input("Ask anything about this capture (any language)…")

    if question:
        answer_question(question, analysis, settings)
    for past_question, result, used_stream in st.session_state.get("history", []):
        show_answer(past_question, result, used_stream)


# ---------------------------------------------------------------------------
# Tab 7 - Exposure report (creative feature)
# ---------------------------------------------------------------------------

def exposed_in_clear_text(transactions: pd.DataFrame) -> list[dict]:
    """
    What an eavesdropper could read in clear-text HTTP requests.

    Args:
        transactions: the HTTP transactions.
    Returns:
        [{"frame", "what", "value"}]: form fields and URL parameters (with
        e-mails and phone numbers masked), full URLs, User-Agents and cookie headers.
    """
    exposed = []
    for _, tx in transactions.iterrows():
        frame = tx["request_frame"]
        for kind, params in (("form field", tx["form_params"]),
                             ("URL parameter", tx["query_params"])):
            for name, value in params.items():
                exposed.append({"frame": frame, "what": f"{kind}: {name}",
                                "value": mask_personal_data(str(value))})
        exposed.append({"frame": frame, "what": "full URL",
                        "value": f"http://{tx['host']}{tx['uri']}"[:120]})
        if tx["user_agent"]:
            exposed.append({"frame": frame, "what": "browser (User-Agent)",
                            "value": tx["user_agent"][:120]})
        if "cookie:" in tx["request_headers"].lower():
            exposed.append({"frame": frame, "what": "cookie header",
                            "value": "(session cookie sent in clear text)"})
    return exposed


def show_clear_text_exposure(transactions: pd.DataFrame) -> None:
    """The left column of the report: what was readable in clear-text HTTP."""
    st.markdown("##### Readable in clear-text HTTP")
    if transactions.empty:
        st.success("No clear-text HTTP requests — page contents and form data were not exposed.")
        return
    exposed = exposed_in_clear_text(transactions)
    sensitive = sum(1 for item in exposed if item["what"].startswith(("form", "URL")))
    if sensitive:
        st.error(f"⚠️ {sensitive} form/URL values were sent without encryption. "
                 "Anyone on the network path could read them.")
    st.dataframe(pd.DataFrame(exposed), hide_index=True, width="stretch")


def show_tls_exposure(streams: pd.DataFrame) -> None:
    """The right column of the report: what is still visible in encrypted HTTPS (site names, sizes)."""
    st.markdown("##### Still visible in encrypted HTTPS")
    tls = streams[streams["app_protocol"] == "TLS"] if not streams.empty else streams
    if tls.empty:
        st.info("No TLS connections in this capture.")
        return
    st.write("Contents are encrypted, but these are still visible: "
             "**IP addresses, ports, timing, sizes, and the site name (SNI)** "
             "sent in clear text in the TLS Client Hello.")
    sites = (tls.groupby(tls["sni"].fillna("(no SNI seen)"))
             .agg(connections=("stream", "count"), bytes=("bytes", "sum"),
                  first_frame=("first_frame", "min"))
             .sort_values("bytes", ascending=False).reset_index())
    sites["bytes"] = sites["bytes"].map(format_bytes)
    st.dataframe(sites, hide_index=True, width="stretch")


def show_exposure_page(analysis: CaptureAnalysis) -> None:
    """What could an eavesdropper on this network learn: clear-text HTTP vs. encrypted HTTPS."""
    streams, transactions = analysis.streams, analysis.transactions
    st.markdown("#### What could an eavesdropper on this network learn?")
    st.caption("Compares what is readable in clear-text HTTP with what is still visible "
               "in encrypted HTTPS traffic (the topic of parts 19–22).")

    http_streams = (set(streams.loc[streams["app_protocol"] == "HTTP", "stream"])
                    if not streams.empty else set())
    st.plotly_chart(charts.encrypted_vs_plain(analysis.packets, http_streams), width="stretch")

    left, right = st.columns(2)
    with left:
        show_clear_text_exposure(transactions)
    with right:
        show_tls_exposure(streams)

    problems = (transactions[transactions["status"].isna() | (transactions["status"] >= 400)]
                if not transactions.empty else transactions)
    if not problems.empty:
        st.markdown("##### HTTP problems")
        st.dataframe(problems[["id", "request_frame", "response_frame", "method", "host",
                               "path", "status", "reason"]],
                     hide_index=True, width="stretch")


# ---------------------------------------------------------------------------
# The page
# ---------------------------------------------------------------------------

# tab key -> the function that draws it (the Ask AI tab also needs the AI settings)
PAGE_VIEWS = {
    "overview": show_overview_page,
    "packets": show_packets_page,
    "http": show_http_page,
    "tcp": show_tcp_page,
    "flows": show_flows_page,
    "exposure": show_exposure_page,
}


def main() -> None:
    """
    Draw the dashboard.

    Pseudocode:
        draw the sidebar; if no capture is chosen, show the welcome page and stop
        draw the header metrics of the capture
        clear the selections if the capture changed
        draw the tab bar, then only the tab that is open
    """
    inject_style()
    analysis, ai_settings = show_sidebar()
    if analysis is None:
        show_welcome()
        return
    show_header(analysis)
    forget_selections_on_new_capture(analysis)
    page = choose_page()
    if page == "ai":
        show_ai_page(analysis, ai_settings)
    else:
        PAGE_VIEWS[page](analysis)


main()
