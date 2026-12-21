"""
features.py - Dashboard V2: flow features (assignment 2, sections 12-13)
=======================================================================
Works on the packets of ONE flow, as returned by flows.packets_of_flow()
(columns: frame, time, length, direction, tcp_flags, payload_len, ...).

Basic feature set (section 12)
------------------------------
Only the first N = 30 packets of the flow are used (the "window"):
  size_i       frame length of packet i in bytes (Wireshark's "Length" column)
  dir_i        +1 = client -> server, -1 = server -> client
  iat_i        seconds since the previous packet of the same flow (either direction);
               0 for the first packet
  pkts_c2s / pkts_s2c     number of packets in each direction
  bytes_c2s / bytes_s2c   sum of the frame lengths in each direction
  duration     time from the first to the last packet of the window (seconds)
  real_packets how many of the N positions hold a real packet

Fewer than N packets: the missing positions are padded with size 0, dir 0 and
iat 0. Direction 0 means "no packet", so a padded position can never be
mistaken for a real one, and every flow gives a vector of the same length.
More than N packets: only the first N are used, also for the counts, bytes and
duration, so all the basic features describe the same window.
"""

from __future__ import annotations

import json
from collections import Counter

import pandas as pd

from flows import CLIENT_TO_SERVER, SERVER_TO_CLIENT

WINDOW = 30
PAD_DIRECTION = 0


def first_packets(flow_packets: pd.DataFrame, n: int = WINDOW) -> pd.DataFrame:
    """
    The per-packet basic features as a table of exactly n rows (position 1..n):
    frame, size, direction, iat, padded. Padded rows have frame = None.
    """
    window = flow_packets.head(n)
    times = window["time"].to_numpy(dtype=float)
    iat = [0.0] + [float(b - a) for a, b in zip(times[:-1], times[1:])]
    table = pd.DataFrame({
        "position": range(1, len(window) + 1),
        "frame": window["frame"].astype("Int64").tolist(),
        "size": window["length"].astype(int).tolist(),
        "direction": window["direction"].astype(int).tolist(),
        "iat": iat,
        "padded": False,
    })
    missing = n - len(window)
    if missing > 0:
        padding = pd.DataFrame({
            "position": range(len(window) + 1, n + 1),
            "frame": pd.array([None] * missing, dtype="Int64"),
            "size": 0, "direction": PAD_DIRECTION, "iat": 0.0, "padded": True,
        })
        table = pd.concat([table, padding], ignore_index=True)
    return table


def basic_features(flow_packets: pd.DataFrame, n: int = WINDOW) -> dict:
    """The section 12 feature vector of one flow, as a flat dict (same keys for every flow)."""
    table = first_packets(flow_packets, n)
    real = table[~table["padded"]]
    c2s = real[real["direction"] == CLIENT_TO_SERVER]
    s2c = real[real["direction"] == SERVER_TO_CLIENT]
    window = flow_packets.head(n)

    vector = {
        "real_packets": len(real),
        "pkts_c2s": len(c2s), "pkts_s2c": len(s2c),
        "bytes_c2s": int(c2s["size"].sum()), "bytes_s2c": int(s2c["size"].sum()),
        "duration": float(window["time"].iloc[-1] - window["time"].iloc[0]) if len(window) else 0.0,
    }
    for row in table.itertuples():
        vector[f"size_{row.position}"] = int(row.size)
    for row in table.itertuples():
        vector[f"dir_{row.position}"] = int(row.direction)
    for row in table.itertuples():
        vector[f"iat_{row.position}"] = float(row.iat)
    return vector


# ===========================================================================
# Our own features (section 13)
# ===========================================================================
# Metadata features use the same first-30-packet window as the basic set, and
# also work on encrypted traffic. Application features read the messages of our
# client / proxy / server protocol (one JSON object per line, ending with "\n"),
# which is not encrypted; they use the whole flow, because a message is a unit
# of the conversation, not of the packet window.

# name -> (what it describes, why it can help to classify traffic)
EXTRA_FEATURES: dict[str, tuple[str, str]] = {
    "direction_changes": (
        "How many times the direction changes between consecutive data packets "
        "(packets with payload; pure ACKs are skipped).",
        "Counts the turns of the conversation. Request/response protocols (our calc/GPT "
        "messages, HTTP/1.1) change direction about twice per request, while a download "
        "or a video stream changes direction rarely."),
    "max_burst": (
        "The longest run of consecutive data packets in the same direction.",
        "Short bursts (1-2) mean small interactive messages; long bursts mean bulk "
        "transfer (file download, streaming). It separates chatty from bulk traffic "
        "even when the content is encrypted."),
    "payload_ratio_s2c_c2s": (
        "Payload bytes server->client divided by payload bytes client->server "
        "(TCP payload only, so header sizes do not hide the real balance).",
        "Downloads and web pages are far above 1, uploads below 1, a symmetric "
        "protocol near 1. In our system a GPT answer makes the ratio much larger "
        "than a calc answer."),
    "iat_mean": (
        "Mean time between packets of the window (seconds).",
        "Machine-to-machine traffic on one host has tiny gaps, traffic paced by a "
        "person or by retries has large ones."),
    "iat_std": (
        "Standard deviation of the time between packets of the window (seconds).",
        "Regular timing (low value) fits automatic or periodic traffic, such as the "
        "SYN retries of scenario 3; irregular timing fits a person typing requests."),
    "syn_attempts": (
        "How many SYN packets (without ACK) the client sent.",
        "More than one SYN on the same 5-tuple means the operating system retried a "
        "connection that was not answered or was refused."),
    "outcome": (
        "How the TCP connection ended: refused (only SYN and RST, no payload), "
        "reset (RST after a connection), closed (FIN), or open (no end in the capture).",
        "A refused flow is a service that is not available (scenario 3: the server "
        "was shut down). Many refused flows to many ports would look like a port scan."),
    "messages_c2s": (
        "Number of complete JSON messages (lines ending with \\n) client->server.",
        "The number of requests. Counted on the reassembled TCP stream, so a message "
        "split over several segments still counts once."),
    "messages_s2c": (
        "Number of complete JSON messages server->client.",
        "The number of responses. Fewer responses than requests means requests that "
        "were not answered."),
    "repeated_requests": (
        "Requests with the same mode and data as an earlier request in the flow "
        "(options are ignored, like the proxy's cache key).",
        "Repeats are what a cache can answer. On the client->proxy flow of scenario 2 "
        "there is a repeat, while on the proxy->server flow there is none, because the "
        "proxy answered it from its cache."),
    "cache_hits": (
        "Responses with meta.from_cache = true.",
        "Shows where answers come from; together with repeated_requests it shows "
        "whether a cache is in the path."),
    "error_responses": (
        "Responses with ok = false.",
        "Errors such as 'Server unavailable' mark a failing service behind the proxy."),
    "mean_response_ms": (
        "Mean time from a request to its response (the frames that carried their "
        "last byte; requests and responses are matched in order).",
        "Cache hits and calc requests are answered in about a millisecond, GPT "
        "requests and failing upstream servers take much longer."),
    "modes": (
        "How many requests of each mode (calc / gpt).",
        "The kind of work requested; GPT requests have bigger and slower answers."),
}

NOT_AVAILABLE = None    # value of application features for flows that are not our protocol


def _data_packets(window: pd.DataFrame) -> pd.DataFrame:
    return window[window["payload_len"] > 0]


def _direction_changes(window: pd.DataFrame) -> int:
    dirs = _data_packets(window)["direction"].tolist()
    return sum(1 for a, b in zip(dirs, dirs[1:]) if a != b)


def _max_burst(window: pd.DataFrame) -> int:
    longest = current = 0
    previous = None
    for d in _data_packets(window)["direction"]:
        current = current + 1 if d == previous else 1
        longest, previous = max(longest, current), d
    return longest


def _outcome(flow_packets: pd.DataFrame) -> str:
    flags = flow_packets["tcp_flags"].fillna("")
    if flow_packets["transport"].iloc[0] != "TCP":
        return "n/a (UDP)"
    if flags.str.contains("RST").any():
        refused = flow_packets["payload_len"].sum() == 0 and not (
            flags.str.contains("SYN") & flags.str.contains("ACK")
            & (flow_packets["direction"] == SERVER_TO_CLIENT)
            & ~flags.str.contains("RST")).any()
        return "refused" if refused else "reset"
    if flags.str.contains("FIN").any():
        return "closed"
    return "open"


def json_messages(data: bytes, chunks: list) -> list[dict]:
    """
    Split one direction of the stream into messages (one JSON object per line).
    Returns [{"json": parsed object or None, "frame", "time"}]; frame/time are of the
    frame that carried the last byte of the message (where Wireshark would show it).
    An incomplete last line (no "\\n") is not a message.
    """
    messages, start = [], 0
    while (end := data.find(b"\n", start)) != -1:
        line = data[start:end].strip()
        if line:
            # the "\n" is the last byte of the message
            chunk = next((c for c in chunks if c[0] <= end < c[1]), None)
            try:
                parsed = json.loads(line.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                parsed = None
            messages.append({"json": parsed if isinstance(parsed, dict) else None,
                             "frame": chunk[2] if chunk else None,
                             "time": chunk[3] if chunk else None})
        start = end + 1
    return messages


def _application_features(payload: dict[str, tuple[bytes, list]]) -> tuple[dict, str | None]:
    """Features of our JSON-lines protocol; (features, reason they are not available)."""
    requests = json_messages(*payload["c2s"])
    responses = json_messages(*payload["s2c"])
    keys = ("messages_c2s", "messages_s2c", "repeated_requests", "cache_hits",
            "error_responses", "mean_response_ms", "modes")
    if not requests and not responses:
        return dict.fromkeys(keys, NOT_AVAILABLE), "no application data in this flow"
    if any(m["json"] is None for m in requests + responses):
        return (dict.fromkeys(keys, NOT_AVAILABLE),
                "the payload is not our JSON-lines protocol (for example encrypted TLS)")

    seen, repeated, modes = set(), 0, Counter()
    for m in requests:
        body = m["json"]
        modes[str(body.get("mode"))] += 1
        key = json.dumps([body.get("mode"), body.get("data")], sort_keys=True)
        repeated += key in seen
        seen.add(key)

    delays = [(resp["time"] - req["time"]) * 1000
              for req, resp in zip(requests, responses)
              if req["time"] is not None and resp["time"] is not None]
    meta = [r["json"].get("meta") or {} for r in responses]
    return {
        "messages_c2s": len(requests),
        "messages_s2c": len(responses),
        "repeated_requests": repeated,
        "cache_hits": sum(1 for m in meta if m.get("from_cache") is True),
        "error_responses": sum(1 for r in responses if r["json"].get("ok") is False),
        "mean_response_ms": round(sum(delays) / len(delays), 3) if delays else NOT_AVAILABLE,
        "modes": ", ".join(f"{k}: {v}" for k, v in sorted(modes.items())) or "-",
    }, None


def extra_features(flow_packets: pd.DataFrame, payload: dict[str, tuple[bytes, list]],
                   n: int = WINDOW) -> tuple[dict, str | None]:
    """
    Our own features of one flow (keys as in EXTRA_FEATURES).
    payload comes from flows.flow_payload(). Returns (features, note), where note
    explains why the application features are not available (None if they are).
    """
    window = flow_packets.head(n)
    c2s = int(window.loc[window["direction"] == CLIENT_TO_SERVER, "payload_len"].sum())
    s2c = int(window.loc[window["direction"] == SERVER_TO_CLIENT, "payload_len"].sum())
    iats = window["time"].diff().dropna()
    flags = flow_packets["tcp_flags"].fillna("")

    features = {
        "direction_changes": _direction_changes(window),
        "max_burst": _max_burst(window),
        # no payload from the client: the ratio is not defined
        "payload_ratio_s2c_c2s": round(s2c / c2s, 3) if c2s else NOT_AVAILABLE,
        "iat_mean": float(iats.mean()) if len(iats) else 0.0,
        "iat_std": float(iats.std(ddof=0)) if len(iats) else 0.0,
        "syn_attempts": int((flags.str.contains("SYN") & ~flags.str.contains("ACK")
                             & (flow_packets["direction"] == CLIENT_TO_SERVER)).sum()),
        "outcome": _outcome(flow_packets),
    }
    app, note = _application_features(payload)
    features.update(app)
    return features, note
