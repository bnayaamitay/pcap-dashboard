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


def _gaps(times) -> list[float]:
    """
    The inter-arrival times (IAT) of a list of packet times.

    Args:
        times: the times of the packets, in order.
    Returns:
        The time since the previous packet, for every packet (0 for the first one).
    """
    return [0.0] + [float(later - earlier) for earlier, later in zip(times[:-1], times[1:])]


def first_packets(flow_packets: pd.DataFrame, n: int = WINDOW) -> pd.DataFrame:
    """
    The per-packet basic features of a flow's first n packets.

    Args:
        flow_packets: the packets of one flow (from flows.packets_of_flow).
        n: the window size.
    Returns:
        A table of exactly n rows (position 1..n) with frame, size, direction,
        iat and padded. When the flow is shorter than n, the missing rows are
        padding: frame None, size 0, direction 0, iat 0 and padded True.
    """
    window = flow_packets.head(n)
    table = pd.DataFrame({
        "position": range(1, len(window) + 1),
        "frame": window["frame"].astype("Int64").tolist(),
        "size": window["length"].astype(int).tolist(),
        "direction": window["direction"].astype(int).tolist(),
        "iat": _gaps(window["time"].to_numpy(dtype=float)),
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
    """
    The section 12 feature vector of one flow.

    Args:
        flow_packets: the packets of one flow (from flows.packets_of_flow).
        n: the window size.
    Returns:
        A flat dict with the same keys for every flow: real_packets, pkts_c2s,
        pkts_s2c, bytes_c2s, bytes_s2c, duration, then size_1..size_n,
        dir_1..dir_n and iat_1..iat_n.
    """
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
        "Payload bytes server→client divided by payload bytes client→server "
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
        "SYN retries of a refused connection; irregular timing fits a person typing requests."),
    "syn_attempts": (
        "How many SYN packets (without ACK) the client sent.",
        "More than one SYN on the same 5-tuple means the operating system retried a "
        "connection that was not answered or was refused."),
    "outcome": (
        "How the TCP connection ended: refused (only SYN and RST, no payload), "
        "reset (RST after a connection), closed (FIN), or open (no end in the capture).",
        "A refused flow is a service that is not available, for example a server that "
        "was shut down. Many refused flows to many ports would look like a port scan."),
    "messages_c2s": (
        "Number of complete JSON messages (lines ending with \\n) client→server.",
        "The number of requests. Counted on the reassembled TCP stream, so a message "
        "split over several segments still counts once."),
    "messages_s2c": (
        "Number of complete JSON messages server→client.",
        "The number of responses. Fewer responses than requests means requests that "
        "were not answered."),
    "repeated_requests": (
        "Requests with the same mode and data as an earlier request in the flow "
        "(options are ignored, like the proxy's cache key).",
        "Repeats are what a cache can answer. When the client→proxy flow has repeats "
        "and the proxy→server flow behind it does not, the proxy answered them from "
        "its cache."),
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
        "requests and failing upstream servers take much longer. One slow answer "
        "pulls the mean far up, so response_ms_by_mode shows the time of each mode."),
    "response_ms_by_mode": (
        "Mean response time for each mode (calc / gpt) separately.",
        "A flow with fast calc answers and one slow GPT answer has a mean that fits "
        "neither; split by mode, each time describes real requests. A slow calc "
        "answer then stands out (for example a server that is down behind the proxy)."),
    "modes": (
        "How many requests of each mode (calc / gpt).",
        "The kind of work requested; GPT requests have bigger and slower answers."),
}

NOT_AVAILABLE = None    # value of application features for flows that are not our protocol


def _data_packets(window: pd.DataFrame) -> pd.DataFrame:
    """The packets that carry payload (pure ACKs and other empty packets are left out)."""
    return window[window["payload_len"] > 0]


def _direction_changes(window: pd.DataFrame) -> int:
    """
    How many times the direction changes between consecutive data packets.

    Args:
        window: the packets of the window.
    Returns:
        The number of changes, e.g. 5 for request, response, request, response,
        request, response.
    """
    directions = _data_packets(window)["direction"].tolist()
    return sum(1 for current, following in zip(directions, directions[1:]) if current != following)


def _max_burst(window: pd.DataFrame) -> int:
    """
    The longest run of consecutive data packets in the same direction.

    Args:
        window: the packets of the window.
    Returns:
        The length of the longest run (0 when no packet carries payload).
    """
    longest = current_run = 0
    previous_direction = None
    for direction in _data_packets(window)["direction"]:
        current_run = current_run + 1 if direction == previous_direction else 1
        longest, previous_direction = max(longest, current_run), direction
    return longest


def _outcome(flow_packets: pd.DataFrame) -> str:
    """
    How a TCP connection ended.

    Args:
        flow_packets: all the packets of the flow.
    Returns:
        "refused", "reset", "closed" or "open" (or "n/a (UDP)" for a UDP flow).

    Pseudocode:
        if there is an RST:
            no payload at all and the server never sent SYN-ACK -> "refused"
            (the service is not available), otherwise -> "reset"
        else if there is a FIN -> "closed"
        else -> "open" (the connection did not end inside the capture)
    """
    flags = flow_packets["tcp_flags"].fillna("")
    if flow_packets["transport"].iloc[0] != "TCP":
        return "n/a (UDP)"
    if flags.str.contains("RST").any():
        server_accepted = (flags.str.contains("SYN") & flags.str.contains("ACK")
                           & (flow_packets["direction"] == SERVER_TO_CLIENT)
                           & ~flags.str.contains("RST")).any()
        refused = flow_packets["payload_len"].sum() == 0 and not server_accepted
        return "refused" if refused else "reset"
    if flags.str.contains("FIN").any():
        return "closed"
    return "open"


def _chunk_containing(chunks: list, offset: int):
    """The chunk (start, end, frame, time) that carried the byte at offset, or None."""
    return next((chunk for chunk in chunks if chunk[0] <= offset < chunk[1]), None)


def _parse_json_object(line: bytes) -> dict | None:
    """The JSON object in a line, or None if the line is not a JSON object."""
    try:
        parsed = json.loads(line.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    return parsed if isinstance(parsed, dict) else None


def json_messages(data: bytes, chunks: list) -> list[dict]:
    """
    Split one direction of a stream into messages of our protocol (one JSON object per line).

    Args:
        data, chunks: one reassembled direction, as returned by pcap_analyzer.reassemble().
    Returns:
        [{"json": the parsed object or None, "frame", "time"}], one per line. frame
        and time are of the frame that carried the last byte of the message (its
        "\\n"), where Wireshark would show it. An incomplete last line (no "\\n")
        is not a message.

    Pseudocode:
        start = 0
        while there is a "\\n" after start:
            the line is data[start : that "\\n"]; skip it if it is empty
            parse it as JSON, and find the frame that carried the "\\n"
            start = right after the "\\n"
    """
    messages, start = [], 0
    while (end := data.find(b"\n", start)) != -1:
        line = data[start:end].strip()
        if line:
            chunk = _chunk_containing(chunks, end)
            messages.append({"json": _parse_json_object(line),
                             "frame": chunk[2] if chunk else None,
                             "time": chunk[3] if chunk else None})
        start = end + 1
    return messages


APPLICATION_KEYS = ("messages_c2s", "messages_s2c", "repeated_requests", "cache_hits",
                    "error_responses", "mean_response_ms", "response_ms_by_mode", "modes")


def _repeats_and_modes(requests: list[dict]) -> tuple[int, Counter]:
    """
    Count repeated requests and the requests of each mode.

    A request repeats an earlier one when it has the same mode and data; options
    are ignored, like in the proxy's cache key.

    Args:
        requests: the client's messages (from json_messages).
    Returns:
        (number of repeated requests, mode -> number of requests).
    """
    seen, repeated, modes = set(), 0, Counter()
    for request in requests:
        body = request["json"]
        modes[str(body.get("mode"))] += 1
        key = json.dumps([body.get("mode"), body.get("data")], sort_keys=True)
        repeated += key in seen
        seen.add(key)
    return repeated, modes


def _mean_response_ms(requests: list[dict], responses: list[dict]) -> float | None:
    """
    The mean time from a request to its response, in milliseconds.

    Requests and responses are matched in order (the i-th response answers the
    i-th request), as in our protocol.

    Args:
        requests, responses: the messages of the two directions (from json_messages).
    Returns:
        The mean in ms (3 decimals), or NOT_AVAILABLE when nothing can be matched.
    """
    delays = [(response["time"] - request["time"]) * 1000
              for request, response in zip(requests, responses)
              if request["time"] is not None and response["time"] is not None]
    return round(sum(delays) / len(delays), 3) if delays else NOT_AVAILABLE


def _response_ms_by_mode(requests: list[dict], responses: list[dict]) -> str | None:
    """
    The mean response time of each mode, in milliseconds.

    Requests and responses are matched in order, like in _mean_response_ms.

    Args:
        requests, responses: the messages of the two directions (from json_messages).
    Returns:
        Text such as "calc: 2.816 ms, gpt: 3,452.642 ms", or NOT_AVAILABLE when
        nothing can be matched.
    """
    delays_by_mode: dict[str, list[float]] = {}
    for request, response in zip(requests, responses):
        if request["time"] is None or response["time"] is None:
            continue
        mode = str(request["json"].get("mode"))
        delays_by_mode.setdefault(mode, []).append((response["time"] - request["time"]) * 1000)
    if not delays_by_mode:
        return NOT_AVAILABLE
    return ", ".join(f"{mode}: {sum(delays) / len(delays):,.3f} ms"
                     for mode, delays in sorted(delays_by_mode.items()))


def _application_features(payload: dict[str, tuple[bytes, list]]) -> tuple[dict, str | None]:
    """
    The features of our JSON-lines protocol.

    Args:
        payload: the flow's reassembled bytes, from flows.flow_payload().
    Returns:
        (features, note): the values of APPLICATION_KEYS, and None, or all values
        NOT_AVAILABLE and a note that explains why (no data, or not our protocol).
    """
    requests = json_messages(*payload["c2s"])
    responses = json_messages(*payload["s2c"])
    if not requests and not responses:
        return dict.fromkeys(APPLICATION_KEYS, NOT_AVAILABLE), "no application data in this flow"
    if any(message["json"] is None for message in requests + responses):
        return (dict.fromkeys(APPLICATION_KEYS, NOT_AVAILABLE),
                "the payload is not our JSON-lines protocol (for example encrypted TLS)")

    repeated, modes = _repeats_and_modes(requests)
    meta = [response["json"].get("meta") or {} for response in responses]
    return {
        "messages_c2s": len(requests),
        "messages_s2c": len(responses),
        "repeated_requests": repeated,
        "cache_hits": sum(1 for m in meta if m.get("from_cache") is True),
        "error_responses": sum(1 for response in responses if response["json"].get("ok") is False),
        "mean_response_ms": _mean_response_ms(requests, responses),
        "response_ms_by_mode": _response_ms_by_mode(requests, responses),
        "modes": ", ".join(f"{mode}: {count}" for mode, count in sorted(modes.items())) or "-",
    }, None


def _syn_attempts(flow_packets: pd.DataFrame) -> int:
    """How many SYN packets without ACK the client sent (more than 1 = the OS retried)."""
    flags = flow_packets["tcp_flags"].fillna("")
    return int((flags.str.contains("SYN") & ~flags.str.contains("ACK")
                & (flow_packets["direction"] == CLIENT_TO_SERVER)).sum())


def _metadata_features(flow_packets: pd.DataFrame, n: int) -> dict:
    """
    Our features that use only packet headers and timing (they work on encrypted traffic too).

    Args:
        flow_packets: all the packets of the flow.
        n: the window size (the first five features use the first n packets).
    Returns:
        direction_changes, max_burst, payload_ratio_s2c_c2s, iat_mean, iat_std,
        syn_attempts and outcome.
    """
    window = flow_packets.head(n)
    payload_c2s = int(window.loc[window["direction"] == CLIENT_TO_SERVER, "payload_len"].sum())
    payload_s2c = int(window.loc[window["direction"] == SERVER_TO_CLIENT, "payload_len"].sum())
    gaps = window["time"].diff().dropna()
    return {
        "direction_changes": _direction_changes(window),
        "max_burst": _max_burst(window),
        # no payload from the client: the ratio is not defined
        "payload_ratio_s2c_c2s": round(payload_s2c / payload_c2s, 3) if payload_c2s else NOT_AVAILABLE,
        "iat_mean": float(gaps.mean()) if len(gaps) else 0.0,
        "iat_std": float(gaps.std(ddof=0)) if len(gaps) else 0.0,
        "syn_attempts": _syn_attempts(flow_packets),
        "outcome": _outcome(flow_packets),
    }


def extra_features(flow_packets: pd.DataFrame, payload: dict[str, tuple[bytes, list]],
                   n: int = WINDOW) -> tuple[dict, str | None]:
    """
    Our own features of one flow (section 13).

    Args:
        flow_packets: the packets of the flow (from flows.packets_of_flow).
        payload: its reassembled bytes (from flows.flow_payload).
        n: the window size.
    Returns:
        (features, note): the values of all the features in EXTRA_FEATURES, and a
        note that explains why the application features are not available (None
        if they are).
    """
    features = _metadata_features(flow_packets, n)
    application, note = _application_features(payload)
    features.update(application)
    return features, note
