"""
pcap_analyzer.py
================
Reads a PCAP / PCAPNG file and extracts structured information from it.

Everything in this module is computed by our own code from the raw packets.
scapy is used only to decode packet headers (Ethernet / IP / TCP / UDP / DNS);
TCP reassembly, HTTP parsing, request/response matching and TLS SNI extraction
are implemented here.

Frame numbers are 1-based and follow the order of packets in the file,
exactly like Wireshark's "No." column, so every result can be checked
against Wireshark.

How the analysis works (see analyze_pcap):
    pass 1: read every packet into one row of the packet table, and add every
            TCP packet to its TCP stream (connection)
    pass 2: for every TCP stream, rebuild the bytes of each direction, then read
            the HTTP messages or the TLS server name in them
    finally: collect host names and build the capture summary
"""

from __future__ import annotations

import bisect
import gzip
import zlib
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pandas as pd
from scapy.layers.dns import DNS
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Ether
from scapy.utils import PcapReader

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

# Well-known UDP ports -> protocol name (used to label UDP packets).
UDP_PORT_NAMES = {
    53: "DNS", 67: "DHCP", 68: "DHCP", 123: "NTP", 137: "NBNS", 138: "NetBIOS",
    443: "QUIC", 1900: "SSDP", 3478: "STUN", 5353: "MDNS", 5355: "LLMNR",
}

# TCP flag bits.
FIN, SYN, RST, PSH, ACK = 0x01, 0x02, 0x04, 0x08, 0x10

HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ",
                b"OPTIONS ", b"PATCH ", b"CONNECT ", b"TRACE ")

# Maximum number of body bytes we keep as a readable preview.
BODY_PREVIEW_LIMIT = 3000

# TCP sequence numbers are 32-bit and wrap around to 0.
SEQ_MODULO = 2**32
HALF_SEQ_SPACE = 2**31

# An (IP address, port) pair.
Endpoint = tuple[str, int]
# (start offset, end offset, frame number, time): which frame carried which bytes of a stream.
Chunk = tuple[int, int, int, float]


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------

@dataclass
class Segment:
    """One TCP segment that carried payload."""
    seq: int
    payload: bytes
    frame: int
    time: float


@dataclass
class TcpStream:
    """All the information we collect about one TCP connection."""
    index: int                       # like Wireshark's tcp.stream (0-based)
    endpoint_a: Endpoint             # first endpoint seen
    endpoint_b: Endpoint
    frames: list[int] = field(default_factory=list)
    first_time: float = 0.0
    last_time: float = 0.0
    total_bytes: int = 0
    flag_counts: Counter = field(default_factory=Counter)
    client: Endpoint | None = None   # sender of the first pure SYN
    # payload segments, keyed by the sending endpoint
    segments: dict[Endpoint, list[Segment]] = field(
        default_factory=lambda: defaultdict(list))


@dataclass
class HttpMessage:
    """A single HTTP request or response reassembled from a TCP stream."""
    kind: str                        # "request" or "response"
    start_line: str
    headers: dict[str, str]          # header names in lower case
    raw_header: str
    body: bytes
    first_frame: int
    last_frame: int                  # Wireshark shows the message in this frame
    time: float                      # time of last_frame
    segment_frames: list[int]        # frames that carried bytes of this message
    complete: bool
    method: str | None = None
    uri: str | None = None
    version: str | None = None
    status: int | None = None
    reason: str | None = None


@dataclass
class CaptureAnalysis:
    """The full result of analysing one capture file."""
    file_name: str
    summary: dict
    packets: pd.DataFrame            # one row per frame
    streams: pd.DataFrame            # one row per TCP stream
    transactions: pd.DataFrame       # one row per HTTP request/response pair
    hostnames: dict[str, list[str]]  # IP -> names learned from DNS / SNI / Host
    # V2: the reassembled bytes of every TCP direction, for application-layer flow features.
    # tcp_data[stream][(ip, port) of the sender] = (data, chunks), as returned by reassemble().
    tcp_data: dict[int, dict[Endpoint, tuple[bytes, list]]] = field(default_factory=dict)


@dataclass
class _PacketPass:
    """What pass 1 collects while reading the packets (see _read_packets)."""
    rows: list[dict] = field(default_factory=list)                   # one per frame
    streams_by_endpoints: dict[frozenset, TcpStream] = field(default_factory=dict)
    streams: list[TcpStream] = field(default_factory=list)           # in order of first packet
    dns_names: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))


@dataclass
class _StreamPass:
    """What pass 2 collects while analysing the TCP streams (see _analyse_streams)."""
    stream_rows: list[dict] = field(default_factory=list)            # one per stream
    transactions: list[dict] = field(default_factory=list)           # one per HTTP request
    tcp_data: dict[int, dict[Endpoint, tuple[bytes, list]]] = field(default_factory=dict)
    sni_names: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    http_hosts: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    frame_labels: dict[int, tuple[str, str]] = field(default_factory=dict)  # frame -> (protocol, info)


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def _flags_to_text(flags: int) -> str:
    """
    Convert TCP flag bits to Wireshark-like text.

    Args:
        flags: the flag bits of a TCP header.
    Returns:
        The names of the flags that are set, e.g. "SYN, ACK".
    """
    names = [(SYN, "SYN"), (FIN, "FIN"), (RST, "RST"), (PSH, "PSH"), (ACK, "ACK")]
    return ", ".join(name for bit, name in names if flags & bit)


def _tcp_payload(pkt, ip_layer) -> bytes:
    """
    Return the real TCP payload of a packet.

    The length is computed from the IP header, because scapy may append the
    Ethernet padding bytes of short frames to the payload.

    Args:
        pkt: a scapy packet with a TCP layer.
        ip_layer: its IP or IPv6 layer.
    Returns:
        The payload bytes (possibly empty).
    """
    tcp = pkt[TCP]
    header_len = (tcp.dataofs or 5) * 4
    if isinstance(ip_layer, IP):
        payload_len = ip_layer.len - ip_layer.ihl * 4 - header_len
    else:  # IPv6 (assumes no extension headers, which is the normal case)
        payload_len = ip_layer.plen - header_len
    raw = bytes(tcp.payload)
    return raw[:max(payload_len, 0)]


def _decode_body(body: bytes, headers: dict[str, str]) -> bytes:
    """
    Undo gzip / deflate content encoding when possible.

    Args:
        body: the body bytes as they were sent.
        headers: the message headers (lower-case names).
    Returns:
        The decoded body, or the original bytes if it cannot be decoded.
    """
    encoding = headers.get("content-encoding", "").lower()
    try:
        if "gzip" in encoding:
            return gzip.decompress(body)
        if "deflate" in encoding:
            try:
                return zlib.decompress(body)
            except zlib.error:
                return zlib.decompress(body, -zlib.MAX_WBITS)
    except (OSError, zlib.error, EOFError):
        pass  # truncated / unsupported -> keep the original bytes
    return body


def _body_preview(body: bytes, headers: dict[str, str]) -> str:
    """
    Make a readable preview of a body.

    Args:
        body: the decoded body.
        headers: the message headers (lower-case names).
    Returns:
        The text of a text body (cut after BODY_PREVIEW_LIMIT bytes), a short
        description such as "<1200 bytes of image/png>" for a binary body, or ""
        when there is no body.
    """
    if not body:
        return ""
    content_type = headers.get("content-type", "").lower()
    is_text = any(kind in content_type for kind in
                  ("text", "json", "xml", "javascript", "x-www-form-urlencoded"))
    if not is_text and content_type:
        return f"<{len(body)} bytes of {content_type}>"
    text = body[:BODY_PREVIEW_LIMIT].decode("utf-8", errors="replace")
    if len(body) > BODY_PREVIEW_LIMIT:
        text += f"\n... ({len(body) - BODY_PREVIEW_LIMIT} more bytes)"
    return text


# ---------------------------------------------------------------------------
# TCP reassembly
# ---------------------------------------------------------------------------

def reassemble(segments: list[Segment]) -> tuple[bytes, list[Chunk]]:
    """
    Rebuild the byte stream of one TCP direction.

    Args:
        segments: the payload segments sent by one endpoint, in capture order.
    Returns:
        (data, chunks): the bytes in the order the sender wrote them, and one
        chunk (start_offset, end_offset, frame, time) per segment that added new
        bytes. The chunks tell which frame carried which bytes, which is how we
        find the frame of every HTTP message.

    Pseudocode:
        base = the lowest sequence number (segments can arrive out of order)
        for each segment, sorted by its offset from base:
            skip it if it lies before base, or if we already have all its bytes
            (a retransmission)
            if it overlaps what we have, keep only its new bytes
            append the bytes and remember which frame carried them
    """
    if not segments:
        return b"", []

    # The stream starts at the LOWEST sequence number, not at the first segment
    # we saw: segments can arrive out of order (a later segment captured before
    # an earlier one). Offsets are computed modulo 2^32 to survive wrap-around.
    first_seq = segments[0].seq
    offsets = [((segment.seq - first_seq + HALF_SEQ_SPACE) % SEQ_MODULO) - HALF_SEQ_SPACE
               for segment in segments]
    base_seq = (first_seq + min(offsets)) % SEQ_MODULO

    def offset_of(seq: int) -> int:
        """Position of a sequence number in the stream (0 = the first byte)."""
        return (seq - base_seq) % SEQ_MODULO

    ordered = sorted(segments, key=lambda segment: (offset_of(segment.seq), segment.frame))
    data = bytearray()
    chunks: list[Chunk] = []

    for segment in ordered:
        start = offset_of(segment.seq)
        if start > HALF_SEQ_SPACE:     # segment from before the first one we saw
            continue
        end = start + len(segment.payload)
        if end <= len(data):           # retransmission of bytes we already have
            continue
        payload = segment.payload
        if start < len(data):          # partial overlap -> keep only the new bytes
            payload = payload[len(data) - start:]
        # (if start > len(data) bytes are missing from the capture; we simply
        #  continue after the gap)
        chunks.append((len(data), len(data) + len(payload), segment.frame, segment.time))
        data += payload

    return bytes(data), chunks


def _chunks_in_range(chunks: list[Chunk], start: int, end: int) -> list[Chunk]:
    """
    Find the chunks that carry bytes of one part of a stream.

    Args:
        chunks: the chunks returned by reassemble(), sorted by offset.
        start, end: the byte range [start, end) of the stream.
    Returns:
        The chunks that overlap that range.
    """
    chunk_starts = [chunk[0] for chunk in chunks]
    i = max(bisect.bisect_right(chunk_starts, start) - 1, 0)
    result = []
    while i < len(chunks) and chunks[i][0] < end:
        if chunks[i][1] > start:
            result.append(chunks[i])
        i += 1
    return result


# ---------------------------------------------------------------------------
# HTTP parsing
# ---------------------------------------------------------------------------

def _read_chunked(data: bytes, pos: int) -> tuple[bytes, int, bool]:
    """
    Decode a 'Transfer-Encoding: chunked' body.

    Args:
        data: the bytes of one stream direction.
        pos: where the body starts.
    Returns:
        (body, end, complete): the joined chunks, the offset right after the
        body, and False when the body was cut off by the end of the capture.
    """
    body = bytearray()
    while True:
        line_end = data.find(b"\r\n", pos)
        if line_end == -1:
            return bytes(body), len(data), False
        try:
            size = int(data[pos:line_end].split(b";")[0].strip(), 16)
        except ValueError:
            return bytes(body), len(data), False
        pos = line_end + 2
        if size == 0:                                   # last chunk
            if data[pos:pos + 2] == b"\r\n":
                return bytes(body), pos + 2, True
            trailer_end = data.find(b"\r\n\r\n", pos)   # optional trailers
            if trailer_end == -1:
                return bytes(body), len(data), False
            return bytes(body), trailer_end + 4, True
        if pos + size + 2 > len(data):                  # truncated chunk
            body += data[pos:]
            return bytes(body), len(data), False
        body += data[pos:pos + size]
        pos += size + 2


def _starts_like_http(data: bytes, pos: int, kind: str) -> bool:
    """True when the bytes at pos begin a request line ("GET ...") or a status line ("HTTP/...")."""
    head = data[pos:pos + 16]
    if kind == "request":
        return head.startswith(HTTP_METHODS)
    return head.startswith(b"HTTP/")


def _parse_head(raw_header: str, kind: str) -> HttpMessage:
    """
    Read the start line and the headers of one HTTP message.

    Args:
        raw_header: the text before the empty line ("\\r\\n\\r\\n").
        kind: "request" or "response".
    Returns:
        An HttpMessage with the start line fields (method, uri, version or
        version, status, reason) and the headers filled in. The body and the
        frames are filled in later.
    """
    lines = raw_header.split("\r\n")
    start_line = lines[0]
    headers: dict[str, str] = {}
    for line in lines[1:]:
        name, _, value = line.partition(":")
        headers[name.strip().lower()] = value.strip()

    message = HttpMessage(kind=kind, start_line=start_line, headers=headers,
                          raw_header=raw_header, body=b"", first_frame=0,
                          last_frame=0, time=0.0, segment_frames=[], complete=True)

    parts = start_line.split(" ", 2)
    if kind == "request":                 # e.g. "GET /index.html HTTP/1.1"
        message.method = parts[0]
        message.uri = parts[1] if len(parts) > 1 else ""
        message.version = parts[2] if len(parts) > 2 else ""
    else:                                 # e.g. "HTTP/1.1 200 OK"
        message.version = parts[0]
        try:
            message.status = int(parts[1])
        except (IndexError, ValueError):
            message.status = None
        message.reason = parts[2] if len(parts) > 2 else ""
    return message


def _find_body(data: bytes, body_start: int, message: HttpMessage,
               request_method: str | None) -> tuple[bytes, int, bool]:
    """
    Find where the body of a message ends (RFC 9112, section 6.3).

    Args:
        data: the bytes of one stream direction.
        body_start: the offset right after the headers.
        message: the message, with its headers already parsed.
        request_method: for a response, the method of the request it answers
            (a response to HEAD never has a body); None if unknown.
    Returns:
        (body, end, complete): the body as sent, the offset where the message
        ends, and False when the body was cut off by the end of the capture.
    """
    headers = message.headers
    is_chunked = "chunked" in headers.get("transfer-encoding", "").lower()
    content_length = headers.get("content-length")

    no_body = False
    if message.kind == "response":
        status = message.status or 0
        no_body = request_method == "HEAD" or 100 <= status < 200 or status in (204, 304)

    if no_body:
        return b"", body_start, True
    if is_chunked:
        return _read_chunked(data, body_start)
    if content_length is not None and content_length.isdigit():
        end = body_start + int(content_length)
        complete = end <= len(data)
        end = min(end, len(data))
        return data[body_start:end], end, complete
    if message.kind == "request":         # a request without a length has no body
        return b"", body_start, True
    return data[body_start:], len(data), True   # response without length: until close


def _set_frames(message: HttpMessage, chunks: list[Chunk], start: int, end: int) -> None:
    """
    Record which frames carried a message.

    Wireshark shows a message in the frame that completed it, i.e. the segment
    that ARRIVED last (with out-of-order segments this is not the one with the
    highest sequence number), so last_frame and time are taken from that frame.

    Args:
        message: the message to update.
        chunks: the chunks of the stream direction (from reassemble()).
        start, end: the byte range of the message in the stream.
    """
    used = _chunks_in_range(chunks, start, end)
    if used:
        message.segment_frames = sorted(chunk[2] for chunk in used)
        completing = max(used, key=lambda chunk: chunk[2])
        message.first_frame = message.segment_frames[0]
        message.last_frame = completing[2]
        message.time = completing[3]


def _is_interim(status: int | None) -> bool:
    """True for a 1xx response, which comes before the real (final) response."""
    return bool(status and 100 <= status < 200)


def parse_http_messages(data: bytes, chunks: list[Chunk], kind: str,
                        request_methods: list[str] | None = None) -> list[HttpMessage]:
    """
    Split one reassembled TCP direction into HTTP messages.

    Args:
        data, chunks: one direction of a stream, as returned by reassemble().
        kind: "request" (client -> server) or "response" (server -> client).
        request_methods: the methods of the requests on the same connection, in
            order. Needed for responses, because a response to HEAD has no body.
    Returns:
        The messages, in order. Parsing stops at the first bytes that are not
        the start of an HTTP message, or at headers that were not fully captured.

    Pseudocode:
        pos = 0
        while pos is inside the data and an HTTP message starts there:
            read the headers (up to the empty line)
            find where the body ends (no body / chunked / Content-Length / until close)
            record the frames that carried the message
            pos = the end of this message (the next message starts there)
    """
    messages: list[HttpMessage] = []
    pos = 0
    final_responses_seen = 0          # which request the next response answers

    while pos < len(data) and _starts_like_http(data, pos, kind):
        header_end = data.find(b"\r\n\r\n", pos)
        if header_end == -1:                 # headers not fully captured
            break

        message = _parse_head(data[pos:header_end].decode("iso-8859-1"), kind)

        request_method = None
        if kind == "response" and request_methods and final_responses_seen < len(request_methods):
            request_method = request_methods[final_responses_seen]
        body, end, complete = _find_body(data, header_end + 4, message, request_method)
        message.body = _decode_body(body, message.headers)
        message.complete = complete

        _set_frames(message, chunks, pos, end)
        messages.append(message)

        if kind == "response" and not _is_interim(message.status):
            final_responses_seen += 1
        pos = end

    return messages


# ---------------------------------------------------------------------------
# TLS (HTTPS) - Server Name Indication
# ---------------------------------------------------------------------------

def parse_tls_sni(data: bytes) -> str | None:
    """
    Extract the server name (SNI) from a TLS ClientHello.

    Even with HTTPS this name is sent in clear text, so it reveals which site
    the user visited.

    Args:
        data: the first bytes the client sent on the connection.
    Returns:
        The server name, or None if the data is not a ClientHello or has no SNI.
    """
    try:
        # record header: type 0x16 = handshake; handshake type 0x01 = ClientHello
        if len(data) < 43 or data[0] != 0x16 or data[5] != 0x01:
            return None
        pos = 9 + 2 + 32                           # headers + client version + random
        pos += 1 + data[pos]                       # session id
        pos += 2 + int.from_bytes(data[pos:pos + 2], "big")   # cipher suites
        pos += 1 + data[pos]                       # compression methods
        extensions_end = pos + 2 + int.from_bytes(data[pos:pos + 2], "big")
        pos += 2
        while pos + 4 <= min(extensions_end, len(data)):
            extension_type = int.from_bytes(data[pos:pos + 2], "big")
            extension_len = int.from_bytes(data[pos + 2:pos + 4], "big")
            pos += 4
            if extension_type == 0:                # server_name extension
                name_len = int.from_bytes(data[pos + 3:pos + 5], "big")
                return data[pos + 5:pos + 5 + name_len].decode("ascii", errors="replace")
            pos += extension_len
    except IndexError:
        pass
    return None


# ---------------------------------------------------------------------------
# Pass 1: one row per packet, and the TCP streams
# ---------------------------------------------------------------------------

def _classify_tcp(payload: bytes, sport: int, dport: int) -> str:
    """
    First protocol label of a TCP packet (HTTP frames are relabelled in pass 2).

    Args:
        payload: the TCP payload.
        sport, dport: the source and destination ports.
    Returns:
        "TLS" when the payload starts with a TLS record header, else "TCP".
    """
    if not payload:
        return "TCP"
    if 443 in (sport, dport) or payload[:1] in (b"\x14", b"\x15", b"\x16", b"\x17"):
        if payload[1:2] == b"\x03":         # TLS record header: 0x03 0x0X version
            return "TLS"
    return "TCP"


def _new_row(frame_number: int, time: float, length: int) -> dict:
    """An empty row of the packet table (the order of the keys is the order of the columns)."""
    return {"frame": frame_number, "time": time, "src": "", "dst": "",
            "sport": None, "dport": None, "protocol": "Other",
            "length": length, "tcp_stream": None, "tcp_flags": "",
            "payload_len": 0, "info": ""}


def _stream_of(found: _PacketPass, sender: Endpoint, receiver: Endpoint, time: float) -> TcpStream:
    """
    Find the TCP stream between two endpoints, or start a new one.

    Args:
        found: what pass 1 collected so far (the new stream is added to it).
        sender, receiver: the endpoints of the packet.
        time: the time of the packet (the start time of a new stream).
    Returns:
        The stream; both directions of a connection give the same stream.
    """
    key = frozenset((sender, receiver))
    stream = found.streams_by_endpoints.get(key)
    if stream is None:
        stream = TcpStream(index=len(found.streams), endpoint_a=sender,
                           endpoint_b=receiver, first_time=time)
        found.streams_by_endpoints[key] = stream
        found.streams.append(stream)
    return stream


def _add_tcp_packet(row: dict, pkt, ip_layer, found: _PacketPass) -> None:
    """
    Fill in the row of a TCP packet and add the packet to its stream.

    Args:
        row: the packet's row (updated in place).
        pkt: the scapy packet.
        ip_layer: its IP or IPv6 layer.
        found: what pass 1 collected so far (the stream is updated).
    """
    tcp = pkt[TCP]
    payload = _tcp_payload(pkt, ip_layer)
    flags = int(tcp.flags)
    row.update(sport=tcp.sport, dport=tcp.dport,
               tcp_flags=_flags_to_text(flags),
               payload_len=len(payload),
               protocol=_classify_tcp(payload, tcp.sport, tcp.dport))
    row["info"] = f"{tcp.sport} → {tcp.dport} [{row['tcp_flags']}] Len={len(payload)}"

    sender, receiver = (ip_layer.src, tcp.sport), (ip_layer.dst, tcp.dport)
    stream = _stream_of(found, sender, receiver, row["time"])
    stream.frames.append(row["frame"])
    stream.last_time = row["time"]
    stream.total_bytes += row["length"]
    for bit, name in ((SYN, "SYN"), (FIN, "FIN"), (RST, "RST")):
        if flags & bit:
            stream.flag_counts[name] += 1
    if flags & SYN and not flags & ACK and stream.client is None:
        stream.client = sender                 # the first pure SYN opens the connection
    if payload:
        stream.segments[sender].append(Segment(tcp.seq, payload, row["frame"], row["time"]))
    row["tcp_stream"] = stream.index


def _add_udp_packet(row: dict, pkt, dns_names: dict[str, set[str]]) -> None:
    """
    Fill in the row of a UDP packet (DNS answers also teach us host names).

    Args:
        row: the packet's row (updated in place).
        pkt: the scapy packet.
        dns_names: IP -> names, updated from DNS answers.
    """
    udp = pkt[UDP]
    row.update(sport=udp.sport, dport=udp.dport)
    row["protocol"] = UDP_PORT_NAMES.get(udp.dport) or UDP_PORT_NAMES.get(udp.sport) or "UDP"
    row["info"] = f"{udp.sport} → {udp.dport} Len={len(udp.payload)}"
    if DNS in pkt:
        row["protocol"] = "MDNS" if row["protocol"] == "MDNS" else "DNS"
        row["info"] = _dns_info(pkt[DNS], dns_names)


def _other_ip_protocol(pkt, ip_layer) -> str:
    """The protocol name of an IP packet that is neither TCP nor UDP (ICMP, IGMP, ...)."""
    if ICMP in pkt:
        return "ICMP"
    if isinstance(ip_layer, IPv6) and ip_layer.nh == 58:
        return "ICMPv6"
    if isinstance(ip_layer, IP) and ip_layer.proto == 2:
        return "IGMP"
    return ip_layer.payload.name


def _add_non_ip_packet(row: dict, pkt) -> None:
    """Fill in the row of a packet without an IP layer (ARP, or other Ethernet frames)."""
    if ARP in pkt:
        arp = pkt[ARP]
        row.update(src=arp.psrc, dst=arp.pdst, protocol="ARP",
                   info=f"Who has {arp.pdst}? Tell {arp.psrc}" if arp.op == 1
                   else f"{arp.psrc} is at {arp.hwsrc}")
    elif Ether in pkt:
        row.update(src=pkt[Ether].src, dst=pkt[Ether].dst,
                   protocol=pkt[Ether].payload.name or "Ethernet")


def _packet_row(frame_number: int, pkt, found: _PacketPass) -> dict:
    """
    Turn one packet into one row of the packet table.

    Args:
        frame_number: the packet's number in the file (1-based, like Wireshark).
        pkt: the scapy packet.
        found: what pass 1 collected so far (TCP streams and DNS names are updated).
    Returns:
        The row: frame, time, src, dst, sport, dport, protocol, length,
        tcp_stream, tcp_flags, payload_len and info.
    """
    length = getattr(pkt, "wirelen", None) or len(pkt)
    row = _new_row(frame_number, float(pkt.time), length)

    ip_layer = pkt[IP] if IP in pkt else (pkt[IPv6] if IPv6 in pkt else None)
    if ip_layer is None:
        _add_non_ip_packet(row, pkt)
        return row

    row["src"], row["dst"] = ip_layer.src, ip_layer.dst
    if TCP in pkt:
        _add_tcp_packet(row, pkt, ip_layer, found)
    elif UDP in pkt:
        _add_udp_packet(row, pkt, found.dns_names)
    else:
        row["protocol"] = _other_ip_protocol(pkt, ip_layer)
    return row


def _read_packets(path: Path) -> _PacketPass:
    """
    Pass 1: read every packet of the file.

    Args:
        path: the capture file.
    Returns:
        The rows of the packet table, the TCP streams (with their payload
        segments) and the host names learned from DNS answers.
    """
    found = _PacketPass()
    with PcapReader(str(path)) as reader:
        for frame_number, pkt in enumerate(reader, start=1):
            found.rows.append(_packet_row(frame_number, pkt, found))
    return found


# ---------------------------------------------------------------------------
# Pass 2: reassembly, HTTP and TLS of every TCP stream
# ---------------------------------------------------------------------------

def _client_server(stream: TcpStream) -> tuple[Endpoint, Endpoint]:
    """
    Decide which side of a TCP stream is the client.

    1) the sender of the first SYN (without ACK) is the client;
    2) otherwise (capture started mid-connection) the side with the smaller,
       well-known port is assumed to be the server.

    Args:
        stream: the stream.
    Returns:
        (client endpoint, server endpoint).
    """
    first, second = stream.endpoint_a, stream.endpoint_b
    if stream.client is not None:
        return (first, second) if stream.client == first else (second, first)
    return (first, second) if first[1] > second[1] else (second, first)


def _match_responses(requests: list[HttpMessage],
                     responses: list[HttpMessage]) -> list[tuple[HttpMessage, HttpMessage | None]]:
    """
    Pair every request with its response.

    HTTP/1.x answers requests in order (first in, first out), so the i-th final
    response answers the i-th request. 1xx responses are not final and are skipped.

    Args:
        requests, responses: the messages of one connection, in order.
    Returns:
        (request, response) pairs; the response is None when it was not captured.
    """
    final_responses = [r for r in responses if not _is_interim(r.status)]
    return [(request, final_responses[i] if i < len(final_responses) else None)
            for i, request in enumerate(requests)]


def _stream_row(stream: TcpStream, client: Endpoint, server: Endpoint, app_protocol: str,
                sni: str | None, client_bytes: int, server_bytes: int, http_requests: int,
                capture_start: float) -> dict:
    """One row of the TCP streams table."""
    return {
        "stream": stream.index,
        "client": f"{client[0]}:{client[1]}",
        "server": f"{server[0]}:{server[1]}",
        "client_ip": client[0], "client_port": client[1],
        "server_ip": server[0], "server_port": server[1],
        "app_protocol": app_protocol,
        "sni": sni,
        "packets": len(stream.frames),
        "bytes": stream.total_bytes,
        "client_payload_bytes": client_bytes,
        "server_payload_bytes": server_bytes,
        "first_frame": stream.frames[0],
        "last_frame": stream.frames[-1],
        "start_rel": stream.first_time - capture_start,
        "duration": stream.last_time - stream.first_time,
        "syn": stream.flag_counts["SYN"],
        "fin": stream.flag_counts["FIN"],
        "rst": stream.flag_counts["RST"],
        "http_requests": http_requests,
    }


def _read_application(client_data: bytes, client_chunks: list[Chunk], server_data: bytes,
                      server_chunks: list[Chunk]
                      ) -> tuple[str, str | None, list[HttpMessage], list[HttpMessage]]:
    """
    Recognise the application protocol of a stream from its first bytes.

    Args:
        client_data, client_chunks: the reassembled client -> server direction.
        server_data, server_chunks: the reassembled server -> client direction.
    Returns:
        (app_protocol, sni, requests, responses):
        "HTTP" with the parsed requests and responses, "TLS" with the server
        name from the ClientHello (None if there is none), or "TCP" for anything else.
    """
    if client_data.startswith(HTTP_METHODS) or server_data.startswith(b"HTTP/"):
        requests = parse_http_messages(client_data, client_chunks, "request")
        responses = parse_http_messages(server_data, server_chunks, "response",
                                        [r.method for r in requests])
        return "HTTP", None, requests, responses
    if client_data[:1] == b"\x16":                  # TLS handshake record
        return "TLS", parse_tls_sni(client_data), [], []
    return "TCP", None, [], []


def _analyse_stream(stream: TcpStream, capture_start: float, result: _StreamPass) -> None:
    """
    Pass 2 for one TCP stream.

    Args:
        stream: the stream, with the payload segments of both directions.
        capture_start: the time of the first packet in the capture.
        result: where the stream's row, HTTP transactions, reassembled bytes,
            host names and frame labels are added.

    Pseudocode:
        decide client and server, rebuild the bytes of each direction
        if the client starts with an HTTP method (or the server with "HTTP/"):
            parse requests and responses, pair them, label their frames "HTTP"
        else if the client starts with a TLS handshake record:
            read the server name (SNI) from the ClientHello
        add one row for the stream
    """
    client, server = _client_server(stream)
    client_data, client_chunks = reassemble(stream.segments.get(client, []))
    server_data, server_chunks = reassemble(stream.segments.get(server, []))
    result.tcp_data[stream.index] = {client: (client_data, client_chunks),
                                     server: (server_data, server_chunks)}

    app_protocol, sni, requests, responses = _read_application(
        client_data, client_chunks, server_data, server_chunks)
    if sni:
        result.sni_names[server[0]].add(sni)
        hello_frame = client_chunks[0][2]
        result.frame_labels[hello_frame] = ("TLS", f"Client Hello (SNI={sni})")

    # Label HTTP frames like Wireshark does (on the segment that completed the message).
    for message in requests + responses:
        if message.last_frame:
            result.frame_labels[message.last_frame] = ("HTTP", message.start_line)

    for request, response in _match_responses(requests, responses):
        result.transactions.append(_make_transaction(
            len(result.transactions) + 1, stream.index, client, server, request, response,
            capture_start))
        if request.headers.get("host"):
            result.http_hosts[server[0]].add(request.headers["host"].split(":")[0])

    result.stream_rows.append(_stream_row(stream, client, server, app_protocol, sni,
                                          len(client_data), len(server_data), len(requests),
                                          capture_start))
    stream.segments.clear()              # free memory


def _analyse_streams(streams: list[TcpStream], capture_start: float) -> _StreamPass:
    """
    Pass 2: analyse every TCP stream (see _analyse_stream).

    Args:
        streams: the streams found in pass 1, in order.
        capture_start: the time of the first packet in the capture.
    Returns:
        The stream rows, HTTP transactions, reassembled bytes, host names and
        frame labels of all the streams.
    """
    result = _StreamPass()
    for stream in streams:
        _analyse_stream(stream, capture_start, result)
    return result


def _merge_hostnames(*sources: dict[str, set[str]]) -> dict[str, list[str]]:
    """
    Merge IP -> names maps (from DNS, TLS SNI and HTTP Host headers).

    Args:
        sources: the maps, in order of preference.
    Returns:
        IP -> list of names without repeats (names of an earlier source come first).
    """
    hostnames: dict[str, list[str]] = {}
    for source in sources:
        for ip, names in source.items():
            hostnames.setdefault(ip, [])
            for name in sorted(names):
                if name not in hostnames[ip]:
                    hostnames[ip].append(name)
    return hostnames


# ---------------------------------------------------------------------------
# Main analysis
# ---------------------------------------------------------------------------

def analyze_pcap(path: str | Path) -> CaptureAnalysis:
    """
    Read a capture file and extract everything the dashboard shows.

    Args:
        path: the .pcap / .pcapng file.
    Returns:
        A CaptureAnalysis: the packet table, the TCP streams, the HTTP
        transactions, host names, the reassembled TCP bytes and a summary.
    Raises:
        ValueError: if the file contains no packets.

    Pseudocode:
        pass 1: every packet -> a row of the packet table; TCP packets are also
                added to their stream
        pass 2: every TCP stream -> reassembly, HTTP or TLS, a row of the stream table
        relabel the frames that carry an HTTP message or a TLS ClientHello
        merge the host names and build the summary
    """
    path = Path(path)
    found = _read_packets(path)

    packets = pd.DataFrame(found.rows)
    if packets.empty:
        raise ValueError("The capture file contains no packets.")
    capture_start = packets["time"].iloc[0]
    packets["rel_time"] = packets["time"] - capture_start

    result = _analyse_streams(found.streams, capture_start)
    for frame_number, (protocol, info) in result.frame_labels.items():
        packets.loc[frame_number - 1, ["protocol", "info"]] = [protocol, info]

    hostnames = _merge_hostnames(found.dns_names, result.sni_names, result.http_hosts)
    streams = pd.DataFrame(result.stream_rows)
    transactions = pd.DataFrame(result.transactions)
    summary = _build_summary(path.name, packets, streams, transactions, hostnames)

    return CaptureAnalysis(file_name=path.name, summary=summary, packets=packets,
                           streams=streams, transactions=transactions,
                           hostnames=hostnames, tcp_data=result.tcp_data)


def _dns_info(dns, names: dict[str, set[str]]) -> str:
    """
    Build the info text of a DNS packet, and remember IP -> name answers.

    Args:
        dns: the scapy DNS layer.
        names: IP -> names; the A / AAAA answers of a response are added to it.
    Returns:
        "Query <name>" or "Response <name> → <IPs>".
    """
    try:
        query_name = dns.qd[0].qname.decode(errors="replace").rstrip(".") if dns.qdcount else ""
    except (AttributeError, IndexError, TypeError):
        query_name = ""
    if dns.qr == 0:
        return f"Query {query_name}"
    answers = []
    try:
        for record in dns.an or []:
            if getattr(record, "type", None) in (1, 28):          # A / AAAA records
                ip = str(record.rdata)
                names[ip].add(query_name or record.rrname.decode(errors="replace").rstrip("."))
                answers.append(ip)
    except TypeError:
        pass
    return f"Response {query_name} → {', '.join(answers) or 'no A/AAAA'}"


def _parameters(query: str) -> dict:
    """URL-encoded "a=1&b=2" -> {"a": "1", "b": "2"} (a list when a name repeats)."""
    return {name: values if len(values) > 1 else values[0]
            for name, values in parse_qs(query, keep_blank_values=True).items()}


def _make_transaction(tx_id: int, stream_index: int, client: Endpoint, server: Endpoint,
                      request: HttpMessage, response: HttpMessage | None,
                      capture_start: float) -> dict:
    """
    Flatten one request/response pair into one row of the transactions table.

    Args:
        tx_id: the transaction number (1-based).
        stream_index: the TCP stream it was sent on.
        client, server: the endpoints of the connection.
        request: the request.
        response: its response, or None when it was not captured.
        capture_start: the time of the first packet in the capture.
    Returns:
        The row (frames, times, request line, headers, parameters, body previews...).
    """
    split = urlsplit(request.uri or "")
    query_params = _parameters(split.query)
    form_params = {}
    if "x-www-form-urlencoded" in request.headers.get("content-type", ""):
        form_params = _parameters(request.body.decode("utf-8", errors="replace"))

    return {
        "id": tx_id,
        "stream": stream_index,
        "request_frame": request.last_frame,
        "response_frame": response.last_frame if response else None,
        "request_time": request.time - capture_start,        # seconds from capture start
        "response_time_ms": round((response.time - request.time) * 1000, 3) if response else None,
        "method": request.method,
        "host": request.headers.get("host", ""),
        "uri": request.uri,
        "path": split.path,
        "http_version": request.version,
        "client_ip": client[0], "client_port": client[1],
        "server_ip": server[0], "server_port": server[1],
        "status": response.status if response else None,
        "reason": response.reason if response else "(no response captured)",
        "content_type": response.headers.get("content-type") if response else None,
        "content_length": response.headers.get("content-length") if response else None,
        "server_header": response.headers.get("server") if response else None,
        "user_agent": request.headers.get("user-agent", ""),
        "request_segments": len(request.segment_frames),
        "response_segments": len(response.segment_frames) if response else 0,
        "request_segment_frames": request.segment_frames,
        "response_segment_frames": response.segment_frames if response else [],
        "query_params": query_params,
        "form_params": form_params,
        "request_headers": request.raw_header,
        "response_headers": response.raw_header if response else "",
        "request_body": _body_preview(request.body, request.headers),
        "response_body": _body_preview(response.body, response.headers) if response else "",
        "response_complete": response.complete if response else False,
    }


# ---------------------------------------------------------------------------
# Capture summary
# ---------------------------------------------------------------------------

def _ip_packets(packets: pd.DataFrame) -> pd.DataFrame:
    """The packets whose source is an IP address (contains "." or ":"), without ARP / Ethernet-only frames."""
    return packets[packets["src"].str.contains(r"[.:]", regex=True, na=False)]


def _top_endpoints(ip_packets: pd.DataFrame, hostnames: dict, limit: int = 10) -> list[dict]:
    """
    The most active addresses.

    Args:
        ip_packets: the IP packets of the capture.
        hostnames: IP -> known names.
        limit: how many addresses to return.
    Returns:
        [{"address", "packets", "bytes", "names"}], most packets first. A packet
        counts once for its source and once for its destination.
    """
    endpoint_stats = pd.concat([
        ip_packets[["src", "length"]].rename(columns={"src": "address"}),
        ip_packets[["dst", "length"]].rename(columns={"dst": "address"}),
    ]).groupby("address")["length"].agg(packets="count", bytes="sum")
    endpoint_stats = endpoint_stats.sort_values("packets", ascending=False)
    return [
        {"address": address, "packets": int(stats.packets), "bytes": int(stats.bytes),
         "names": hostnames.get(address, [])}
        for address, stats in endpoint_stats.head(limit).iterrows()
    ]


def _top_conversations(ip_packets: pd.DataFrame, limit: int = 10) -> list[dict]:
    """
    The IP pairs that exchanged the most bytes.

    Args:
        ip_packets: the IP packets of the capture.
        limit: how many pairs to return.
    Returns:
        [{"pair": "A ↔ B", "packets", "bytes"}], most bytes first.
    """
    pairs = ip_packets.assign(pair=[" ↔ ".join(sorted((src, dst)))
                                    for src, dst in zip(ip_packets["src"], ip_packets["dst"])])
    conversations = (pairs.groupby("pair")["length"].agg(packets="count", bytes="sum")
                     .sort_values("bytes", ascending=False).head(limit))
    return [{"pair": pair, "packets": int(stats.packets), "bytes": int(stats.bytes)}
            for pair, stats in conversations.iterrows()]


def _format_time(epoch: float) -> str:
    """Seconds since 1970 -> local "YYYY-MM-DD HH:MM:SS.mmm"."""
    return datetime.fromtimestamp(epoch).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]


def _build_summary(file_name: str, packets: pd.DataFrame, streams: pd.DataFrame,
                   transactions: pd.DataFrame, hostnames: dict) -> dict:
    """
    Capture-level statistics.

    Args:
        file_name: the name of the capture file.
        packets, streams, transactions: the tables built by analyze_pcap.
        hostnames: IP -> known names.
    Returns:
        A dict with counts, start / end time, duration, total size, packets per
        protocol, the top endpoints and conversations, and the address that is
        most likely this computer (the most active one).
    """
    first_time, last_time = packets["time"].iloc[0], packets["time"].iloc[-1]
    ip_packets = _ip_packets(packets)
    top_endpoints = _top_endpoints(ip_packets, hostnames)
    return {
        "file": file_name,
        "packet_count": int(len(packets)),
        "start": _format_time(first_time),
        "end": _format_time(last_time),
        "duration_s": round(last_time - first_time, 3),
        "total_bytes": int(packets["length"].sum()),
        "protocols": packets["protocol"].value_counts().to_dict(),
        "top_endpoints": top_endpoints,
        "likely_local_host": top_endpoints[0]["address"] if top_endpoints else None,
        "top_conversations": _top_conversations(ip_packets),
        "tcp_streams": int(len(streams)),
        "http_transactions": int(len(transactions)),
    }


def stream_timeline(analysis: CaptureAnalysis, stream_index: int) -> pd.DataFrame:
    """
    All packets of one TCP stream, with the direction of each packet.

    Args:
        analysis: the analysed capture.
        stream_index: the stream number.
    Returns:
        A table with frame, rel_time, direction ("client → server" or
        "server → client"), protocol, tcp_flags, payload_len, length and info.
    """
    stream_packets = analysis.packets[analysis.packets["tcp_stream"] == stream_index].copy()
    stream = analysis.streams[analysis.streams["stream"] == stream_index].iloc[0]
    stream_packets["direction"] = [
        "client → server" if src == stream["client_ip"] and sport == stream["client_port"]
        else "server → client"
        for src, sport in zip(stream_packets["src"], stream_packets["sport"])]
    return stream_packets[["frame", "rel_time", "direction", "protocol", "tcp_flags",
                           "payload_len", "length", "info"]]
