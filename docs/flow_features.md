# Version 2: flows and flow features

This page explains how the Flows tab identifies flows and computes their features, with worked examples from the three client / proxy / server captures in `captures/`:

| Capture | What happens |
|---|---|
| `scenario1_server_only.pcapng` | A client talks directly to the server on port 5555: three `calc` requests over one connection |
| `scenario2_server_proxy.pcapng` | The client talks to a caching proxy on port 5554, which forwards misses to the server on port 5555. One request repeats and is answered from the proxy cache, and one is a `gpt` request |
| `scenario3_server_down.pcapng` | The server is stopped while the proxy keeps running. Cached requests are still answered, and a miss gets a `Server unavailable` error |

The client, proxy and server come from a separate project of ours. They speak a JSON-lines protocol over TCP: one JSON object per line, each message ending with `\n`.

## What version 2 adds

Version 2 extends the same dashboard. Everything from version 1 keeps working: loading a capture, the Overview, Packets, HTTP, TCP and Exposure tabs, and questions to the AI. On top of that there is a new Flows tab, with its own icon in the bottom bar, for general traffic analysis. The new code lives in two files: `flows.py` splits the capture into flows, and `features.py` computes the features of one flow. `pcap_analyzer.py` barely changed. It only gained a field that keeps the reassembled bytes of every TCP direction, so the application messages can be read.

## Identifying a flow

**Definition.** A flow is a bidirectional 5-tuple: the two endpoints (IP address and port) and the transport protocol (TCP or UDP). Packets from A to B and from B to A belong to the same flow. Packets without ports, such as ARP and ICMP, do not belong to any flow.

**Who is the client and who is the server.** The first rule that applies decides, and the dashboard shows it in the `client rule` column:

1. **SYN:** the client is the side that sent the first SYN without ACK, because it opened the connection.
2. **well-known:** if only one side uses a port below 1024, the other side is the client (for example a DNS query to port 53).
3. **first:** otherwise, the client is whoever sent the first packet of the flow.

**Direction of a packet.** `+1` means client to server, and `-1` means server to client.

For every flow the dashboard shows the client's address and port (source) and the server's (destination), start and end time, duration, packet count and total bytes. The packet and byte counts match Wireshark's Statistics → Conversations in all three captures. Flows are numbered from 0, in the order of their first packet.

**What the captures contain.** `scenario1` has one flow (client → server on port 5555, 19 packets). `scenario2` has two: client → proxy on port 5554 (19 packets) and proxy → server on port 5555 (15 packets). `scenario3` has five.

**Why one flow where Wireshark shows five streams.** In `scenario3` the server is down, and the proxy tries to connect to it to answer a request that is not in its cache. The proxy calls `connect()` only once. The operating system (Windows) retries the connection by itself: five SYNs from the same source port, 59447, about half a second apart. The stopped server answers each one with RST. Only after the fifth RST does the proxy return the `Server unavailable` error to the client (frame 49). By the pure 5-tuple all ten packets are one flow, which matches the single action of the application. Wireshark, on the other hand, starts a new `tcp.stream` on every SYN that follows an RST, so it shows the same packets as five separate streams (`tcp.stream` 4 to 8).

We chose our definition because it is consistent: one flow is one attempt by the application, and the operating system's retries become a feature (`syn_attempts`) instead of splitting the flow. The definition has a price: if the operating system later reuses the same source port for a separate connection to the same server, that connection joins the same flow too. Ending a flow at FIN or RST, as `tcp.stream` does, would avoid that, but it would split the single `connect()` into five flows.

## The basic feature set

The features are computed over the first 30 packets of the flow (the "window"):

| Feature | Meaning |
|---|---|
| `size_1..30` | Size of each packet in bytes: the full frame length, as in Wireshark's Length column |
| `dir_1..30` | The direction: `+1` client to server, `-1` server to client |
| `iat_1..30` | Seconds since the previous packet of the same flow, in either direction. `0` for the first packet |
| `pkts_c2s`, `pkts_s2c` | Packets in each direction |
| `bytes_c2s`, `bytes_s2c` | Total bytes in each direction |
| `duration` | Time from the first to the last packet of the window |
| `real_packets` | How many of the 30 positions hold real packets |

**Fewer than 30 packets.** The missing positions are padded with size `0`, direction `0` and IAT `0`. Direction `0` is neither `+1` nor `-1`, so a padding position can never be mistaken for a real packet. Every flow then gives a vector of the same length (96 values), which is what a classifier needs. In the dashboard charts the padded area is shaded grey. All the flows in the three sample captures are shorter than 30 packets.

**More than 30 packets.** Only the first 30 are used, for the counts, the bytes and the duration as well. That way all the basic features describe the same window.

**Example from `scenario1`.** 10 packets from the client to the server (684 bytes) and 9 from the server to the client (623 bytes), and a window of 5.741 ms. The values were checked in tshark with a filter on source port 59434. The first four packets are a SYN of 56 bytes, a SYN/ACK of 56 bytes, an ACK of 44 bytes and the first request of 116 bytes, with directions `+1`, `-1`, `+1`, `+1`.

## Our own features

The features are split into two groups. Metadata features rely only on packet headers and timing, so they work on encrypted traffic too. Application-layer features read the JSON messages of the client / proxy / server protocol, which is not encrypted. On a flow that does not carry this protocol (TLS, for example), the dashboard shows them as not available and explains why, and the metadata features still work.

### Metadata

**`direction_changes`: number of direction changes.** Counts how many times the direction switches between consecutive packets that carry payload, skipping empty ACKs. It describes the turns of the conversation. In a request-response protocol the direction changes about twice per request, while a file download or a video stream hardly changes direction at all. In `scenario1` the value is 5: three requests and three responses, alternating.

**`max_burst`: length of the longest burst.** The longest run of consecutive data packets in the same direction. A short burst (1 or 2) points to small interactive messages, and a long burst to a bulk transfer. It separates "chatty" traffic from file transfers even when the content is encrypted. In all the sample flows the value is 1, because every message fits in one packet.

**`payload_ratio_s2c_c2s`: byte ratio between the directions.** Payload bytes from the server to the client divided by payload bytes from the client to the server. Only payload is counted, so header sizes do not hide the real ratio. Downloads and web pages give a ratio far above 1, uploads a ratio below 1, and a symmetric protocol a ratio near 1. A long GPT answer raises the ratio: 2.2 on the client → proxy flow of `scenario2`, against 0.927 in `scenario1`, which had only `calc` requests.

**`iat_mean` and `iat_std`: mean and standard deviation of the IAT.** The time between packets in the window. Traffic between programs on the same machine arrives with tiny gaps, while traffic where a person types requests has large, irregular gaps. A low standard deviation points to fixed timing, such as automatic retries. In `scenario2` the IAT chart shows a jump of about 3.45 seconds before the GPT response (the time Gemini spent on the answer), so the standard deviation is 790 ms. On the refused flow of `scenario3` the mean is 229 ms, and it comes from the half-second gaps between the SYN attempts.

**`syn_attempts`: number of connection attempts.** How many SYNs without ACK the client sent. More than one SYN on the same 5-tuple means the operating system retried a connection that was not answered or was refused. On flow 4 of `scenario3` the value is 5.

**`outcome`: how the connection ended.** One of four values: refused (only SYN and RST, no payload and no SYN/ACK), reset (RST after a connection), closed (closed with FIN), or open (no end in the capture). A flow of SYN/RST only, with no payload, means the service is unavailable, and that is exactly flow 4 of `scenario3`, where the server is down. Many such flows to different ports would look like a port scan.

### Application layer

The protocol sends one JSON object per line, and the end of each message is marked with `\n`. The features read the reassembled stream of each direction, not single packets, because TCP is a byte stream and a message can be split across several segments. These features are computed over the whole flow, because a message is a unit of the conversation, not of the packet window.

**`messages_c2s` and `messages_s2c`: number of messages in each direction.** The number of requests and the number of responses. Fewer responses than requests means some requests were not answered. `scenario1` has 3 requests and 3 responses.

**`repeated_requests`: number of identical requests.** Requests with the same `mode` and `data` as an earlier request in the same flow. `options` is ignored, as in the proxy's cache key. Repeated requests are what a cache can answer. This feature shows the cache savings best: the client → proxy flow of `scenario2` has one repeated request, but the proxy → server flow has none, because the proxy answered it from its cache without contacting the server. Accordingly, the first flow has 3 requests and the second only 2.

**`cache_hits`: responses from a cache.** Responses where `meta.from_cache` is true. Together with `repeated_requests` it shows whether there is a cache in the path and whether it works. On flow 2 of `scenario3` the request was answered from the proxy cache even though the server was already down.

**`error_responses`: error responses.** Responses where `ok` is false. An error such as `Server unavailable` marks a service that failed behind the proxy. On flow 3 of `scenario3` the value is 1.

**`mean_response_ms`: mean response time.** The time from a request to its response, from the frame that carried the last byte of the request to the frame that carried the last byte of the response. Requests and responses are matched in order. `calc` requests and cached answers come back in under a millisecond (0.622 ms on average in `scenario1`, and 0.335 ms for a cached answer in `scenario3`). GPT takes more than a second. When the server is down the time reaches about 2 seconds (2063 ms on flow 3 of `scenario3`), because the proxy waits for the five connection attempts by Windows. A single mean is misleading when a flow holds both `calc` and GPT: on the client → proxy flow of `scenario2` the mean is 1152.758 ms, a value that matches no request, because the two `calc` answers came back within a few milliseconds and the GPT answer after about 3.45 seconds.

**`response_ms_by_mode`: mean response time per request type.** The same calculation, separately for `calc` and `gpt`. On the client → proxy flow of `scenario2` it gives `calc: 2.816 ms` and `gpt: 3,452.642 ms`, and each number describes real requests. It also makes a slow `calc` stand out, as in `scenario3`, where the last `calc` took 2,063.715 ms because the server behind the proxy was down.

**`modes`: request types.** How many `calc` requests and how many `gpt` requests there were. It describes the kind of work requested; GPT answers are bigger and slower. The client → proxy flow of `scenario2` has two `calc` requests and one `gpt` request.
