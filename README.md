# PCAP Dashboard V2

A Python tool that takes a PCAP / PCAPNG file, extracts the data itself (packets, TCP streams, HTTP transactions),
displays it in a dashboard, and lets you ask free-form questions about it using Gemini. Every AI answer comes with
evidence (frames and timestamps), and the system **automatically verifies** that evidence against the actual packets.

## Installation

Requires Python 3.10 or later.

```bash
git clone https://github.com/bnayaamitay/pcap-dashboard.git
cd pcap-dashboard
python -m venv .venv
.venv\Scripts\activate          # Windows   (Linux/Mac: source .venv/bin/activate)
pip install -r requirements.txt
```

## Gemini API key

The Ask AI tab needs a Gemini API key (the rest of the dashboard works without it).

1. Create a free key in Google AI Studio: https://aistudio.google.com/apikey (sign in with a Google account → **Create API key**).
2. Copy the example file to `.env`:
   ```bash
   copy .env.example .env          # Windows   (Linux/Mac: cp .env.example .env)
   ```
3. Open `.env` and replace `your-api-key-here` with your key:
   ```
   GEMINI_API_KEY=your-api-key-here
   ```

`.env` is listed in `.gitignore`, so the key is never committed. If there is no `.env`, you can also paste the key into the sidebar field; it is used only for the current session and not saved.

## Running

```bash
streamlit run app.py
```
The browser opens at http://localhost:8501. In the sidebar, pick a recording from the `captures/` folder or upload a file.

Automated tests (compared against values we found manually in Wireshark):
```bash
python -m pytest -v
```

## Project structure

| File | Purpose |
|---|---|
| `pcap_analyzer.py` | Reading the capture, TCP reassembly, HTTP parsing, request↔response matching, TLS SNI extraction |
| `ai_assistant.py` | Building the AI context, the prompt, calling Gemini, and verifying the evidence |
| `flows.py` | V2: splitting the capture into flows (5-tuple), client/server, packet direction |
| `features.py` | V2: features of one flow (first 30 packets, plus our own features) |
| `charts.py` | Charts (Plotly) |
| `app.py` | Dashboard UI (Streamlit), including the bottom tab bar and its icons |
| `style.css` | Apple-style look: frosted-glass cards, sidebar and floating tab bar |
| `.streamlit/config.toml` | Theme colours and font |
| `tests/test_analyzer.py` | Analyzer tests against values checked manually in Wireshark |
| `tests/test_flows.py` | V2 flow tests on the client / proxy / server captures, checked against Wireshark |
| `tests/test_features.py` | V2 feature tests (per-direction values checked with tshark) |
| `docs/flow_features.md` | V2 in depth: flow definition, every feature, worked examples from the sample captures |
| `captures/` | Sample captures: `הקלטה 1-6` are web browsing over HTTP and HTTPS; `scenario1-3` are a JSON-over-TCP client, caching proxy and server (see `docs/flow_features.md`) |

## What the dashboard shows

The tabs are switched from a floating bar at the bottom of the page, one icon per tab. Only the open tab is drawn, and a row selected in a table is cleared when you move to another tab.

| Tab | Content |
|---|---|
| Header | Packet count, start/end time, duration, size |
| Overview | Traffic volume over time, protocol distribution, top endpoints and conversations |
| Packets | Packet list with filtering by protocol / IP / port |
| HTTP Transactions | Every request with its response: method, host, URI, addresses, ports, status, response time, frames. Clicking a row shows headers, parameters, and the number of TCP segments |
| TCP Streams | Every TCP connection; selecting a stream shows all its packets and a description (handshake / FIN / RST) |
| Flows (V2) | All TCP/UDP flows (5-tuple). Selecting a flow shows its endpoints, times and packet count, the basic features of its first 30 packets (charts + table), our own features with what/why for each, and a CSV download of the feature vector |
| Ask AI | Free-form question, answer, confidence level, and verified evidence |
| Exposure Report | What an eavesdropper can see: data sent over plain HTTP versus what is visible even over HTTPS (IPs, sizes, SNI) |

## Version 2: flows

A short summary; [docs/flow_features.md](docs/flow_features.md) has the full reasoning and worked examples.

**Flow definition.** A flow is a bidirectional 5-tuple: the two endpoints (IP, port) and the transport
protocol (TCP / UDP). Packets in both directions belong to the same flow. Packets without ports
(ARP, ICMP) are not part of a flow. Flows are numbered from 0, in the order of their first packet.

**Client and server** are decided by the first rule that applies (shown per flow as `client_rule`):
1. `SYN`: the side that sent the first SYN without ACK;
2. `well-known`: if exactly one side uses a port below 1024, the other side is the client (e.g. DNS);
3. `first`: the sender of the first packet.

**Direction** of a packet: `+1` = client → server, `-1` = server → client.

**Why one flow where Wireshark shows five.** In `scenario3_server_down` the proxy calls `connect()` once
to the stopped server. Windows retries the SYN by itself, about every 0.5 s, 5 times from the same
source port (59447), and every attempt is answered with RST. The proxy sends its error to the client
(frame 49) only after the fifth RST. By the pure 5-tuple these 10 packets are **one flow**, which matches the
one action of the application. Wireshark starts a new `tcp.stream` on every SYN after an RST, so it
shows the same packets as 5 streams (`tcp.stream` 4–8). A flow of SYN/RST only, with no payload, means
the service was unavailable. The price of the pure 5-tuple: if the operating system later reuses the same
source port for a separate connection to the same server, that connection joins the same flow. Ending a flow
at FIN / RST, as `tcp.stream` does, would avoid that, but would split one `connect()` into five flows.

### Basic feature set (first 30 packets)

| Feature | Meaning |
|---|---|
| `size_1..30` | Frame length of each packet in bytes (Wireshark's "Length") |
| `dir_1..30` | `+1` client → server, `-1` server → client |
| `iat_1..30` | Seconds since the previous packet of the same flow (either direction); `0` for the first |
| `pkts_c2s`, `pkts_s2c` | Packets in each direction |
| `bytes_c2s`, `bytes_s2c` | Bytes (sum of frame lengths) in each direction |
| `duration` | Time from the first to the last packet of the window |
| `real_packets` | How many of the 30 positions hold a real packet |

All of them use the same window: the first 30 packets. **Fewer than 30 packets:** the missing positions
are padded with size `0`, direction `0` and IAT `0`. Direction `0` means "no packet", so padding is never
mistaken for a real packet, and every flow gives a vector of the same length (96 values).

### Our own features

The first seven are metadata features and work on encrypted traffic too: the first five use the
same 30-packet window as the basic set, `syn_attempts` and `outcome` look at the whole flow. Application features read our client/proxy/server protocol (one JSON object per
line), which is not encrypted, over the whole reassembled flow. For flows that do not carry this
protocol (e.g. TLS) they are shown as not available, with the reason.

| Feature | What it describes | Why it can help to classify traffic |
|---|---|---|
| `direction_changes` | How many times the direction changes between consecutive data packets (packets with payload; pure ACKs are skipped). | Counts the turns of the conversation. Request/response protocols (our calc/GPT messages, HTTP/1.1) change direction about twice per request, while a download or a video stream changes direction rarely. |
| `max_burst` | The longest run of consecutive data packets in the same direction. | Short bursts (1-2) mean small interactive messages; long bursts mean bulk transfer (file download, streaming). It separates chatty from bulk traffic even when the content is encrypted. |
| `payload_ratio_s2c_c2s` | Payload bytes server→client divided by payload bytes client→server (TCP payload only, so header sizes do not hide the real balance). | Downloads and web pages are far above 1, uploads below 1, a symmetric protocol near 1. In our system a GPT answer makes the ratio much larger than a calc answer. |
| `iat_mean` | Mean time between packets of the window (seconds). | Machine-to-machine traffic on one host has tiny gaps, traffic paced by a person or by retries has large ones. |
| `iat_std` | Standard deviation of the time between packets of the window (seconds). | Regular timing (low value) fits automatic or periodic traffic, such as the SYN retries of a refused connection; irregular timing fits a person typing requests. |
| `syn_attempts` | How many SYN packets (without ACK) the client sent. | More than one SYN on the same 5-tuple means the operating system retried a connection that was not answered or was refused. |
| `outcome` | How the TCP connection ended: refused (only SYN and RST, no payload), reset (RST after a connection), closed (FIN), or open (no end in the capture). | A refused flow is a service that is not available, for example a server that was shut down. Many refused flows to many ports would look like a port scan. |
| `messages_c2s` | Number of complete JSON messages (lines ending with \n) client→server. | The number of requests. Counted on the reassembled TCP stream, so a message split over several segments still counts once. |
| `messages_s2c` | Number of complete JSON messages server→client. | The number of responses. Fewer responses than requests means requests that were not answered. |
| `repeated_requests` | Requests with the same mode and data as an earlier request in the flow (options are ignored, like the proxy's cache key). | Repeats are what a cache can answer. When the client→proxy flow has repeats and the proxy→server flow behind it does not, the proxy answered them from its cache. |
| `cache_hits` | Responses with meta.from_cache = true. | Shows where answers come from; together with repeated_requests it shows whether a cache is in the path. |
| `error_responses` | Responses with ok = false. | Errors such as 'Server unavailable' mark a failing service behind the proxy. |
| `mean_response_ms` | Mean time from a request to its response (the frames that carried their last byte; requests and responses are matched in order). | Cache hits and calc requests are answered in about a millisecond, GPT requests and failing upstream servers take much longer. One slow answer pulls the mean far up, so response_ms_by_mode shows the time of each mode. |
| `response_ms_by_mode` | Mean response time for each mode (calc / gpt) separately. | A flow with fast calc answers and one slow GPT answer has a mean that fits neither; split by mode, each time describes real requests. A slow calc answer then stands out (for example a server that is down behind the proxy). |
| `modes` | How many requests of each mode (calc / gpt). | The kind of work requested; GPT requests have bigger and slower answers. |

## How the AI part works

1. **The AI does not receive the PCAP file.** Our code extracts the data and sends only structured JSON: a capture summary, the transactions table, TLS connections, and the selected stream. The stream attached to a question is determined by a number written in the question ("stream 23") or by the last row selected in the TCP Streams tab (the Ask AI tab shows which stream will be included, with a button to leave it out).
2. **Precomputed facts** (`precomputed_facts`): the slowest request, status code counts, requests per host, and more are computed in Python, so the model doesn't need to do calculations over long tables.
3. **Structured output**: the model returns JSON with `answer`, `evidence`, `confidence`, and `caveats`.
4. **Evidence verification**: for every frame the model cites, we check that it exists and that the timestamp matches. ✅ / ⚠️ / ❌ are shown, and if any evidence is wrong the confidence drops to low.
5. **Model**: `gemini-3.5-flash-lite`, a lightweight "lite" model that is economical with tokens. If Google is overloaded (error 503), the request is automatically retried up to 3 times, and each attempt is limited to 25 seconds (configured via `DEFAULT_MODEL` in `ai_assistant.py`).
6. **Privacy**: email addresses and phone numbers are masked before sending (can be turned off in the sidebar).

## Technical notes
- Frame numbers match the No. column in Wireshark (starting at 1).
- An HTTP message split across several TCP segments is reported at the frame that completed it, as in Wireshark. Out-of-order segments and retransmissions are handled.
- Response time = the time between the request frame and the response frame (like `http.time` in Wireshark).
- Requests are matched to responses by order within the same TCP connection (this is how HTTP/1.1 works).
