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
