#!/usr/bin/env python3
"""
pcap_to_features.py — pcap-to-feature-CSV converter for HumanEntropy.

Reads a pcap file using Scapy, groups packets into 5-tuple flows, computes
11 features per window, and writes a labeled CSV suitable for ML training.

Features:
    iat_mean, iat_var, cv, payload_entropy, payload_var,
    second_order_var, dir_ratio, burst_coeff,
    destination_entropy, new_destination_ratio, per_dst_cv

Usage:
    python pcap_to_features.py --pcap data/captures/foo.pcap \\
        --label 1 --channel doh --mode normal \\
        --out data/processed/real_covert.csv [--append] [--min-packets 30]

    python pcap_to_features.py --benign-pcap data/captures/benign.pcap \\
        --out data/processed/benign.csv [--append]
"""

import argparse
import csv
import json
import math
import sys
from collections import defaultdict
from pathlib import Path

import numpy as np
from scapy.all import PcapReader, IP, TCP, UDP, ICMP, Raw  # noqa: F401

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

FEATURE_COLS = [
    "iat_mean", "iat_var", "cv", "payload_entropy", "payload_var",
    "second_order_var", "dir_ratio", "burst_coeff",
    "destination_entropy", "new_destination_ratio", "per_dst_cv",
    "label", "channel", "mode",
]

ENTROPY_BINS = 256
BIN_WIDTH = 64

# Baseline destination registry — loaded once from data/baseline/destinations.json
_BASELINE_IPS: set[str] | None = None


def load_baseline(path: str | None = None) -> set[str]:
    """Load baseline destination IPs from JSON. Returns empty set if not found."""
    global _BASELINE_IPS
    if _BASELINE_IPS is not None:
        return _BASELINE_IPS

    if path is None:
        path = str(Path(__file__).resolve().parents[1] / "data" / "baseline" / "destinations.json")

    try:
        with open(path) as f:
            data = json.load(f)
        _BASELINE_IPS = set(data.get("destination_ips", []))
    except (FileNotFoundError, json.JSONDecodeError):
        _BASELINE_IPS = set()

    return _BASELINE_IPS

WINDOW_SIZE = 50
WINDOW_STEP = 25
BENIGN_BURST_GAP = 1.25
BENIGN_MIN_CONNECTION_BYTES = 32


# ---------------------------------------------------------------------------
# Feature computation helpers
# ---------------------------------------------------------------------------

def _population_variance(values):
    """Population variance (matches C variance() which divides by n)."""
    n = len(values)
    if n < 1:
        return 0.0
    arr = np.asarray(values, dtype=float)
    mean = arr.mean()
    return float(np.sum((arr - mean) ** 2) / n)


def payload_entropy(sizes):
    """
    Shannon entropy of payload sizes using a 256-bin histogram (64-byte bins).

    Matches the C entropy() function:
        bin = size // 64, clamped to [0, 255]
        H = -sum(p * log2(p))  in bits
    """
    n = len(sizes)
    if n == 0:
        return 0.0

    hist = [0] * ENTROPY_BINS
    for s in sizes:
        b = int(s) // BIN_WIDTH
        if b >= ENTROPY_BINS:
            b = ENTROPY_BINS - 1
        hist[b] += 1

    h = 0.0
    for count in hist:
        if count == 0:
            continue
        p = count / n
        h -= p * math.log2(p)
    return h


def second_order_variance(iats, sub_window=10):
    """
    Divide iats into chunks of sub_window, compute population variance of each
    chunk, then return population variance of those per-chunk variances.

    Matches second_order_variance() in features.c.
    Returns 0.0 if fewer than 2 sub-windows (can't define variance of 1 value).
    Note: the C code does NOT enforce a minimum of 2 chunks — it calls
    variance() which returns 0.0 for n==1.  We replicate that behaviour.
    """
    n = len(iats)
    if n <= 0 or sub_window <= 0:
        return 0.0

    chunk_vars = []
    for start in range(0, n, sub_window):
        chunk = iats[start:start + sub_window]
        chunk_vars.append(_population_variance(chunk))

    return _population_variance(chunk_vars)


# ---------------------------------------------------------------------------
# Flow grouping
# ---------------------------------------------------------------------------

def _flow_key(pkt, aggregate_endpoints=False):
    """
    Return the flow key for a packet, or None if packet has no IP.

    Normal mode (aggregate_endpoints=False):
        5-tuple: (src_ip, dst_ip, src_port, dst_port, proto)
        Each TCP connection is a separate flow.

    Endpoint aggregation mode (aggregate_endpoints=True):
        3-tuple: (src_ip, dst_ip, dst_port, proto)
        All connections from same source to same dst:port are one flow.
        Use this for HTTP/DoH/WebSocket where each beacon is a new connection —
        the beacon pattern is in the inter-connection timing, not within connections.
    """
    if not pkt.haslayer(IP):
        return None

    ip = pkt[IP]
    src_ip = ip.src
    dst_ip = ip.dst
    proto = ip.proto

    if pkt.haslayer(TCP):
        src_port = pkt[TCP].sport
        dst_port = pkt[TCP].dport
    elif pkt.haslayer(UDP):
        src_port = pkt[UDP].sport
        dst_port = pkt[UDP].dport
    else:
        src_port = 0
        dst_port = 0

    if aggregate_endpoints:
        return (src_ip, dst_ip, dst_port, proto)
    return (src_ip, dst_ip, src_port, dst_port, proto)


def _payload_size(pkt):
    """
    Application-layer payload size in bytes.

    Mirrors the C collector: ip_total - ip_header - transport_header.
    """
    if not pkt.haslayer(IP):
        return 0

    ip = pkt[IP]
    ip_hlen = ip.ihl * 4 if ip.ihl else 20

    if pkt.haslayer(TCP):
        tcp = pkt[TCP]
        transport_hlen = (tcp.dataofs * 4) if tcp.dataofs else 20
    elif pkt.haslayer(UDP):
        transport_hlen = 8
    else:
        transport_hlen = 0

    ip_total = ip.len if ip.len else len(ip)
    overhead = ip_hlen + transport_hlen
    size = ip_total - overhead
    return max(0, size)


def extract_flows(packets, aggregate_endpoints=False):
    """
    Group packets into flows.

    Normal mode: 5-tuple grouping — each TCP connection is a separate flow.
    Endpoint mode: 3-tuple (src_ip, dst_ip, dst_port, proto) — all connections
        to the same endpoint are one flow, keeping only the FIRST packet of each
        TCP connection (identified by SYN flag or first seen src_port). This
        extracts the inter-connection timing (beacon interval) for HTTP/DoH/WS.

    Returns:
        dict[tuple, list[dict]]  — each record has:
            time   (float)  — packet timestamp in seconds
            size   (int)    — payload size in bytes
            dst_ip (str)    — destination IP (used for dir_ratio)
    """
    flows = defaultdict(list)

    if aggregate_endpoints:
        # Track which (src_ip, dst_port, src_port) connections we've seen
        # to deduplicate — keep only the first packet per TCP connection.
        seen_connections = set()
        for pkt in packets:
            if not pkt.haslayer(IP):
                continue
            key = _flow_key(pkt, aggregate_endpoints=True)
            if key is None:
                continue
            ip = pkt[IP]
            # Connection identity: include src_port to distinguish connections
            if pkt.haslayer(TCP):
                conn_id = (ip.src, ip.dst, pkt[TCP].sport, pkt[TCP].dport)
                # Only take first packet of each TCP connection
                if conn_id in seen_connections:
                    continue
                seen_connections.add(conn_id)
            # For UDP/ICMP keep every packet
            record = {
                "time": float(pkt.time),
                "size": _payload_size(pkt),
                "dst_ip": ip.dst,
            }
            flows[key].append(record)
    else:
        for pkt in packets:
            key = _flow_key(pkt, aggregate_endpoints=False)
            if key is None:
                continue
            record = {
                "time": float(pkt.time),
                "size": _payload_size(pkt),
                "dst_ip": pkt[IP].dst,
            }
            flows[key].append(record)

    # Sort each flow by time
    for key in flows:
        flows[key].sort(key=lambda r: r["time"])

    return dict(flows)


def _bidirectional_connection_key(pkt):
    """
    Return a direction-agnostic transport connection key.

    This treats both directions of the same TCP/UDP conversation as one
    connection summary, which is more appropriate for benign browsing traces
    than directional 5-tuples.
    """
    if not pkt.haslayer(IP):
        return None

    ip = pkt[IP]
    proto = ip.proto

    if pkt.haslayer(TCP):
        a = (ip.src, pkt[TCP].sport)
        b = (ip.dst, pkt[TCP].dport)
    elif pkt.haslayer(UDP):
        a = (ip.src, pkt[UDP].sport)
        b = (ip.dst, pkt[UDP].dport)
    else:
        a = (ip.src, 0)
        b = (ip.dst, 0)

    if a <= b:
        left, right = a, b
    else:
        left, right = b, a

    return (proto, left[0], left[1], right[0], right[1])


def _stream_key_from_connection_key(conn_key):
    """
    Collapse a bidirectional connection key into a stable stream identity.

    We group repeated conversations between the same pair of hosts by protocol
    and likely service port so browser refreshes, feed polling, and covert
    beacons land in the same stream without depending on ephemeral client ports.
    """
    proto, left_ip, left_port, right_ip, right_port = conn_key
    service_port = min(p for p in (left_port, right_port) if p > 0) if (left_port > 0 or right_port > 0) else 0
    return (proto, left_ip, right_ip, service_port)


def extract_connection_events(packets, min_connection_bytes=BENIGN_MIN_CONNECTION_BYTES):
    """
    Summarize packets into bidirectional connection events.

    Each event captures the start time and total payload volume of one
    transport conversation. This removes directional packet churn and
    preserves the user-visible timing between connections.
    """
    connections = {}

    for pkt in packets:
        key = _bidirectional_connection_key(pkt)
        if key is None:
            continue

        ip = pkt[IP]
        ts = float(pkt.time)
        size = _payload_size(pkt)

        rec = connections.get(key)
        if rec is None:
            rec = {
                "start_time": ts,
                "first_dst_ip": ip.dst,
                "stream_id": _stream_key_from_connection_key(key),
                "packet_count": 0,
                "total_payload": 0,
                "dst_bytes": defaultdict(int),
            }
            connections[key] = rec
        elif ts < rec["start_time"]:
            rec["start_time"] = ts
            rec["first_dst_ip"] = ip.dst

        rec["packet_count"] += 1
        rec["total_payload"] += size
        rec["dst_bytes"][ip.dst] += size

    events = []
    for rec in connections.values():
        total_payload = rec["total_payload"]
        if total_payload < min_connection_bytes:
            continue

        if rec["dst_bytes"]:
            dst_ip = max(rec["dst_bytes"], key=rec["dst_bytes"].get)
        else:
            dst_ip = rec["first_dst_ip"]

        events.append({
            "time": rec["start_time"],
            "size": total_payload,
            "dst_ip": dst_ip,
            "stream_id": rec["stream_id"],
        })

    events.sort(key=lambda r: r["time"])
    return events


def burstize_events(events, gap=BENIGN_BURST_GAP):
    """
    Merge closely spaced connection events into higher-level activity bursts.

    A burst represents one user-visible action such as opening a page, kicking
    off a download, or refreshing a feed. The output records intentionally use
    the same {time, size, dst_ip} schema as packet windows so compute_features()
    can operate unchanged.
    """
    if not events:
        return {}

    grouped = defaultdict(list)
    for ev in events:
        grouped[ev["stream_id"]].append(ev)

    bursts_by_stream = {}
    for stream_id, stream_events in grouped.items():
        stream_events.sort(key=lambda r: r["time"])
        bursts = []
        current = None

        def flush():
            nonlocal current
            if current is None:
                return
            dst_ip = max(current["dst_bytes"], key=current["dst_bytes"].get)
            bursts.append({
                "time": current["time"],
                "size": current["size"],
                "dst_ip": dst_ip,
            })
            current = None

        for ev in stream_events:
            if current is None or (ev["time"] - current["last_time"]) > gap:
                flush()
                current = {
                    "time": ev["time"],
                    "last_time": ev["time"],
                    "size": ev["size"],
                    "dst_bytes": defaultdict(int, {ev["dst_ip"]: ev["size"]}),
                }
                continue

            current["last_time"] = ev["time"]
            current["size"] += ev["size"]
            current["dst_bytes"][ev["dst_ip"]] += ev["size"]

        flush()
        bursts_by_stream[stream_id] = bursts

    return bursts_by_stream


# ---------------------------------------------------------------------------
# Sliding windows
# ---------------------------------------------------------------------------

def slide_windows(packets, window=WINDOW_SIZE, step=WINDOW_STEP):
    """
    Generate sliding windows of packet records.

    Yields list[dict] slices of length `window` stepped by `step`.
    If the flow is shorter than one full window, yields the whole flow once.
    """
    n = len(packets)
    if n == 0:
        return

    if n < window:
        yield packets
        return

    start = 0
    while start + window <= n:
        yield packets[start:start + window]
        start += step


# ---------------------------------------------------------------------------
# Feature computation
# ---------------------------------------------------------------------------

def compute_features(pkts):
    """
    Compute all 11 features from a window of packet records.

    Args:
        pkts: list[dict] with keys time, size, dst_ip

    Returns:
        dict with 11 feature keys (no label/channel/mode)
    """
    n = len(pkts)

    # Inter-arrival times (IATs) — seconds, non-negative
    times = [p["time"] for p in pkts]
    iats = []
    for i in range(1, n):
        dt = times[i] - times[i - 1]
        iats.append(max(0.0, dt))

    # The C collector stores iats[0] = 0 for the first packet in the window,
    # then iats[i] = arrival_time[i] - arrival_time[i-1].
    # When compute_features() is called on a window of 50, it receives n=50
    # iats where iats[0] was set to 0 on the very first packet of the flow.
    # For subsequent windows (after slide), iats[0] holds the IAT from the
    # retained tail — so effectively every packet in the window has an IAT.
    # We replicate this by prepending 0.0 for the first packet in the window.
    iats = [0.0] + iats  # now len(iats) == n, matching C's w->count

    sizes = [p["size"] for p in pkts]

    # --- iat_mean ---
    iat_mean = sum(iats) / n if n > 0 else 0.0

    # --- iat_var ---
    iat_var = _population_variance(iats)

    # --- cv ---
    if iat_mean > 0.0:
        cv = math.sqrt(iat_var) / iat_mean
    else:
        cv = 0.0

    # --- payload_entropy ---
    pe = payload_entropy(sizes)

    # --- payload_var ---
    payload_var = _population_variance(sizes)

    # --- second_order_var ---
    sov = second_order_variance(iats, sub_window=3)

    # --- dir_ratio: bytes to majority dst / total bytes ---
    # Use most common dst_ip in the window as the reference destination.
    dst_counts = defaultdict(int)
    for p in pkts:
        dst_counts[p["dst_ip"]] += 1
    majority_dst = max(dst_counts, key=dst_counts.get)

    total_bytes = sum(sizes)
    dst_bytes = sum(p["size"] for p in pkts if p["dst_ip"] == majority_dst)
    dir_ratio = (dst_bytes / total_bytes) if total_bytes > 0 else 0.0

    # --- burst_coeff = max_iat / mean_iat ---
    if n > 0 and iat_mean > 0.0:
        burst_coeff = max(iats) / iat_mean
    else:
        burst_coeff = 1.0  # edge case: mean is 0, define as 1

    # --- destination_entropy: Shannon entropy of dst_ip distribution ---
    unique_dsts = list(dst_counts.values())
    total_pkts_for_ent = sum(unique_dsts)
    if total_pkts_for_ent > 0 and len(unique_dsts) > 1:
        probs = [c / total_pkts_for_ent for c in unique_dsts]
        dest_entropy = -sum(p * math.log2(p) for p in probs if p > 0)
    else:
        dest_entropy = 0.0

    # --- new_destination_ratio: fraction of dst IPs not in baseline ---
    baseline_ips = load_baseline()
    if baseline_ips and dst_counts:
        new_count = sum(1 for ip in dst_counts if ip not in baseline_ips)
        new_dest_ratio = new_count / len(dst_counts)
    else:
        # No baseline loaded — default to 0.0 (neutral)
        new_dest_ratio = 0.0

    # --- per_dst_cv: mean CV of IATs grouped by destination ---
    # Group packet indices by dst_ip, compute IATs per group, then CV per group
    dst_indices = defaultdict(list)
    for idx_p, p in enumerate(pkts):
        dst_indices[p["dst_ip"]].append(idx_p)

    per_dst_cvs = []
    for dst_ip, indices in dst_indices.items():
        if len(indices) < 3:
            continue
        dst_times = [times[i] for i in indices]
        dst_iats = [max(0.0, dst_times[j] - dst_times[j-1]) for j in range(1, len(dst_times))]
        mean_dst = sum(dst_iats) / len(dst_iats) if dst_iats else 0.0
        if mean_dst > 0 and len(dst_iats) > 1:
            var_dst = sum((x - mean_dst) ** 2 for x in dst_iats) / len(dst_iats)
            per_dst_cvs.append(math.sqrt(var_dst) / mean_dst)
    per_dst_cv_val = sum(per_dst_cvs) / len(per_dst_cvs) if per_dst_cvs else 0.0

    # Clamp all numeric features to >= 0
    return {
        "iat_mean":               max(0.0, iat_mean),
        "iat_var":                max(0.0, iat_var),
        "cv":                     max(0.0, cv),
        "payload_entropy":        max(0.0, pe),
        "payload_var":            max(0.0, payload_var),
        "second_order_var":       max(0.0, sov),
        "dir_ratio":              max(0.0, dir_ratio),
        "burst_coeff":            max(0.0, burst_coeff),
        "destination_entropy":    max(0.0, dest_entropy),
        "new_destination_ratio":  max(0.0, new_dest_ratio),
        "per_dst_cv":             max(0.0, per_dst_cv_val),
    }


def extract_sequence(pkts) -> list[list[float]]:
    """Extract raw (iat, payload_size) sequence from a window of packets.

    Returns list of [iat, size] pairs, one per packet. The first packet
    has iat=0.0.
    """
    if not pkts:
        return []

    times = [p["time"] for p in pkts]
    sizes = [p["size"] for p in pkts]

    seq = [[0.0, float(sizes[0])]]
    for i in range(1, len(pkts)):
        iat = max(0.0, times[i] - times[i - 1])
        seq.append([iat, float(sizes[i])])

    return seq


# ---------------------------------------------------------------------------
# Main processing pipeline
# ---------------------------------------------------------------------------

def process_pcap(pcap_path, label, channel, mode, out_path,
                 append=False, min_packets=30, aggregate_endpoints=False,
                 window_size=WINDOW_SIZE, window_step=WINDOW_STEP,
                 benign_activity_mode=False,
                 benign_burst_gap=BENIGN_BURST_GAP,
                 benign_min_connection_bytes=BENIGN_MIN_CONNECTION_BYTES,
                 sequence_csv=None):
    """
    Read pcap, extract flow windows, compute features, write CSV.

    If sequence_csv is provided, also writes raw (iat, payload_size)
    sequences for LSTM training.

    Returns:
        (n_flows, n_windows, n_rows)
    """
    print(f"Reading {pcap_path} ...", file=sys.stderr)
    packets = []
    with PcapReader(str(pcap_path)) as reader:
        for i, pkt in enumerate(reader):
            packets.append(pkt)
            if i % 100000 == 0 and i > 0:
                print(f"  ... {i} packets read", file=sys.stderr)
    print(f"  Loaded {len(packets)} packets.", file=sys.stderr)

    if benign_activity_mode:
        connection_events = extract_connection_events(
            packets,
            min_connection_bytes=benign_min_connection_bytes,
        )
        flows = burstize_events(connection_events, gap=benign_burst_gap)
        n_flows = len(flows)
        print(
            f"  {len(connection_events)} bidirectional connections summarized into "
            f"{sum(len(v) for v in flows.values())} activity bursts across "
            f"{n_flows} streams.",
            file=sys.stderr,
        )
    else:
        flows = extract_flows(packets, aggregate_endpoints=aggregate_endpoints)
        n_flows = len(flows)
        mode_label = "endpoint-aggregated" if aggregate_endpoints else "5-tuple"
        print(f"  {n_flows} flows found ({mode_label}).", file=sys.stderr)

    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    file_exists = out_path.exists() and out_path.stat().st_size > 0
    write_header = not (append and file_exists)

    n_windows = 0
    n_rows = 0

    # Optional sequence CSV for LSTM training
    seq_fh = None
    seq_writer = None
    if sequence_csv:
        seq_path = Path(sequence_csv)
        seq_path.parent.mkdir(parents=True, exist_ok=True)
        seq_exists = seq_path.exists() and seq_path.stat().st_size > 0
        seq_fh = seq_path.open("a" if append else "w", newline="")
        seq_writer = csv.DictWriter(seq_fh, fieldnames=["sequence", "label", "channel", "mode"])
        if not (append and seq_exists):
            seq_writer.writeheader()

    mode_str = "a" if append else "w"
    with out_path.open(mode_str, newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=FEATURE_COLS)
        if write_header:
            writer.writeheader()

        for flow_key, flow_pkts in flows.items():
            if len(flow_pkts) < 2:
                # Can't compute IAT with fewer than 2 packets
                continue

            for window in slide_windows(flow_pkts,
                                        window=window_size,
                                        step=window_step):
                n_windows += 1
                if len(window) < min_packets:
                    continue

                feats = compute_features(window)
                feats["label"] = label
                feats["channel"] = channel
                feats["mode"] = mode
                writer.writerow(feats)
                n_rows += 1

                if seq_writer:
                    seq = extract_sequence(window)
                    seq_writer.writerow({
                        "sequence": json.dumps(seq),
                        "label": label,
                        "channel": channel,
                        "mode": mode,
                    })

    if seq_fh:
        seq_fh.close()

    return n_flows, n_windows, n_rows


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_parser():
    parser = argparse.ArgumentParser(
        description="Convert a pcap file to a labeled feature CSV for HumanEntropy.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )

    # Mutually exclusive source modes
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument(
        "--pcap",
        metavar="FILE",
        help="Input pcap file to process.",
    )
    source.add_argument(
        "--benign-pcap",
        metavar="FILE",
        help=(
            "Shorthand: process a benign pcap with label=0, "
            "channel=benign, mode=benign. "
            "This mode summarizes bidirectional connection bursts by default."
        ),
    )

    parser.add_argument(
        "--label",
        type=int,
        choices=[0, 1],
        default=0,
        help="0 = benign, 1 = covert.",
    )
    parser.add_argument(
        "--channel",
        default="benign",
        help="Channel label (doh/https/websocket/icmp/benign).",
    )
    parser.add_argument(
        "--mode",
        default="benign",
        help="Mode label (normal/jitter/burst/benign).",
    )
    parser.add_argument(
        "--out",
        required=True,
        metavar="FILE",
        help="Output CSV path.",
    )
    parser.add_argument(
        "--append",
        action="store_true",
        help="Append to existing CSV instead of overwriting (skips header).",
    )
    parser.add_argument(
        "--min-packets",
        type=int,
        default=10,
        metavar="N",
        help="Minimum packets per window; windows below this threshold are skipped.",
    )
    parser.add_argument(
        "--aggregate-endpoints",
        action="store_true",
        help=(
            "Group by (src_ip, dst_ip, dst_port, proto) instead of 5-tuple, "
            "keeping only the first packet of each TCP connection. "
            "Use this for HTTP/DoH/WebSocket where each beacon is a new connection "
            "and the beacon pattern lives in inter-connection timing."
        ),
    )
    parser.add_argument(
        "--benign-burst-gap",
        type=float,
        default=BENIGN_BURST_GAP,
        metavar="SECONDS",
        help=(
            "When processing benign pcaps, merge connection starts separated by "
            "at most this many seconds into one activity burst."
        ),
    )
    parser.add_argument(
        "--benign-min-connection-bytes",
        type=int,
        default=BENIGN_MIN_CONNECTION_BYTES,
        metavar="BYTES",
        help=(
            "When processing benign pcaps, discard tiny bidirectional "
            "connections below this payload threshold."
        ),
    )
    parser.add_argument(
        "--window-size",
        type=int,
        default=WINDOW_SIZE,
        metavar="N",
        help="Sliding window size for feature extraction.",
    )
    parser.add_argument(
        "--window-step",
        type=int,
        default=WINDOW_STEP,
        metavar="N",
        help="Sliding window step size for feature extraction.",
    )
    parser.add_argument(
        "--sequence-csv",
        metavar="FILE",
        default=None,
        help=(
            "Also write raw (iat, payload_size) sequences as JSON to this CSV. "
            "Used for LSTM training. Format: sequence,label,channel,mode"
        ),
    )

    return parser


def main():
    parser = build_parser()
    args = parser.parse_args()

    if args.benign_pcap:
        # Benign shorthand: fixed metadata, always append, and summarize the
        # pcap into activity bursts so timing reflects user actions rather than
        # transport mechanics.
        pcap_path = args.benign_pcap
        label = 0
        channel = "benign"
        mode = "benign"
        append = args.append
        aggregate_endpoints = True
        benign_activity_mode = True
    else:
        pcap_path = args.pcap
        label = args.label
        channel = args.channel
        mode = args.mode
        append = args.append
        aggregate_endpoints = args.aggregate_endpoints
        benign_activity_mode = False

    n_flows, n_windows, n_rows = process_pcap(
        pcap_path=pcap_path,
        label=label,
        channel=channel,
        mode=mode,
        out_path=args.out,
        append=append,
        min_packets=args.min_packets,
        aggregate_endpoints=aggregate_endpoints,
        window_size=args.window_size,
        window_step=args.window_step,
        benign_activity_mode=benign_activity_mode,
        benign_burst_gap=args.benign_burst_gap,
        benign_min_connection_bytes=args.benign_min_connection_bytes,
        sequence_csv=args.sequence_csv,
    )

    # Summary
    print(
        f"\nDone: {n_flows} flows found, "
        f"{n_windows} windows extracted, "
        f"{n_rows} rows written to {args.out}",
        file=sys.stderr,
    )
    if args.sequence_csv:
        print(f"  Sequences also written to {args.sequence_csv}", file=sys.stderr)


if __name__ == "__main__":
    main()
