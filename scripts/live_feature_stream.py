#!/usr/bin/env python3
"""
Emit live feature vectors using the same event/burst representation as offline training.
"""

from __future__ import annotations

import argparse
import json
import signal
import sys
import threading
import time
from collections import defaultdict
from pathlib import Path

from scapy.all import IP, IPv6, TCP, UDP, sniff  # type: ignore

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from scripts.pcap_to_features import (  # noqa: E402
    BENIGN_BURST_GAP,
    BENIGN_MIN_CONNECTION_BYTES,
    WINDOW_SIZE,
    WINDOW_STEP,
    _payload_size,
    compute_features,
    load_baseline,
)

# Early-emission thresholds — if a partial window already looks suspicious,
# don't wait for a full window_size to accumulate.
EARLY_EMIT_MIN = 5          # minimum events before early emission is considered
EARLY_CV_THRESHOLD = 0.15   # CV below this → suspicious enough to emit early
EARLY_SOV_THRESHOLD = 0.01  # second_order_var below this → suspicious


def bidirectional_connection_key(pkt):
    if pkt.haslayer(IP):
        ip = pkt[IP]
        proto = ip.proto
        src_ip, dst_ip = ip.src, ip.dst
    elif pkt.haslayer(IPv6):
        ip = pkt[IPv6]
        proto = ip.nh
        src_ip, dst_ip = ip.src, ip.dst
    else:
        return None

    if pkt.haslayer(TCP):
        a = (src_ip, int(pkt[TCP].sport))
        b = (dst_ip, int(pkt[TCP].dport))
    elif pkt.haslayer(UDP):
        a = (src_ip, int(pkt[UDP].sport))
        b = (dst_ip, int(pkt[UDP].dport))
    else:
        a = (src_ip, 0)
        b = (dst_ip, 0)

    if a <= b:
        left, right = a, b
    else:
        left, right = b, a
    return (proto, left[0], left[1], right[0], right[1])


def stream_key_from_connection_key(conn_key):
    proto, left_ip, left_port, right_ip, right_port = conn_key
    service_port = min(p for p in (left_port, right_port) if p > 0) if (left_port > 0 or right_port > 0) else 0
    return (proto, left_ip, right_ip, service_port)


def format_stream_id(stream_key):
    proto, left_ip, right_ip, service_port = stream_key
    return f"{left_ip}<->{right_ip}:{service_port}/{proto}"


def build_metadata(stream_key, interface: str):
    proto, left_ip, right_ip, service_port = stream_key
    return {
        "peer_a_ip": left_ip,
        "peer_b_ip": right_ip,
        "service_port": service_port,
        "ip_proto": proto,
        "interface": interface,
        "network_scope": "docker_bridge" if interface.startswith("br-") else "host",
        "suggested_inspect_target": right_ip if right_ip else left_ip,
    }


class LiveFeatureStreamer:
    def __init__(
        self,
        interface: str,
        burst_gap: float,
        min_connection_bytes: int,
        window_size: int,
        window_step: int,
        min_packets: int,
        connection_timeout: float,
        stream_idle_timeout: float,
        stream_death_timeout: float = 3600.0,
        early_emit_min: int = EARLY_EMIT_MIN,
    ) -> None:
        self.interface = interface
        self.burst_gap = burst_gap
        self.min_connection_bytes = min_connection_bytes
        self.window_size = window_size
        self.window_step = window_step
        self.min_packets = min_packets
        self.connection_timeout = connection_timeout
        self.stream_idle_timeout = stream_idle_timeout
        self.stream_death_timeout = stream_death_timeout
        self.early_emit_min = early_emit_min

        self.connections = {}
        self.streams = {}
        self._lock = threading.Lock()  # guards connections/streams from flush thread

    def process_packet(self, pkt) -> None:
        if pkt.haslayer(IP):
            ip = pkt[IP]
        elif pkt.haslayer(IPv6):
            ip = pkt[IPv6]
        else:
            return

        now = float(pkt.time)
        with self._lock:
            self._expire_connections(now)
            self._expire_streams(now)

            conn_key = bidirectional_connection_key(pkt)
            if conn_key is None:
                return

            if not (pkt.haslayer(TCP) or pkt.haslayer(UDP)):
                event = {
                    "time": now,
                    "size": _payload_size(pkt),
                    "dst_ip": ip.dst,
                }
                self._add_event(stream_key_from_connection_key(conn_key), event, aggregate_burst=False)
                return

            rec = self.connections.get(conn_key)
            if rec is None:
                rec = {
                    "start_time": now,
                    "last_time": now,
                    "stream_key": stream_key_from_connection_key(conn_key),
                    "first_dst_ip": ip.dst,
                    "total_payload": 0,
                    "dst_bytes": defaultdict(int),
                }
                self.connections[conn_key] = rec

            rec["last_time"] = now
            size = _payload_size(pkt)
            rec["total_payload"] += size
            rec["dst_bytes"][ip.dst] += size

    def flush_all(self) -> None:
        with self._lock:
            self._expire_connections(float("inf"))
            self._expire_streams(float("inf"), force=True)

    def periodic_flush(self) -> None:
        """Called by background timer thread to expire connections and flush
        bursts without waiting for new packets to arrive."""
        with self._lock:
            now = time.time()
            self._expire_connections(now)
            self._expire_streams(now)

    def _expire_connections(self, now: float) -> None:
        stale = []
        for key, rec in self.connections.items():
            if now - rec["last_time"] >= self.connection_timeout:
                stale.append(key)

        for key in stale:
            rec = self.connections.pop(key)
            if rec["total_payload"] < self.min_connection_bytes:
                continue

            dst_ip = max(rec["dst_bytes"], key=rec["dst_bytes"].get) if rec["dst_bytes"] else rec["first_dst_ip"]
            event = {
                "time": rec["start_time"],
                "size": rec["total_payload"],
                "dst_ip": dst_ip,
            }
            self._add_event(rec["stream_key"], event)

    def _add_event(self, stream_key, event, aggregate_burst: bool = True) -> None:
        state = self.streams.get(stream_key)
        if state is None:
            state = {
                "events": [],
                "next_start": 0,
                "current_burst": None,
                "last_activity": event["time"],
                "metadata": build_metadata(stream_key, self.interface),
            }
            self.streams[stream_key] = state

        state["last_activity"] = event["time"]
        state.pop("_idle_flushed", None)
        if not aggregate_burst:
            state["events"].append({
                "time": event["time"],
                "size": event["size"],
                "dst_ip": event["dst_ip"],
            })
            self._emit_ready_windows(stream_key, partial=False)
            return

        burst = state["current_burst"]
        if burst is None or (event["time"] - burst["last_time"]) > self.burst_gap:
            self._flush_burst(stream_key)
            state["current_burst"] = {
                "time": event["time"],
                "last_time": event["time"],
                "size": event["size"],
                "dst_bytes": defaultdict(int, {event["dst_ip"]: event["size"]}),
            }
            return

        burst["last_time"] = event["time"]
        burst["size"] += event["size"]
        burst["dst_bytes"][event["dst_ip"]] += event["size"]

    def _flush_burst(self, stream_key) -> None:
        state = self.streams.get(stream_key)
        if not state or state["current_burst"] is None:
            return

        burst = state["current_burst"]
        dst_ip = max(burst["dst_bytes"], key=burst["dst_bytes"].get)
        state["events"].append({
            "time": burst["time"],
            "size": burst["size"],
            "dst_ip": dst_ip,
        })
        state["current_burst"] = None
        self._emit_ready_windows(stream_key, partial=False)

    def _emit_ready_windows(self, stream_key, partial: bool) -> None:
        state = self.streams.get(stream_key)
        if not state:
            return

        events = state["events"]
        while state["next_start"] + self.window_size <= len(events):
            window = events[state["next_start"]:state["next_start"] + self.window_size]
            self._emit_window(stream_key, window)
            state["next_start"] += self.window_step

        if partial:
            remaining = events[state["next_start"]:]
            if len(remaining) >= self.min_packets:
                self._emit_window(stream_key, remaining)
                state["next_start"] = len(events)
            return

        # --- Early emission for suspicious partial windows ---
        # If we haven't reached a full window yet but have enough events,
        # check whether features already look suspicious. If so, emit
        # immediately so the pipeline can alert within seconds instead of
        # waiting for 10+ events to accumulate.
        remaining = events[state["next_start"]:]
        if self.early_emit_min <= len(remaining) < self.window_size:
            if not state.get("_early_emitted"):
                feats = compute_features(remaining)
                cv = feats.get("cv", 1.0)
                sov = feats.get("second_order_var", 1.0)
                if cv < EARLY_CV_THRESHOLD or sov < EARLY_SOV_THRESHOLD:
                    self._emit_window(stream_key, remaining)
                    state["_early_emitted"] = True  # only once per window build-up
        # Reset the flag once we slide past this window
        if state["next_start"] > 0:
            state.pop("_early_emitted", None)

    def _emit_window(self, stream_key, window) -> None:
        feats = compute_features(window)
        feats["flow"] = format_stream_id(stream_key)
        feats["metadata"] = self.streams.get(stream_key, {}).get("metadata", {})
        times = [e["time"] for e in window]
        iats = [0.0] + [max(0.0, times[i] - times[i-1]) for i in range(1, len(times))]
        feats["_raw_events"] = [
            {"iat": iats[i], "size": window[i]["size"]}
            for i in range(len(window))
        ]
        print(json.dumps(feats), flush=True)

    def _expire_streams(self, now: float, force: bool = False) -> None:
        dead = []
        for stream_key, state in self.streams.items():
            burst = state["current_burst"]
            if burst is not None and (force or (now - burst["last_time"]) >= self.burst_gap):
                self._flush_burst(stream_key)

            if force:
                self._emit_ready_windows(stream_key, partial=True)
                dead.append(stream_key)
                continue

            idle_for = now - state["last_activity"]

            # Flush partial windows on idle, but keep the stream alive
            # so slow beacons (>120s apart) still accumulate events
            if idle_for >= self.stream_idle_timeout and not state.get("_idle_flushed"):
                self._emit_ready_windows(stream_key, partial=True)
                state["_idle_flushed"] = True

            # Only delete after death timeout (default 1 hour)
            if idle_for >= self.stream_death_timeout:
                self._emit_ready_windows(stream_key, partial=True)
                dead.append(stream_key)

        for stream_key in dead:
            self.streams.pop(stream_key, None)


def build_arg_parser():
    p = argparse.ArgumentParser(description="Emit live feature vectors from raw packets.")
    p.add_argument("interface", help="Network interface to sniff")
    p.add_argument("--burst-gap", type=float, default=BENIGN_BURST_GAP)
    p.add_argument("--min-connection-bytes", type=int, default=BENIGN_MIN_CONNECTION_BYTES)
    p.add_argument("--window-size", type=int, default=10)   # 10 bursts → ~20s to first window
    p.add_argument("--window-step", type=int, default=5)
    p.add_argument("--min-packets", type=int, default=4)
    p.add_argument("--connection-timeout", type=float, default=1.5)
    p.add_argument("--stream-idle-timeout", type=float, default=120.0)
    p.add_argument("--stream-death-timeout", type=float, default=3600.0,
                   help="Seconds before a fully idle stream is deleted (default: 3600 = 1 hour)")
    p.add_argument("--early-emit-min", type=int, default=EARLY_EMIT_MIN,
                   help="Min events for early suspicious-window emission (default: 5)")
    p.add_argument("--flush-interval", type=float, default=2.0,
                   help="Seconds between periodic flush ticks (default: 2.0)")
    p.add_argument("--lab", action="store_true",
                   help="Lab mode: shorter timeouts (conn=0.8s, burst_gap=0.8s, "
                        "stream_idle=8s, flush=1s, early_emit_min=4)")
    return p


def main() -> None:
    args = build_arg_parser().parse_args()

    # Pre-load baseline destination registry (if available)
    baseline_ips = load_baseline()
    baseline_count = len(baseline_ips) if baseline_ips else 0

    # --lab overrides to low-latency settings suitable for Docker bridge testing
    if args.lab:
        args.connection_timeout = 0.8
        args.burst_gap = 0.8
        args.stream_idle_timeout = 8.0
        args.flush_interval = 1.0
        args.early_emit_min = 4

    streamer = LiveFeatureStreamer(
        interface=args.interface,
        burst_gap=args.burst_gap,
        min_connection_bytes=args.min_connection_bytes,
        window_size=args.window_size,
        window_step=args.window_step,
        min_packets=args.min_packets,
        connection_timeout=args.connection_timeout,
        stream_idle_timeout=args.stream_idle_timeout,
        stream_death_timeout=args.stream_death_timeout,
        early_emit_min=args.early_emit_min,
    )

    stop = {"value": False}

    def _sig_handler(sig, frame):
        stop["value"] = True

    signal.signal(signal.SIGINT, _sig_handler)
    signal.signal(signal.SIGTERM, _sig_handler)

    # Background thread: periodically expire connections and flush bursts
    # so we don't rely solely on new packets arriving to trigger emission.
    def _flush_loop():
        while not stop["value"]:
            time.sleep(args.flush_interval)
            if stop["value"]:
                break
            streamer.periodic_flush()

    flush_thread = threading.Thread(target=_flush_loop, daemon=True)
    flush_thread.start()

    print(
        json.dumps({
            "info": "live_feature_stream_started",
            "interface": args.interface,
            "window_size": args.window_size,
            "window_step": args.window_step,
            "min_packets": args.min_packets,
            "early_emit_min": args.early_emit_min,
            "flush_interval": args.flush_interval,
            "lab_mode": args.lab,
            "baseline_destinations": baseline_count,
        }),
        file=sys.stderr,
        flush=True,
    )

    def handler(pkt):
        streamer.process_packet(pkt)
        # Do NOT return anything here — Scapy prints prn return values to stdout,
        # which corrupts the JSON pipe. Stop is handled by stop_filter below.

    sniff(
        iface=args.interface,
        prn=handler,
        store=False,
        filter="ip or ip6",
        stop_filter=lambda pkt: stop["value"],
    )
    streamer.flush_all()


if __name__ == "__main__":
    main()
