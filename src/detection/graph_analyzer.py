"""
Graph-based C2 detection — hub-and-spoke topology analysis.

C2 infrastructure has a characteristic signature at the network level:
many infected internal hosts (spokes) connect to the same small set of
C2 servers (hubs) with similar timing and identical-looking flows.

This module builds a bipartite graph (internal IPs ↔ external IPs) from
recent session data, then scores each external IP as a potential hub using
three signals:

1. Fan-in:         How many distinct internal hosts connect to this external IP.
                   Legitimate servers tend to have high fan-in with varied traffic.
                   C2 hubs have moderate fan-in (dozens, not thousands) with
                   homogeneous, periodic traffic.

2. Timing correlation: Do connections from different internal hosts arrive at the
                   same wall-clock time (± a jitter window)?  Coordinated check-ins
                   are a strong C2 signal.

3. Behavioral homogeneity: Do flows from different internal hosts look identical
                   (same bytes, same packet count, same inter-session interval)?
                   Identical flows from diverse sources → botnet.

Usage
-----
    analyzer = GraphAnalyzer()
    analyzer.ingest(flow_event)          # feed flows in real time

    # Periodic scan (every 10 minutes, or per-background-thread):
    for alert in analyzer.scan():
        emit(alert)

    # Or call on-demand for one destination:
    score, reason = analyzer.score_destination("93.184.216.34")
"""

from __future__ import annotations

import json
import math
import sys
import threading
import time
from collections import defaultdict, deque
from typing import Iterator, Optional


# ---------------------------------------------------------------------------
# Tunables
# ---------------------------------------------------------------------------

_WINDOW_HOURS      = 24      # rolling window for connection data
_MIN_SPOKE_COUNT   = 3       # minimum internal hosts to consider hub scoring
_CORRELATION_WINDOW_S = 30   # seconds — connections within this window are "co-timed"
_HOMOGENEITY_CV_MAX = 0.15   # coefficient of variation below this → flows are homogeneous
_HUB_SCORE_THRESHOLD = 0.6   # emit alert above this
_MAX_HUBS_PER_SCAN   = 100   # cap on alerts per scan to prevent storms


# ---------------------------------------------------------------------------
# Internal data structures
# ---------------------------------------------------------------------------

class _SpokeRecord:
    """One internal host's connection history to a specific external IP."""
    __slots__ = ("timestamps", "bytes_list", "packets_list")

    def __init__(self):
        self.timestamps:   list[float] = []
        self.bytes_list:   list[int]   = []
        self.packets_list: list[int]   = []


class _HubRecord:
    """Aggregated data for one external IP (potential hub)."""
    __slots__ = ("spokes", "updated_at")

    def __init__(self):
        self.spokes:     dict[str, _SpokeRecord] = {}  # src_ip → SpokeRecord
        self.updated_at: float = 0.0


# ---------------------------------------------------------------------------
# Graph analyzer
# ---------------------------------------------------------------------------

class GraphAnalyzer:
    """
    Maintains an in-memory bipartite graph and scores external IPs as C2 hubs.

    Memory usage: O(external_ips × internal_ips × connections_per_pair).
    For most enterprise networks this stays comfortably under 100 MB for a
    24-hour window.  If memory is a concern, reduce _WINDOW_HOURS.
    """

    def __init__(
        self,
        window_hours:       float = _WINDOW_HOURS,
        min_spoke_count:    int   = _MIN_SPOKE_COUNT,
        correlation_window: float = _CORRELATION_WINDOW_S,
        homogeneity_cv_max: float = _HOMOGENEITY_CV_MAX,
        hub_score_threshold: float = _HUB_SCORE_THRESHOLD,
    ) -> None:
        self._window_s           = window_hours * 3600
        self._min_spoke_count    = min_spoke_count
        self._correlation_window = correlation_window
        self._homogeneity_cv_max = homogeneity_cv_max
        self._threshold          = hub_score_threshold
        self._graph: dict[str, _HubRecord] = {}   # dst_ip → HubRecord
        self._lock = threading.Lock()

    # ------------------------------------------------------------------
    # Ingest
    # ------------------------------------------------------------------

    def ingest(self, flow_event) -> None:
        """
        Record a flow event.  Accepts either a FlowEvent dataclass or a
        legacy features dict.
        """
        if hasattr(flow_event, "src_ip"):
            src_ip    = str(flow_event.src_ip or "")
            dst_ip    = str(flow_event.dst_ip or "")
            bytes_s   = int(flow_event.bytes_sent or 0)
            packets   = int(flow_event.packets or 0)
            ts        = float(flow_event.end_ts or flow_event.start_ts or time.time())
        else:
            meta    = flow_event.get("metadata", {})
            src_ip  = str(meta.get("peer_a_ip") or flow_event.get("src_ip", ""))
            dst_ip  = str(meta.get("peer_b_ip") or flow_event.get("dst_ip", ""))
            bytes_s = int(meta.get("bytes", 0))
            packets = int(meta.get("packets", 0))
            ts      = float(flow_event.get("timestamp") or time.time())

        if not src_ip or not dst_ip:
            return
        # Only track external destinations: skip RFC1918 / link-local
        if _is_private(dst_ip):
            return

        with self._lock:
            rec = self._graph.setdefault(dst_ip, _HubRecord())
            spoke = rec.spokes.setdefault(src_ip, _SpokeRecord())
            spoke.timestamps.append(ts)
            spoke.bytes_list.append(bytes_s)
            spoke.packets_list.append(packets)
            rec.updated_at = ts

    # ------------------------------------------------------------------
    # Scan
    # ------------------------------------------------------------------

    def scan(self) -> Iterator[dict]:
        """
        Score all external IPs with sufficient fan-in and yield alert dicts
        for those above the threshold.
        """
        now     = time.time()
        cutoff  = now - self._window_s
        scored  = 0

        with self._lock:
            candidates = list(self._graph.items())

        for dst_ip, rec in candidates:
            if scored >= _MAX_HUBS_PER_SCAN:
                break

            # Prune stale spoke data
            active_spokes = self._active_spokes(rec, cutoff)
            if len(active_spokes) < self._min_spoke_count:
                continue

            score, reasons = self._score_hub(dst_ip, active_spokes)
            if score >= self._threshold:
                scored += 1
                yield {
                    "flow":       f"graph:{dst_ip}",
                    "layer":      "graph",
                    "confidence": round(score, 3),
                    "metadata": {
                        "dst_ip":    dst_ip,
                        "fan_in":    len(active_spokes),
                        "spokes":    list(active_spokes.keys())[:20],
                        "reasons":   reasons,
                    },
                    "features":   {},
                    "timestamp":  now,
                    "reason":     f"Hub+spoke C2 topology: {'; '.join(reasons)}",
                }

        # Background cleanup
        self._prune(cutoff)

    def score_destination(self, dst_ip: str) -> tuple[float, list[str]]:
        """On-demand score for a single destination IP."""
        cutoff = time.time() - self._window_s
        with self._lock:
            rec = self._graph.get(dst_ip)
        if rec is None:
            return 0.0, []
        active = self._active_spokes(rec, cutoff)
        if len(active) < self._min_spoke_count:
            return 0.0, [f"too few spokes ({len(active)} < {self._min_spoke_count})"]
        return self._score_hub(dst_ip, active)

    # ------------------------------------------------------------------
    # Scoring internals
    # ------------------------------------------------------------------

    def _active_spokes(
        self, rec: _HubRecord, cutoff: float
    ) -> dict[str, _SpokeRecord]:
        active = {}
        for src_ip, spoke in rec.spokes.items():
            recent_ts   = [t for t in spoke.timestamps   if t >= cutoff]
            recent_bytes = [b for b, t in zip(spoke.bytes_list, spoke.timestamps) if t >= cutoff]
            recent_pkts  = [p for p, t in zip(spoke.packets_list, spoke.timestamps) if t >= cutoff]
            if recent_ts:
                new_spoke = _SpokeRecord()
                new_spoke.timestamps   = recent_ts
                new_spoke.bytes_list   = recent_bytes
                new_spoke.packets_list = recent_pkts
                active[src_ip] = new_spoke
        return active

    def _score_hub(
        self, dst_ip: str, spokes: dict[str, _SpokeRecord]
    ) -> tuple[float, list[str]]:
        reasons: list[str] = []
        sub_scores: list[float] = []

        # --- Signal 1: fan-in score ---
        # More spokes → higher score up to a ceiling (too many = shared CDN)
        fan_in = len(spokes)
        if fan_in >= 50:
            fan_score = 0.1   # likely a shared service, not C2
        elif fan_in >= 10:
            fan_score = 0.6
        else:
            fan_score = 0.9   # few spokes, high suspicion
        sub_scores.append(fan_score)
        reasons.append(f"fan_in={fan_in}")

        # --- Signal 2: timing correlation ---
        all_ts = []
        for spoke in spokes.values():
            all_ts.extend(spoke.timestamps)
        all_ts.sort()
        correlated_pairs = 0
        total_pairs = 0
        # Check all pairs of spokes for time-coincident connections
        spoke_list = list(spokes.values())
        for i in range(len(spoke_list)):
            for j in range(i + 1, len(spoke_list)):
                total_pairs += 1
                if _any_within(spoke_list[i].timestamps,
                               spoke_list[j].timestamps,
                               self._correlation_window):
                    correlated_pairs += 1
        if total_pairs > 0:
            corr_ratio = correlated_pairs / total_pairs
            corr_score = min(1.0, corr_ratio * 2)
            sub_scores.append(corr_score)
            if corr_ratio > 0.3:
                reasons.append(f"timing_correlation={corr_ratio:.2f}")
        else:
            sub_scores.append(0.0)

        # --- Signal 3: behavioral homogeneity ---
        all_bytes   = []
        all_packets = []
        for spoke in spokes.values():
            all_bytes.extend(spoke.bytes_list)
            all_packets.extend(spoke.packets_list)

        bytes_cv   = _cv(all_bytes)
        packets_cv = _cv(all_packets)
        is_homogeneous = (
            bytes_cv   < self._homogeneity_cv_max and
            packets_cv < self._homogeneity_cv_max and
            len(all_bytes) >= 4
        )
        if is_homogeneous:
            sub_scores.append(0.9)
            reasons.append(f"homogeneous_flows(bytes_cv={bytes_cv:.3f})")
        else:
            sub_scores.append(0.2)

        # Final score: weighted average, heavily weighted on homogeneity
        weights = [0.2, 0.35, 0.45]
        score = sum(s * w for s, w in zip(sub_scores, weights))
        return min(1.0, score), reasons

    # ------------------------------------------------------------------
    # Maintenance
    # ------------------------------------------------------------------

    def _prune(self, cutoff: float) -> None:
        with self._lock:
            stale = [ip for ip, rec in self._graph.items() if rec.updated_at < cutoff]
            for ip in stale:
                del self._graph[ip]

    def graph_summary(self) -> dict:
        """Return a summary suitable for the /health endpoint or debug logging."""
        with self._lock:
            return {
                "tracked_external_ips": len(self._graph),
                "total_edges": sum(len(r.spokes) for r in self._graph.values()),
            }


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _is_private(ip: str) -> bool:
    try:
        import ipaddress
        addr = ipaddress.ip_address(ip)
        return addr.is_private or addr.is_loopback or addr.is_link_local
    except Exception:
        return False


def _cv(values: list) -> float:
    if len(values) < 2:
        return 0.0
    mean = sum(values) / len(values)
    if mean == 0:
        return 0.0
    variance = sum((v - mean) ** 2 for v in values) / len(values)
    return math.sqrt(variance) / mean


def _any_within(ts_a: list[float], ts_b: list[float], window: float) -> bool:
    """Return True if any pair of timestamps (one from each list) is within window."""
    i, j = 0, 0
    a = sorted(ts_a)
    b = sorted(ts_b)
    while i < len(a) and j < len(b):
        diff = abs(a[i] - b[j])
        if diff <= window:
            return True
        if a[i] < b[j]:
            i += 1
        else:
            j += 1
    return False
