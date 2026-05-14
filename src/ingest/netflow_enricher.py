"""
NetFlow feature enricher — computes packet-equivalent IAT/entropy features
from sliding windows of flow records.

The NN classifier expects features computed over a sliding window of 50 packets
(as the C collector does). With NetFlow, each record is a completed flow, not a
packet. This enricher maintains a per-(src_ip, dst_ip, dst_port) sliding window
of recent flow records and computes equivalent features so L2 and L3 see
meaningful data instead of all-zeros.

Feature mapping:
  iat_mean          — mean interval between consecutive flows to the same dst
  iat_var           — variance of those intervals
  cv                — iat_std / iat_mean (coefficient of variation)
  payload_entropy   — estimated from bytes/packets ratio (Shannon proxy)
  payload_var       — variance of per-flow bytes/packet ratios
  second_order_var  — variance of differences between consecutive IATs
  dir_ratio         — bytes_sent / (bytes_sent + bytes_recv) per window
  burst_coeff       — fraction of IATs below the median (burst detection)
  destination_entropy — Shannon entropy of dst_ip distribution per src
  new_destination_ratio — fraction of dsts seen only once in window
  per_dst_cv        — mean CV of IAT across all destinations for this src

Usage (stdin pipeline):
    python -m src.ingest.netflow_receiver --port 2055 --transport legacy | \\
    python -m src.ingest.netflow_enricher | \\
    python -m src.engine.pipeline --transport stdin ...
"""

from __future__ import annotations

import json
import math
import os
import signal
import sys
from collections import defaultdict, deque
from typing import Deque

_WINDOW = 20          # flow records to keep per (src, dst, port) key
_SRC_WINDOW = 100     # flow records to keep per src_ip (for entropy calc)
_MIN_OBS = 3          # minimum observations before computing IAT stats


def _entropy(counts: list[int]) -> float:
    total = sum(counts)
    if total == 0:
        return 0.0
    return -sum((c / total) * math.log2(c / total) for c in counts if c > 0)


def _bytes_per_pkt_entropy(bpp: float) -> float:
    """Payload size proxy using log-scale normalization.

    NetFlow octets/packets can range from ~40 (pure ACK) to tens of thousands
    (large segmented flows or jumbo frames). A linear MTU-capped normalization
    saturates at 1500 and returns 0 for most data flows. Log-scale maps the
    meaningful range [40, 65535] smoothly to [0, 1].
    """
    if bpp <= 0:
        return 0.0
    # log2(40)≈5.32, log2(65535)≈15.99 → normalize to [0,1]
    norm = min(max((math.log2(bpp) - math.log2(40)) / (math.log2(65535) - math.log2(40)), 0.0), 1.0)
    if norm <= 0 or norm >= 1:
        return 0.0
    return -norm * math.log2(norm) - (1 - norm) * math.log2(1 - norm)


class _FlowRecord:
    __slots__ = ("ts", "bytes_sent", "bytes_recv", "packets")

    def __init__(self, ts: float, bytes_sent: int, bytes_recv: int, packets: int):
        self.ts = ts
        self.bytes_sent = bytes_sent
        self.bytes_recv = bytes_recv
        self.packets = max(packets, 1)


class NetFlowFeatureEnricher:
    """
    Maintains per-flow-key sliding windows and enriches each FlowEvent legacy
    dict with computed IAT / entropy features before it reaches the pipeline.
    """

    def __init__(self, window: int = _WINDOW, src_window: int = _SRC_WINDOW) -> None:
        self._win = window
        self._src_win = src_window
        # (src_ip, dst_ip, dst_port) → deque of _FlowRecord
        self._flow_windows: dict[tuple, Deque[_FlowRecord]] = defaultdict(
            lambda: deque(maxlen=self._win)
        )
        # src_ip → deque of (ts, dst_ip)
        self._src_windows: dict[str, Deque[tuple]] = defaultdict(
            lambda: deque(maxlen=self._src_win)
        )

    def save_state(self, path: str) -> None:
        """Persist sliding windows to disk so they survive restarts."""
        state: dict = {"flow_windows": {}, "src_windows": {}}
        for key, win in self._flow_windows.items():
            k = f"{key[0]}|{key[1]}|{key[2]}"
            state["flow_windows"][k] = [
                [r.ts, r.bytes_sent, r.bytes_recv, r.packets] for r in win
            ]
        for src, win in self._src_windows.items():
            state["src_windows"][src] = [[ts, d_ip] for ts, d_ip in win]
        tmp = path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(state, f)
        os.replace(tmp, path)

    def load_state(self, path: str) -> None:
        """Restore sliding windows from a previous save."""
        try:
            with open(path) as f:
                state = json.load(f)
        except (FileNotFoundError, json.JSONDecodeError):
            return
        for k, records in state.get("flow_windows", {}).items():
            parts = k.rsplit("|", 2)
            if len(parts) != 3:
                continue
            key = (parts[0], parts[1], int(parts[2]))
            win: Deque[_FlowRecord] = deque(maxlen=self._win)
            for r in records:
                win.append(_FlowRecord(float(r[0]), int(r[1]), int(r[2]), int(r[3])))
            self._flow_windows[key] = win
        for src, entries in state.get("src_windows", {}).items():
            win2: Deque[tuple] = deque(maxlen=self._src_win)
            for e in entries:
                win2.append((float(e[0]), str(e[1])))
            self._src_windows[src] = win2

    def enrich(self, d: dict) -> dict:
        """Enrich a FlowEvent legacy dict in-place. Returns the same dict."""
        meta = d.get("metadata") or {}
        if isinstance(meta, str):
            try:
                meta = json.loads(meta)
            except Exception:
                meta = {}

        src_ip   = meta.get("peer_a_ip") or meta.get("src_ip") or ""
        dst_ip   = meta.get("peer_b_ip") or meta.get("dst_ip") or ""
        dst_port = int(meta.get("service_port") or meta.get("dst_port") or 0)
        ts       = float(d.get("timestamp") or 0.0)
        if ts == 0.0:
            import time
            ts = time.time()

        bytes_sent = int(d.get("bytes_sent") or 0)
        bytes_recv = int(d.get("bytes_recv") or 0)
        packets    = int(d.get("packets") or 1)

        # --- Per-flow-key window ---
        key = (src_ip, dst_ip, dst_port)
        win = self._flow_windows[key]
        rec = _FlowRecord(ts, bytes_sent, bytes_recv, packets)
        win.append(rec)

        # --- Per-src window (for destination entropy) ---
        src_win = self._src_windows[src_ip]
        src_win.append((ts, dst_ip))

        # Compute IAT features from flow-key window
        iat_mean = iat_var = cv = 0.0
        second_order_var = 0.0
        burst_coeff = 0.0
        payload_entropy = payload_var = 0.0
        dir_ratio = 0.5

        if len(win) >= _MIN_OBS:
            timestamps = [r.ts for r in win]
            iats = [timestamps[i + 1] - timestamps[i] for i in range(len(timestamps) - 1)]

            n = len(iats)
            iat_mean = sum(iats) / n
            iat_var  = sum((x - iat_mean) ** 2 for x in iats) / n
            cv       = (iat_var ** 0.5) / iat_mean if iat_mean > 0 else 0.0

            if n >= 2:
                diffs = [iats[i + 1] - iats[i] for i in range(len(iats) - 1)]
                dmean = sum(diffs) / len(diffs)
                second_order_var = sum((x - dmean) ** 2 for x in diffs) / len(diffs)

            median_iat = sorted(iats)[n // 2]
            burst_coeff = sum(1 for x in iats if x < median_iat) / n

            bpps = [r.bytes_sent / r.packets for r in win]
            bpp_mean = sum(bpps) / len(bpps)
            payload_entropy = _bytes_per_pkt_entropy(bpp_mean)
            payload_var = sum((x - bpp_mean) ** 2 for x in bpps) / len(bpps)

            total_sent = sum(r.bytes_sent for r in win)
            total_recv = sum(r.bytes_recv for r in win)
            total_bytes = total_sent + total_recv
            # Keep 0.5 when capture is unidirectional (bytes_recv always 0 in NetFlow)
            dir_ratio = total_sent / total_bytes if total_bytes > 0 and total_recv > 0 else 0.5

        # Compute destination entropy and new_destination_ratio from src window
        destination_entropy = 0.0
        new_destination_ratio = 0.0
        per_dst_cv = 0.0

        if src_win:
            dst_counts: dict[str, int] = defaultdict(int)
            for _, d_ip in src_win:
                dst_counts[d_ip] += 1
            destination_entropy = _entropy(list(dst_counts.values()))
            new_destination_ratio = sum(1 for c in dst_counts.values() if c == 1) / len(dst_counts)

            # per_dst_cv: mean CV of IAT per destination
            dst_ts: dict[str, list[float]] = defaultdict(list)
            for t, d_ip in src_win:
                dst_ts[d_ip].append(t)
            cvs = []
            for d_ip, times in dst_ts.items():
                if len(times) >= 3:
                    iats_d = [times[i + 1] - times[i] for i in range(len(times) - 1)]
                    m = sum(iats_d) / len(iats_d)
                    if m > 0:
                        s = (sum((x - m) ** 2 for x in iats_d) / len(iats_d)) ** 0.5
                        cvs.append(s / m)
            per_dst_cv = sum(cvs) / len(cvs) if cvs else 0.0

        # Write enriched features back into the dict
        d["iat_mean"]             = round(iat_mean, 6)
        d["iat_var"]              = round(iat_var, 6)
        d["cv"]                   = round(cv, 6)
        d["payload_entropy"]      = round(payload_entropy, 6)
        d["payload_var"]          = round(payload_var, 6)
        d["second_order_var"]     = round(second_order_var, 6)
        d["dir_ratio"]            = round(dir_ratio, 6)
        d["burst_coeff"]          = round(burst_coeff, 6)
        d["destination_entropy"]  = round(destination_entropy, 6)
        d["new_destination_ratio"]= round(new_destination_ratio, 6)
        d["per_dst_cv"]           = round(per_dst_cv, 6)
        # Signal to downstream layers whether IAT features are meaningful.
        # False during the warmup period (< _MIN_OBS records) — L2/L3 should
        # not fire on zero-feature vectors or they output the NN's bias value.
        d["enricher_ready"]       = len(win) >= _MIN_OBS

        return d


def main() -> None:
    state_path = os.environ.get("ENRICHER_STATE", "/data/enricher_state.json")
    enricher = NetFlowFeatureEnricher()
    enricher.load_state(state_path)

    def _shutdown(sig, frame):
        enricher.save_state(state_path)
        sys.exit(0)

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)

    _save_interval = int(os.environ.get("ENRICHER_SAVE_INTERVAL", "100"))
    _processed = 0
    try:
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            try:
                d = json.loads(line)
            except json.JSONDecodeError:
                continue
            # Pass through non-flow lines (warnings, info) unchanged
            if "flow_id" not in d and "flow" not in d:
                print(line, flush=True)
                continue
            enricher.enrich(d)
            print(json.dumps(d), flush=True)
            _processed += 1
            if _processed % _save_interval == 0:
                enricher.save_state(state_path)
    finally:
        enricher.save_state(state_path)


if __name__ == "__main__":
    main()
