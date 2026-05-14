"""
Layer 5 — Lateral movement / internal C2 relay detector.

Detects covert channels where malware uses an internal host as a C2 relay
(compromised workstation acting as proxy) — invisible to egress-focused NDR.

Detection model
---------------
Normal enterprise traffic follows strict role patterns:
  workstation → DC (LDAP/88/389/464), fileserver (SMB/445), web (80/443),
  mail (25/143/993), appservers (8080), monitoring (5000/5666/161)

Workstation-to-workstation direct connections are RARE in healthy networks.
When they do occur for C2 relay they show:
  1. New peer pair — src and dst both internal, pair never seen in baseline
  2. Regular timing — low CV between consecutive connections (beacon pattern)
  3. Non-standard port — not a known enterprise service port on the dst
  4. Consistent byte sizes — fixed command/response payloads

Algorithm
---------
- Maintain a rolling per-pair (src_ip, dst_ip, dst_port) session buffer
- On each internal→internal flow: record timestamp + bytes
- Every _SCAN_INTERVAL seconds: evaluate all pairs with ≥ _MIN_SESSIONS sessions
- Score = weighted sum of signals; alert when score ≥ _ALERT_THRESHOLD
- Known-good pairs from baseline file are skipped entirely

Known-good ports on any internal destination (server role ports)
----------------------------------------------------------------
These suppress the "non-standard port" signal — seeing SMB/445 to an internal
host is normal even if the pair is new.
"""

from __future__ import annotations

import ipaddress
import json
import math
import threading
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Optional


# ── Tuning constants ──────────────────────────────────────────────────────────

_MIN_SESSIONS    = 4       # minimum sessions before evaluating a pair
_SCAN_INTERVAL   = 120.0   # re-evaluate every 2 minutes
_ALERT_THRESHOLD = 0.60    # score to emit alert
_WINDOW_SECONDS  = 3600.0  # rolling 1-hour window per pair
_COOLDOWN        = 600.0   # minimum seconds between alerts for same pair

# Ports that are normal for any internal destination — suppress non-std-port signal
_KNOWN_PORTS: set[int] = {
    22, 25, 53, 80, 88, 110, 123, 143, 161, 389, 443, 445, 464,
    514, 587, 636, 993, 995, 1433, 1521, 2049, 3306, 3389,
    5000, 5432, 5666, 8080, 8443, 8888,
}

# src→dst pairs that are always expected (workstation → known server roles)
# Format: (dst_port,) — if the dst port is in this set, the pair is expected
_SERVER_ROLE_PORTS: set[int] = {
    22, 25, 53, 80, 88, 110, 123, 143, 161, 389, 443, 445, 464,
    514, 587, 636, 993, 995, 3389, 5000, 5666, 8080,
}


class _PairState:
    """Rolling session buffer and alert cooldown for one (src, dst, port) triple."""
    __slots__ = ("timestamps", "bytes_list", "last_alerted")

    def __init__(self) -> None:
        self.timestamps: deque[float] = deque()
        self.bytes_list: deque[int]   = deque()
        self.last_alerted: float      = 0.0

    def add(self, ts: float, nbytes: int, window: float) -> None:
        cutoff = ts - window
        self.timestamps.append(ts)
        self.bytes_list.append(nbytes)
        while self.timestamps and self.timestamps[0] < cutoff:
            self.timestamps.popleft()
            self.bytes_list.popleft()

    def n(self) -> int:
        return len(self.timestamps)


class LateralMovementDetector:
    """
    Detects internal→internal C2 relay beacons.

    Parameters
    ----------
    monitored_subnets : list[str]
        CIDR strings for the enterprise networks (e.g. ["172.22.0.0/24"]).
        Only flows where BOTH src AND dst fall inside these subnets are evaluated.
    baseline_path : str | None
        JSON file with ``{"pairs": [["src","dst",port], ...]}`` of known-good
        internal connections.  Optional — without it all new pairs are candidates.
    cv_threshold : float
        IAT coefficient of variation below which timing is "regular" (default 0.15).
    """

    def __init__(
        self,
        monitored_subnets: list[str],
        baseline_path: str | None = None,
        cv_threshold: float = 0.15,
    ) -> None:
        self._nets: list[ipaddress.IPv4Network] = []
        for s in monitored_subnets:
            try:
                self._nets.append(ipaddress.ip_network(s, strict=False))
            except (ValueError, TypeError):
                pass

        self._cv_threshold = cv_threshold
        self._pairs: dict[tuple, _PairState] = defaultdict(_PairState)
        self._baseline_pairs: set[tuple] = set()
        self._lock = threading.Lock()
        self._last_scan = 0.0

        if baseline_path:
            self._load_baseline(baseline_path)

    # ── Factory ───────────────────────────────────────────────────────────────

    @classmethod
    def from_config(
        cls,
        monitored_subnets: list[str],
        baseline_path: str | None = None,
    ) -> "LateralMovementDetector":
        return cls(monitored_subnets=monitored_subnets, baseline_path=baseline_path)

    # ── Baseline ──────────────────────────────────────────────────────────────

    def _load_baseline(self, path: str) -> None:
        try:
            data = json.loads(Path(path).read_text())
            for entry in data.get("pairs", []):
                if len(entry) >= 3:
                    self._baseline_pairs.add((str(entry[0]), str(entry[1]), int(entry[2])))
        except Exception:
            pass

    def _is_internal(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
            return any(addr in net for net in self._nets)
        except ValueError:
            return False

    # ── Online update ─────────────────────────────────────────────────────────

    def update(self, src_ip: str, dst_ip: str, dst_port: int,
               timestamp: float, bytes_sent: int) -> None:
        """Record one internal→internal session. Thread-safe."""
        if not self._is_internal(src_ip) or not self._is_internal(dst_ip):
            return
        if src_ip == dst_ip:
            return

        key = (src_ip, dst_ip, dst_port)
        with self._lock:
            self._pairs[key].add(timestamp, bytes_sent, _WINDOW_SECONDS)

        now = time.time()
        if now - self._last_scan >= _SCAN_INTERVAL:
            self._last_scan = now
            return  # caller should call scan() on its own tick

    # ── Scoring ───────────────────────────────────────────────────────────────

    def _score_pair(
        self, src: str, dst: str, port: int, state: _PairState, now: float
    ) -> dict:
        n = state.n()
        if n < _MIN_SESSIONS:
            return {"score": 0.0}

        timestamps = sorted(state.timestamps)
        gaps = [timestamps[i+1] - timestamps[i] for i in range(len(timestamps)-1)]
        if not gaps:
            return {"score": 0.0}

        mean_gap = sum(gaps) / len(gaps)
        if mean_gap <= 0:
            return {"score": 0.0}
        std_gap  = math.sqrt(sum((g - mean_gap)**2 for g in gaps) / len(gaps))
        cv       = std_gap / mean_gap

        bytes_list = list(state.bytes_list)
        mean_bytes = sum(bytes_list) / len(bytes_list) if bytes_list else 0
        bytes_cv   = (
            math.sqrt(sum((b - mean_bytes)**2 for b in bytes_list) / len(bytes_list)) / mean_bytes
            if mean_bytes > 0 else 0.0
        )

        is_regular   = cv < self._cv_threshold
        is_new_pair  = (src, dst, port) not in self._baseline_pairs
        is_odd_port  = port not in _KNOWN_PORTS
        is_server_port = port in _SERVER_ROLE_PORTS
        is_consistent = bytes_cv < 0.3 and n >= 4

        # Suppress pairs where dst port is a known server role — always legitimate.
        # Real lateral movement relay uses non-standard ports; LDAP/SMB/SSH to
        # a DC or fileserver is never a C2 relay signal regardless of regularity.
        if is_server_port:
            return {"score": 0.0}

        score   = 0.0
        reasons = []

        if is_regular:
            score += 0.45
            reasons.append(f"regular w→w timing (cv={cv:.3f}, gap={mean_gap:.0f}s)")
        if is_new_pair and score > 0:
            score += 0.25
            reasons.append("new workstation pair")
        if is_odd_port:
            score += 0.20
            reasons.append(f"non-standard port {port}")
        if is_consistent and mean_bytes < 8192:
            score += 0.15
            reasons.append(f"consistent small payloads ({mean_bytes:.0f}B, cv={bytes_cv:.2f})")

        return {
            "score":    round(min(score, 1.0), 3),
            "reason":   "; ".join(reasons) if reasons else "benign",
            "cv":       round(cv, 4),
            "mean_gap": round(mean_gap, 1),
            "sessions": n,
        }

    # ── Scan ──────────────────────────────────────────────────────────────────

    def scan(self, now: Optional[float] = None) -> list[dict]:
        """Evaluate all tracked pairs and return alert dicts for suspicious ones."""
        if now is None:
            now = time.time()

        alerts = []
        with self._lock:
            pairs_snapshot = list(self._pairs.items())

        for (src, dst, port), state in pairs_snapshot:
            if state.n() < _MIN_SESSIONS:
                continue
            if (src, dst, port) in self._baseline_pairs:
                continue

            result = self._score_pair(src, dst, port, state, now)
            if result["score"] < _ALERT_THRESHOLD:
                continue
            if now - state.last_alerted < _COOLDOWN:
                continue

            state.last_alerted = now
            alerts.append({
                "flow_id":    f"{src}:{port}->{dst}:{port}/lateral",
                "src_ip":     src,
                "dst_ip":     dst,
                "dst_port":   port,
                "layer":      5,
                "confidence": result["score"],
                "reason":     result["reason"],
                "features":   {
                    "cv":       result.get("cv", 0),
                    "mean_gap": result.get("mean_gap", 0),
                    "sessions": result.get("sessions", 0),
                    "src_ip":   src,
                    "dst_ip":   dst,
                    "port":     port,
                },
                "metadata": {
                    "peer_a_ip":   src,
                    "peer_b_ip":   dst,
                    "service_port": port,
                    "detector":    "lateral_movement",
                    "reason":      result["reason"],
                    "l2_model":    "",
                },
            })

        return alerts
