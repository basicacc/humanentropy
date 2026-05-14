"""
Layer 4 — Long-term sparse C2 tracker.

Detects low-and-slow C2 by tracking per-destination session patterns over
hours/days. Operates on session events (connection summaries), not per-packet
windows. A session event records: which destination was contacted, when, and
how many bytes were transferred.

This layer catches attackers who send 1 command every few hours — too few
packets for Layers 1-3 to fire (they need 5-10+ events per window).

Architecture:
    - session_events table in SQLite (same DB as dashboard)
    - LongTermTracker.record_session() called by pipeline on every flow event
    - LongTermTracker.scan() runs on a 10-minute tick via background thread
    - Flags destinations with: consistent inter-session gaps (low CV),
      not in baseline, low connection count, small byte transfers

Usage from pipeline:
    tracker = LongTermTracker(db_path, baseline_path)
    tracker.record_session(dst_ip, timestamp, bytes_sent)

    # On periodic tick:
    alerts = tracker.scan()
"""

from __future__ import annotations

import ipaddress
import json
import sqlite3
import time
from pathlib import Path

import numpy as np


# ---------------------------------------------------------------------------
# Per-destination time-series anomaly detector (Phase 3.4)
# Replaces LSTM: detects deviations from the learned inter-session period
# using autocorrelation to find the dominant period, then z-scores the
# residuals.  No external dependencies — pure numpy.
# ---------------------------------------------------------------------------

class _PeriodicityDetector:
    """Per-destination time-series anomaly detector (Phase 3.4, replaces LSTM).

    Models inter-session gaps as Gaussian(μ, σ) and returns a z-score-based
    anomaly score for each new observation.  A regular C2 beacon has low σ
    (consistent gaps) — a NEW gap that doesn't fit the learned distribution is
    flagged as anomalous, regardless of whether it's too fast or too slow.
    """

    _MIN_OBS = 6

    def __init__(self, max_obs: int = 200) -> None:
        self._gaps: list[float] = []
        self._max_obs = max_obs
        self._mean: float = 0.0
        self._std: float  = 0.0
        self._period: float | None = None  # exposed for feature logging

    def update(self, timestamps: list[float]) -> None:
        if len(timestamps) < 2:
            return
        ts = sorted(timestamps)
        gaps = [ts[i + 1] - ts[i] for i in range(len(ts) - 1)]
        self._gaps = gaps[-self._max_obs:]
        g = np.array(self._gaps, dtype=np.float64)
        self._mean   = float(g.mean())
        self._std    = float(g.std()) + 1e-6
        self._period = self._mean  # expose as "dominant period" for reporting

    def anomaly_score(self, new_gap: float) -> float:
        """Return score in [0, 1]: 0 = expected, 1 = highly anomalous."""
        if len(self._gaps) < self._MIN_OBS:
            return 0.0
        z = abs(new_gap - self._mean) / self._std
        # sigmoid: z=2→0.45, z=3→0.69, z=4→0.88, z=5→0.95
        return float(1.0 / (1.0 + np.exp(-0.8 * (z - 2.5))))

    @property
    def fitted(self) -> bool:
        return len(self._gaps) >= self._MIN_OBS


class LongTermTracker:
    """Track per-destination session patterns for sparse C2 detection."""

    # How many records to buffer before flushing to SQLite
    _WRITE_BUFFER_LIMIT = 200

    def __init__(
        self,
        db_path: str,
        baseline_path: str | None = None,
        min_sessions: int = 3,
        cv_threshold: float = 0.3,
        max_bytes_per_session: int = 10_000,
        lookback_hours: float = 168.0,  # 7 days — matches cleanup retention
        monitored_subnets: list | None = None,
        internal_warmup_hours: float = 0.0,
    ) -> None:
        self.db_path = db_path
        self.min_sessions = min_sessions
        self.cv_threshold = cv_threshold
        self.max_bytes_per_session = max_bytes_per_session
        self.lookback_hours = lookback_hours

        # Internal subnets — destinations inside these are never penalised for
        # "not in baseline" because the static baseline was built from a
        # different environment and never includes enterprise-internal IPs.
        self.internal_warmup_hours = internal_warmup_hours

        self._monitored_nets: list = []
        for net in (monitored_subnets or []):
            try:
                self._monitored_nets.append(ipaddress.ip_network(net, strict=False))
            except (ValueError, TypeError):
                pass

        self._baseline_ips: set[str] = set()
        if baseline_path:
            self._load_baseline(baseline_path)

        # Write buffer: accumulate inserts, flush in batch
        self._write_buffer: list[tuple] = []

        # Per-destination time-series anomaly detectors (Phase 3.4)
        self._ts_detectors: dict[str, _PeriodicityDetector] = {}

        self._init_db()

    def _is_internal(self, ip: str) -> bool:
        """True if ip falls within the configured internal (enterprise) subnets."""
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(addr in net for net in self._monitored_nets)

    def _load_baseline(self, path: str) -> None:
        try:
            with open(path) as f:
                data = json.load(f)
            self._baseline_ips = set(data.get("destination_ips", []))
        except (FileNotFoundError, json.JSONDecodeError):
            self._baseline_ips = set()

    def _init_db(self) -> None:
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.execute("""
                CREATE TABLE IF NOT EXISTS session_events (
                    id         INTEGER PRIMARY KEY AUTOINCREMENT,
                    dst_ip     TEXT    NOT NULL,
                    timestamp  REAL    NOT NULL,
                    bytes_sent INTEGER NOT NULL DEFAULT 0,
                    flow_id    TEXT,
                    dst_port   INTEGER NOT NULL DEFAULT 0
                )
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_session_dst
                ON session_events(dst_ip, timestamp)
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_session_dst_port
                ON session_events(dst_ip, dst_port, timestamp)
            """)
            # Dedicated timestamp index for fast cleanup DELETEs
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_session_ts
                ON session_events(timestamp)
            """)
            conn.commit()

    def _get_conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _flush_buffer(self) -> None:
        """Write all buffered session records to SQLite in one transaction."""
        if not self._write_buffer:
            return
        with self._get_conn() as conn:
            conn.executemany(
                "INSERT INTO session_events (dst_ip, timestamp, bytes_sent, flow_id, dst_port) "
                "VALUES (?, ?, ?, ?, ?)",
                self._write_buffer,
            )
            conn.commit()
        self._write_buffer.clear()

    def record_session(
        self,
        dst_ip: str,
        timestamp: float,
        bytes_sent: int = 0,
        flow_id: str | None = None,
        dst_port: int = 0,
    ) -> None:
        """Buffer a session event; flushes to SQLite when buffer is full."""
        self._write_buffer.append((dst_ip, timestamp, bytes_sent, flow_id, dst_port))
        if len(self._write_buffer) >= self._WRITE_BUFFER_LIMIT:
            self._flush_buffer()

    def _get_ts_detector(self, key: str) -> _PeriodicityDetector:
        if key not in self._ts_detectors:
            self._ts_detectors[key] = _PeriodicityDetector()
        return self._ts_detectors[key]

    def _score_rows(
        self,
        dst_ip: str,
        dst_port: int,
        timestamps: list[float],
        bytes_list: list[int],
        now: float,
    ) -> dict:
        """Compute score from pre-fetched session rows. Pure computation, no I/O."""
        n_sessions = len(timestamps)
        if n_sessions < self.min_sessions:
            return {"score": 0.0, "reason": "insufficient sessions", "features": {}}

        gaps = np.diff(sorted(timestamps))
        mean_gap = float(np.mean(gaps))
        cv_gaps = float(np.std(gaps) / mean_gap) if mean_gap > 0 else 0.0

        mean_bytes = float(np.mean(bytes_list))
        # sessions_per_day based on actual observed span, not fixed lookback window
        span_days = max((now - min(timestamps)) / 86400.0, 1 / 24.0)
        sessions_per_day = n_sessions / span_days
        destination_age_hours = (now - min(timestamps)) / 3600.0

        # Internal destinations never trigger is_new — the baseline contains
        # external C2 IPs only, so internal IPs are always absent from it by
        # design. Internal-to-internal anomalies are handled by L5 (lateral
        # movement detector).
        is_internal = self._is_internal(dst_ip)
        is_new = (
            dst_ip not in self._baseline_ips
            and not is_internal
        )

        is_regular = cv_gaps < self.cv_threshold

        # Only treat as "small transfers" when bytes are actually captured (>0).
        # NetFlow v5 from softflowd in containerised environments often reports
        # 0 bytes for all flows (no payload visibility).  Treating 0 as "small"
        # turns this into a near-universal signal that fires on every flow.
        is_small_transfers = 0 < mean_bytes < self.max_bytes_per_session

        bytes_cv = float(np.std(bytes_list) / mean_bytes) if mean_bytes > 0 else 0.0
        is_consistent_sizes = bytes_cv < 0.5 and n_sessions >= 3

        features = {
            "session_interval_cv": round(cv_gaps, 4),
            "destination_age_hours": round(destination_age_hours, 2),
            "destination_in_baseline": not is_new,
            "sessions_per_day": round(sessions_per_day, 2),
            "bytes_per_session": round(mean_bytes, 0),
            "n_sessions": n_sessions,
            "mean_gap_seconds": round(mean_gap, 1),
            "bytes_cv": round(bytes_cv, 4),
            "total_bytes": int(sum(bytes_list)),
            "dst_port": dst_port,
        }

        # Time-series periodicity anomaly (Phase 3.4 — replaces LSTM)
        ts_key = f"{dst_ip}:{dst_port}"
        detector = self._get_ts_detector(ts_key)
        detector.update(timestamps)
        ts_anomaly_score = 0.0
        if detector.fitted and len(gaps) >= 2:
            last_gap = float(gaps[-1])
            ts_anomaly_score = detector.anomaly_score(last_gap)
            features["ts_anomaly_score"] = round(ts_anomaly_score, 4)
            features["ts_period_seconds"] = round(detector._period or 0, 1)

        score = 0.0
        reasons = []

        if is_regular:
            score += 0.4
            reasons.append(f"regular timing (cv={cv_gaps:.3f})")
        if is_new:
            # Only add new-destination signal when there's already another signal —
            # "new + regular" alone floods on legitimate background tasks at startup.
            if score > 0:
                score += 0.3
                reasons.append("destination not in baseline")
        if is_small_transfers:
            score += 0.2
            reasons.append(f"small transfers ({mean_bytes:.0f} B/session)")
        elif mean_bytes > 50_000 and is_consistent_sizes:
            score += 0.25
            reasons.append(f"consistent large transfers ({mean_bytes:.0f} B/session, size_cv={bytes_cv:.2f})")
        if sessions_per_day < 20:
            score += 0.1
            reasons.append(f"low frequency ({sessions_per_day:.1f}/day)")

        # Periodicity anomaly boosts score — a highly periodic but novel destination
        # is a stronger C2 signal than one caught only by CV
        if ts_anomaly_score >= 0.7:
            boost = round((ts_anomaly_score - 0.5) * 0.4, 3)
            score += boost
            reasons.append(f"periodic pattern anomaly (ts_score={ts_anomaly_score:.3f})")

        return {
            "score": round(min(score, 1.0), 3),
            "reason": "; ".join(reasons) if reasons else "benign pattern",
            "features": features,
        }

    def score_destination(self, dst_ip: str, dst_port: int = 0, now: float | None = None) -> dict:
        """Score a single destination (ip:port) for suspicious C2 patterns."""
        if now is None:
            now = time.time()
        cutoff = now - self.lookback_hours * 3600
        with self._get_conn() as conn:
            if dst_port:
                rows = conn.execute(
                    "SELECT timestamp, bytes_sent FROM session_events "
                    "WHERE dst_ip=? AND dst_port=? AND timestamp>=? ORDER BY timestamp",
                    (dst_ip, dst_port, cutoff),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT timestamp, bytes_sent FROM session_events "
                    "WHERE dst_ip=? AND timestamp>=? ORDER BY timestamp",
                    (dst_ip, cutoff),
                ).fetchall()
        timestamps = [float(r["timestamp"]) for r in rows]
        bytes_list = [int(r["bytes_sent"]) for r in rows]
        return self._score_rows(dst_ip, dst_port, timestamps, bytes_list, now)

    def scan(self, now: float | None = None) -> list[dict]:
        """Scan all active destinations in one SQL query and return alerts.

        Uses a single GROUP BY query instead of N separate queries per
        destination — O(1) round-trips instead of O(destinations).
        """
        if now is None:
            now = time.time()

        # Flush any buffered writes before scanning so we see fresh data
        self._flush_buffer()

        cutoff = now - self.lookback_hours * 3600

        with self._get_conn() as conn:
            rows = conn.execute(
                """
                SELECT dst_ip, dst_port,
                       COUNT(*) AS n_sessions,
                       AVG(bytes_sent) AS mean_bytes,
                       GROUP_CONCAT(timestamp) AS ts_csv,
                       GROUP_CONCAT(bytes_sent) AS bytes_csv
                FROM session_events
                WHERE timestamp >= ?
                GROUP BY dst_ip, dst_port
                HAVING COUNT(*) >= ?
                """,
                (cutoff, self.min_sessions),
            ).fetchall()

        alerts = []
        for row in rows:
            dst_ip = row["dst_ip"]
            dst_port = int(row["dst_port"])

            # Skip baseline IPs early to avoid wasting compute
            if dst_ip in self._baseline_ips:
                continue

            timestamps = sorted(float(t) for t in row["ts_csv"].split(","))
            bytes_list = [int(b) for b in row["bytes_csv"].split(",")]

            result = self._score_rows(dst_ip, dst_port, timestamps, bytes_list, now)
            if result["score"] >= 0.6:
                alerts.append({
                    "dst_ip": dst_ip,
                    "dst_port": dst_port,
                    "layer": 4,
                    "confidence": result["score"],
                    "reason": result["reason"],
                    "features": result["features"],
                    "timestamp": now,
                })

        return alerts

    def cleanup(self, max_age_hours: float = 168.0) -> int:
        """Remove session events older than max_age_hours. Returns rows deleted."""
        self._flush_buffer()
        cutoff = time.time() - max_age_hours * 3600
        with self._get_conn() as conn:
            cursor = conn.execute(
                "DELETE FROM session_events WHERE timestamp < ?", (cutoff,)
            )
            conn.commit()
            return cursor.rowcount
