"""
Layer 3 — Temporal regularity monitor.

Maintains a sliding 5-minute buffer of timing-regularity signals per
flow and flags flows using two complementary strategies.

Primary signal: ``cv`` (coefficient of variation of inter-arrival times).
  - High SHAP importance in the Layer 2 NN.
  - Covert beacons have very low cv (regular timing); benign traffic is noisy.
  - Benign cv is rarely < 0.15 for multiple consecutive windows.

Secondary signal: ``second_order_var`` (variance of IAT variance sub-windows).
  - Retained as a supplementary signal; lower importance than cv alone.

Tier 1 — Fast consecutive check
    A flow is flagged when the last N consecutive readings are ALL suspicious
    (cv < cv_threshold OR second_order_var < sov_threshold). Fires quickly.

Tier 2 — Slow ratio check
    Catches random-mode covert channels that deliberately vary timing.
    Even randomised beacons maintain structural regularity: a high fraction
    of windows are suspicious, versus benign which is rarely suspicious.
    Uses a bounded recent history (not the sliding buffer) so it accumulates
    evidence over long periods without unbounded memory growth.

Both tiers run independently on every flow — whichever fires first wins.
"""

from __future__ import annotations

from collections import defaultdict, deque
from typing import Deque, Dict, List, Tuple

# Buffer window in seconds
WINDOW_SECONDS = 300


class SecondOrderMonitor:
    """Stateful monitor that flags covert-channel timing regularity.

    Parameters
    ----------
    threshold:
        Tier 1 strict threshold. Values below this are suspicious.
    consecutive_required:
        Tier 1: number of consecutive below-threshold values to flag.
    tier2_threshold:
        Tier 2 relaxed threshold (default 0.05).
    tier2_ratio:
        Tier 2: fraction of accumulated windows that must be below tier2_threshold
        to flag (default 0.38). Calibrated so benign (15.7% below 0.05) stays
        well under threshold while doh_random (40.3%) and https_random (45.1%)
        exceed it after 20 windows.
    tier2_min_windows:
        Tier 2: minimum number of accumulated windows before evaluating the
        ratio (default 20). Prevents early false positives.
    """

    def __init__(
        self,
        threshold: float = 0.005,
        consecutive_required: int = 4,
        cv_threshold: float = 0.15,      # cv below this is suspicious (primary signal)
        tier2_threshold: float = 0.02,
        tier2_cv_threshold: float = 0.20,
        tier2_ratio: float = 0.55,
        tier2_min_windows: int = 30,
        tier2_history_limit: int = 40,
        cooldown_seconds: int = 300,
        clear_consecutive: int = 5,
    ) -> None:
        self.threshold = threshold
        self.consecutive_required = consecutive_required
        self.cv_threshold = cv_threshold
        self.tier2_threshold = tier2_threshold
        self.tier2_cv_threshold = tier2_cv_threshold
        self.tier2_ratio = tier2_ratio
        self.tier2_min_windows = tier2_min_windows
        self.tier2_history_limit = tier2_history_limit
        self.cooldown_seconds = cooldown_seconds
        self.clear_consecutive = clear_consecutive

        # flow_id → deque of (timestamp, sov, cv)  [Tier 1 sliding buffer]
        self._buffers: Dict[str, Deque[Tuple[float, float, float]]] = defaultdict(deque)

        # Tier 2 uses a bounded recent history so long-lived benign flows do
        # not accumulate suspicion forever.
        self._tier2_recent: Dict[str, Deque[bool]] = defaultdict(deque)
        self._last_alert_at: Dict[str, float] = defaultdict(float)
        self._alert_active: Dict[str, bool] = defaultdict(bool)

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _is_suspicious(self, sov: float, cv: float) -> bool:
        """True if the reading looks covert-channel-like on either signal."""
        return sov < self.threshold or cv < self.cv_threshold

    def _trim(self, flow_id: str, now: float) -> None:
        """Remove entries older than WINDOW_SECONDS from the buffer."""
        buf = self._buffers[flow_id]
        cutoff = now - WINDOW_SECONDS
        while buf and buf[0][0] < cutoff:
            buf.popleft()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def update(self, flow_id: str, features: dict, timestamp: float) -> str:
        """Record a new observation and return ``"FLAGGED"`` or ``"OK"``.

        Runs both tiers and returns FLAGGED if either fires.

        Tier 1: last ``consecutive_required`` values ALL below ``threshold``.
        Tier 2: ≥ ``tier2_ratio`` of buffered values below ``tier2_threshold``
                (only evaluated once ``tier2_min_windows`` have accumulated).
        """
        sov = float(features.get("second_order_var", float("inf")))
        cv  = float(features.get("cv", float("inf")))
        buf = self._buffers[flow_id]

        self._trim(flow_id, timestamp)
        buf.append((timestamp, sov, cv))

        is_susp = self._is_suspicious(sov, cv)
        recent = self._tier2_recent[flow_id]
        recent.append(is_susp)
        while len(recent) > self.tier2_history_limit:
            recent.popleft()

        entries = list(buf)
        n = len(entries)
        tier1_flagged = False
        tier2_flagged = False

        # --- Tier 1: fast consecutive check (uses sliding buffer) ---
        if n >= self.consecutive_required:
            tail = entries[-self.consecutive_required:]
            if all(self._is_suspicious(s, c) for _, s, c in tail):
                tier1_flagged = True

        # --- Tier 2: slow ratio check (uses bounded recent history) ---
        total = len(recent)
        if total >= self.tier2_min_windows:
            below = sum(1 for is_below in recent if is_below)
            if below / total >= self.tier2_ratio:
                tier2_flagged = True

        flagged = tier1_flagged or tier2_flagged
        if not flagged:
            if n >= self.clear_consecutive:
                tail = entries[-self.clear_consecutive:]
                if all(not self._is_suspicious(s, c) for _, s, c in tail):
                    self._alert_active[flow_id] = False
            return "OK"

        now = float(timestamp)
        last_alert = self._last_alert_at.get(flow_id, 0.0)
        if self._alert_active.get(flow_id, False):
            return "OK"
        if last_alert and (now - last_alert) < self.cooldown_seconds:
            return "OK"

        self._last_alert_at[flow_id] = now
        self._alert_active[flow_id] = True
        return "FLAGGED"

    def get_status(self, flow_id: str) -> dict:
        """Return current buffer statistics for *flow_id*.

        Includes which tier triggered (if any) and summary stats.
        """
        buf = list(self._buffers.get(flow_id, deque()))
        if not buf:
            return {
                "flow_id": flow_id,
                "buffer_size": 0,
                "values": [],
                "timestamps": [],
                "mean": None,
                "min": None,
                "max": None,
                "tier1_consecutive": 0,
                "tier2_ratio": None,
                "alert_active": False,
            }

        timestamps = [t for t, _ in buf]
        values = [v for _, v in buf]

        # Compute tier 1 consecutive tail length
        consecutive = 0
        for v in reversed(values):
            if v < self.threshold:
                consecutive += 1
            else:
                break

        recent = self._tier2_recent.get(flow_id, deque())
        total_windows = len(recent)
        below_t2 = sum(1 for v in recent if v)
        t2_ratio = below_t2 / total_windows if total_windows > 0 else None

        return {
            "flow_id": flow_id,
            "buffer_size": len(buf),
            "values": values[-20:],          # last 20 for brevity
            "timestamps": timestamps[-20:],
            "mean": sum(values) / len(values),
            "min": min(values),
            "max": max(values),
            "tier1_consecutive": consecutive,
            "tier2_ratio": t2_ratio,
            "alert_active": self._alert_active.get(flow_id, False),
        }
