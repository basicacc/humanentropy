"""
Concept drift monitor — detects when the incoming flow distribution shifts
significantly away from the distribution the classifier was trained on.

When drift is detected the pipeline should:
  1. Log a warning and increment the drift alert counter.
  2. Optionally disable Layer 2 (NN) and fall back to heuristics + Layer 3
     until the model is retrained.
  3. Emit a special alert (layer=0, reason="concept_drift") so the dashboard
     can surface it to an analyst.

Algorithm
---------
We track a rolling window of feature statistics (mean, std) and compare them
against reference statistics captured at training time using the Population
Stability Index (PSI).  PSI < 0.2 → stable, 0.2–0.35 → minor drift, > 0.35
→ significant drift.

For each numeric feature we bucket the distribution into deciles from the
reference window.  PSI = sum((observed_freq - expected_freq) *
ln(observed_freq / expected_freq)) across buckets.

Reference stats are read from a JSON file written by the training pipeline.
If the file does not exist the monitor runs in log-only mode and never flags.

Usage
-----
    monitor = DriftMonitor.load("models/drift_ref.json")
    monitor.update(features_dict)
    if monitor.is_drifting():
        ...
"""

from __future__ import annotations

import json
import math
import sys
import threading
import time
from collections import deque
from pathlib import Path
from typing import Optional


_MONITORED_FEATURES = [
    "iat_mean",
    "iat_var",
    "cv",
    "payload_entropy",
    "payload_var",
    "second_order_var",
    "dir_ratio",
    "burst_coeff",
    "destination_entropy",
    "new_destination_ratio",
    "per_dst_cv",
]

_PSI_WARNING   = 0.2
_PSI_CRITICAL  = 0.35
_WINDOW_SIZE   = 2000   # flows per rolling window
_NUM_BUCKETS   = 10
_MIN_BUCKET_FREQ = 1e-4  # avoid log(0)
_ALERT_COOLDOWN = 600.0  # minimum seconds between emitted drift alerts


def _psi(observed: list[float], expected_bins: list[float],
         expected_freqs: list[float]) -> float:
    """Compute PSI given observed values and pre-computed reference buckets."""
    if not observed or not expected_bins:
        return 0.0

    counts = [0] * _NUM_BUCKETS
    for v in observed:
        idx = _bucket_index(v, expected_bins)
        counts[idx] += 1

    n = len(observed)
    psi = 0.0
    for i in range(_NUM_BUCKETS):
        obs_freq = max(counts[i] / n, _MIN_BUCKET_FREQ)
        exp_freq = max(expected_freqs[i], _MIN_BUCKET_FREQ)
        psi += (obs_freq - exp_freq) * math.log(obs_freq / exp_freq)
    return psi


def _bucket_index(value: float, bin_edges: list[float]) -> int:
    """Map a value to a bucket index using pre-computed bin edges."""
    for i, edge in enumerate(bin_edges):
        if value <= edge:
            return i
    return _NUM_BUCKETS - 1


class DriftMonitor:
    """
    Tracks distribution of incoming flows and flags concept drift.

    Parameters
    ----------
    reference : dict
        Pre-computed reference stats from training.  Keys are feature names;
        values are dicts with ``bin_edges`` (list of _NUM_BUCKETS-1 floats)
        and ``bucket_freqs`` (list of _NUM_BUCKETS floats summing to ~1.0).
    window_size : int
        Number of recent flows to keep in the rolling window.
    psi_warning : float
        PSI threshold for WARNING level drift (default 0.2).
    psi_critical : float
        PSI threshold for CRITICAL level drift (default 0.35).
    """

    def __init__(
        self,
        reference: dict,
        window_size: int = _WINDOW_SIZE,
        psi_warning: float = _PSI_WARNING,
        psi_critical: float = _PSI_CRITICAL,
    ) -> None:
        self._ref        = reference   # feature → {bin_edges, bucket_freqs}
        self._window     = {f: deque(maxlen=window_size) for f in _MONITORED_FEATURES}
        self._lock       = threading.Lock()
        self._psi_scores: dict[str, float] = {}
        self._last_check = 0.0
        self._check_interval = 300.0   # re-evaluate PSI every 5 minutes
        self.psi_warning  = psi_warning
        self.psi_critical = psi_critical
        self._drift_level = "stable"   # "stable" | "warning" | "critical"
        self._drift_features: list[str] = []
        self._last_alert_emitted = 0.0  # rate-limit alert emission

    # ------------------------------------------------------------------
    # Factory
    # ------------------------------------------------------------------

    @classmethod
    def load(cls, path: str, **kwargs) -> "DriftMonitor":
        """
        Load reference stats from a JSON file written by the training pipeline.

        If the file does not exist, returns a monitor with empty reference that
        never flags (log-only / disabled mode).
        """
        p = Path(path)
        if not p.exists():
            print(
                json.dumps({"warning": "drift_ref_not_found",
                            "path": str(p),
                            "mode": "disabled"}),
                file=sys.stderr, flush=True,
            )
            return cls(reference={}, **kwargs)

        try:
            data = json.loads(p.read_text())
            print(
                json.dumps({"info": "drift_monitor_loaded",
                            "path": str(p),
                            "features": list(data.keys())}),
                file=sys.stderr, flush=True,
            )
            return cls(reference=data, **kwargs)
        except Exception as exc:
            print(
                json.dumps({"warning": "drift_ref_load_failed",
                            "path": str(p), "detail": str(exc)}),
                file=sys.stderr, flush=True,
            )
            return cls(reference={}, **kwargs)

    @classmethod
    def build_reference(cls, samples: list[dict], output_path: str) -> None:
        """
        Build and save reference stats from a list of feature dicts.

        Call this once after training completes to snapshot the training
        distribution.  The output JSON is then passed to DriftMonitor.load().
        """
        ref: dict = {}
        for feat in _MONITORED_FEATURES:
            vals = []
            for s in samples:
                v = s.get(feat)
                if v is not None:
                    try:
                        vals.append(float(v))
                    except (ValueError, TypeError):
                        pass
            if len(vals) < _NUM_BUCKETS * 2:
                continue   # not enough data to build bins

            vals_sorted = sorted(vals)
            n = len(vals_sorted)
            # Decile bin edges
            edges = [
                vals_sorted[int((i + 1) * n / _NUM_BUCKETS) - 1]
                for i in range(_NUM_BUCKETS - 1)
            ]
            # Reference frequencies per bucket
            counts = [0] * _NUM_BUCKETS
            for v in vals:
                idx = _bucket_index(v, edges)
                counts[idx] += 1
            freqs = [c / n for c in counts]
            ref[feat] = {"bin_edges": edges, "bucket_freqs": freqs}

        Path(output_path).parent.mkdir(parents=True, exist_ok=True)
        Path(output_path).write_text(json.dumps(ref, indent=2))
        print(
            json.dumps({"info": "drift_reference_saved",
                        "path": output_path,
                        "features": list(ref.keys())}),
            file=sys.stderr, flush=True,
        )

    # ------------------------------------------------------------------
    # Online update
    # ------------------------------------------------------------------

    def update(self, features: dict) -> None:
        """Feed one flow's features into the rolling window."""
        with self._lock:
            for feat in _MONITORED_FEATURES:
                v = features.get(feat)
                if v is not None:
                    try:
                        self._window[feat].append(float(v))
                    except (ValueError, TypeError):
                        pass

        now = time.time()
        if now - self._last_check >= self._check_interval:
            self._evaluate()

    # ------------------------------------------------------------------
    # PSI evaluation
    # ------------------------------------------------------------------

    def _evaluate(self) -> None:
        with self._lock:
            psi_scores: dict[str, float] = {}
            critical_features = []
            warning_features  = []

            for feat, ref_data in self._ref.items():
                window = list(self._window.get(feat, []))
                if len(window) < _NUM_BUCKETS * 2:
                    continue   # not enough data yet
                edges  = ref_data.get("bin_edges", [])
                freqs  = ref_data.get("bucket_freqs", [])
                if not edges or not freqs:
                    continue
                psi_val = _psi(window, edges, freqs)
                psi_scores[feat] = round(psi_val, 4)
                if psi_val >= self.psi_critical:
                    critical_features.append(feat)
                elif psi_val >= self.psi_warning:
                    warning_features.append(feat)

            self._psi_scores = psi_scores
            self._last_check = time.time()

            if critical_features:
                self._drift_level    = "critical"
                self._drift_features = critical_features
            elif warning_features:
                self._drift_level    = "warning"
                self._drift_features = warning_features
            else:
                self._drift_level    = "stable"
                self._drift_features = []

        if self._drift_level != "stable":
            print(
                json.dumps({
                    "warning": "concept_drift_detected",
                    "level":    self._drift_level,
                    "features": self._drift_features,
                    "psi":      self._psi_scores,
                }),
                file=sys.stderr, flush=True,
            )

    # ------------------------------------------------------------------
    # Query API
    # ------------------------------------------------------------------

    def is_drifting(self) -> bool:
        """True if the current PSI level is warning or critical."""
        return self._drift_level != "stable"

    def is_critical(self) -> bool:
        return self._drift_level == "critical"

    def status(self) -> dict:
        """Return current drift status for health checks / dashboard."""
        return {
            "level":    self._drift_level,
            "features": list(self._drift_features),
            "psi":      dict(self._psi_scores),
        }

    def alert_dict(self, flow_id: str = "drift") -> dict:
        """Build an alert dict suitable for passing to _emit()."""
        return {
            "flow":       flow_id,
            "layer":      0,
            "confidence": None,
            "features":   {},
            "metadata":   self.status(),
            "timestamp":  time.time(),
            "reason":     (
                f"Concept drift detected ({self._drift_level}): "
                f"{', '.join(self._drift_features)}"
            ),
        }

    def try_alert_dict(self, flow_id: str = "drift") -> "dict | None":
        """Return alert_dict() only if the cooldown has elapsed since the last emission.

        Call this instead of alert_dict() in the pipeline so that drift alerts
        are emitted at most once per _ALERT_COOLDOWN seconds regardless of how
        many flows are processed while the monitor is critical.
        """
        now = time.time()
        if now - self._last_alert_emitted < _ALERT_COOLDOWN:
            return None
        self._last_alert_emitted = now
        return self.alert_dict(flow_id)
