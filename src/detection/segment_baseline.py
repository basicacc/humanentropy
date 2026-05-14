"""
Per-segment adaptive baseline using Isolation Forest.

Replaces hardcoded global thresholds (cv < 0.15, etc.) with learned per-segment
anomaly scoring. Each /24 subnet gets its own IsolationForest trained on 7 days
of unlabeled flow records from that segment.

A flow's base anomaly score from this model is then passed to the protocol-specific
NN detectors as an additional feature, and directly used to adjust alert thresholds.

Key properties:
  - Unsupervised: no labeled data required for initial deployment
  - Per-segment: datacenter and user workstation segments get separate baselines
  - Online: new observations update a sliding reference window; the model retrains
    automatically once per week (or when drift is detected)
  - Graceful fallback: when a segment has < min_samples records, returns 0.0
    (no opinion) rather than a false score

Feature vector used for baseline (deliberately minimal — all available from
any capture source including NetFlow):
  [iat_mean, cv, bytes_per_second, burst_coeff, dir_ratio, service_port_bucket]
"""

from __future__ import annotations

import json
import math
import pickle
import threading
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Optional

from ..transport.schema import FlowEvent

_ROOT = Path(__file__).resolve().parents[3]

# Minimum flow records before a segment baseline is considered reliable
_MIN_SAMPLES = 500

# Maximum samples to keep in the reference window per segment
_MAX_SAMPLES = 10_000

# Retrain interval in seconds (7 days)
_RETRAIN_INTERVAL = 7 * 86400

# Port buckets — map service port to a coarse category index so the model
# sees port as an ordinal feature rather than a raw number (which would be
# dominated by ephemeral port values).
def _port_bucket(port: int) -> int:
    if port == 0:    return 0
    if port <= 22:   return 1   # SSH, FTP
    if port <= 80:   return 2   # HTTP
    if port <= 443:  return 3   # HTTPS
    if port <= 1024: return 4   # other well-known
    if port <= 8080: return 5   # alt-HTTP, dev
    if port <= 9999: return 6   # other registered
    return 7                    # high/ephemeral (unlikely as service port)


def _extract_features(event: FlowEvent) -> list[float]:
    """Extract the baseline feature vector from a FlowEvent."""
    duration = max(event.end_ts - event.start_ts, 1e-6)
    bps = event.bytes_sent / duration

    return [
        min(event.iat_mean, 300.0),   # cap at 5 min to limit outlier impact
        min(event.cv, 10.0),
        min(math.log1p(bps), 20.0),   # log bytes/sec
        min(event.burst_coeff, 5.0),
        event.dir_ratio,
        float(_port_bucket(event.service_port())),
    ]


class SegmentBaseline:
    """
    Manages per-segment IsolationForest baselines.

    Usage:
        baseline = SegmentBaseline.load()   # loads saved models from disk
        score = baseline.score(event)       # 0.0 = normal, 1.0 = highly anomalous
        baseline.update(event)              # add to reference window
        baseline.maybe_retrain()            # call periodically
    """

    def __init__(self, model_dir: Optional[str] = None) -> None:
        self._model_dir = Path(model_dir or str(_ROOT / "models" / "baselines"))
        self._model_dir.mkdir(parents=True, exist_ok=True)

        # segment → IsolationForest model (None if not trained yet)
        self._models: dict[str, object] = {}
        # segment → deque of raw feature vectors
        self._windows: dict[str, deque] = defaultdict(lambda: deque(maxlen=_MAX_SAMPLES))
        self._last_trained: dict[str, float] = {}
        self._lock = threading.Lock()

    @classmethod
    def load(cls, model_dir: Optional[str] = None) -> "SegmentBaseline":
        """Load saved models from disk."""
        inst = cls(model_dir)
        model_dir_path = inst._model_dir
        for pkl in model_dir_path.glob("baseline_*.pkl"):
            segment = pkl.stem.replace("baseline_", "").replace("_", "/")
            try:
                with open(pkl, "rb") as f:
                    data = pickle.load(f)
                inst._models[segment] = data["model"]
                inst._last_trained[segment] = data.get("trained_at", 0.0)
            except Exception:
                pass
        return inst

    def _segment_key(self, event: FlowEvent) -> str:
        """Return the /24 segment key for this event's source IP."""
        if event.segment:
            return event.segment
        src = event.src_ip
        if src:
            parts = src.split(".")
            if len(parts) == 4:
                return f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
        return "unknown"

    def update(self, event: FlowEvent) -> None:
        """Add event to the segment's reference window."""
        seg = self._segment_key(event)
        fv = _extract_features(event)
        with self._lock:
            self._windows[seg].append(fv)

    def score(self, event: FlowEvent) -> float:
        """
        Return anomaly score for event relative to its segment baseline.

        0.0 = indistinguishable from normal for this segment
        1.0 = highly anomalous for this segment
        Returns 0.0 (no opinion) if the segment baseline is not trained yet.
        """
        seg = self._segment_key(event)
        with self._lock:
            model = self._models.get(seg)

        if model is None:
            return 0.0

        fv = _extract_features(event)
        try:
            # IsolationForest.decision_function: negative = anomalous
            # score_samples: lower = more anomalous
            raw = model.score_samples([fv])[0]
            # Convert to [0, 1]: typical range is [-0.5, 0.5]
            normalized = max(0.0, min(1.0, (0.0 - raw) + 0.5))
            return round(normalized, 4)
        except Exception:
            return 0.0

    def maybe_retrain(self, force: bool = False) -> list[str]:
        """
        Retrain models for segments that have enough data and are due for retraining.
        Returns list of segments retrained.
        """
        try:
            from sklearn.ensemble import IsolationForest  # type: ignore
        except ImportError:
            return []

        retrained = []
        now = time.time()

        with self._lock:
            segments = list(self._windows.keys())

        for seg in segments:
            with self._lock:
                samples = list(self._windows[seg])
                last_t = self._last_trained.get(seg, 0.0)

            if len(samples) < _MIN_SAMPLES:
                continue
            if not force and (now - last_t) < _RETRAIN_INTERVAL:
                continue

            try:
                model = IsolationForest(
                    n_estimators=100,
                    contamination=0.05,  # assume 5% of training data may be anomalous
                    random_state=42,
                    n_jobs=1,
                )
                model.fit(samples)

                with self._lock:
                    self._models[seg] = model
                    self._last_trained[seg] = now

                # Persist to disk
                safe_name = seg.replace("/", "_").replace(".", "_")
                pkl_path = self._model_dir / f"baseline_{safe_name}.pkl"
                with open(pkl_path, "wb") as f:
                    pickle.dump({"model": model, "trained_at": now, "segment": seg,
                                 "n_samples": len(samples)}, f)

                retrained.append(seg)
            except Exception as exc:
                print(json.dumps({"warning": "baseline_retrain_failed",
                                  "segment": seg, "detail": str(exc)}))

        return retrained

    def status(self) -> dict:
        """Summary of all segment baselines."""
        with self._lock:
            return {
                seg: {
                    "trained": seg in self._models,
                    "window_size": len(self._windows[seg]),
                    "last_trained": self._last_trained.get(seg, 0.0),
                }
                for seg in self._windows
            }
