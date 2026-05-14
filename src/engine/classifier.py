"""
Layer 2 — PyTorch neural classifier.

Architecture: 11 → 64 → 32 → 1  (BatchNorm, ReLU, Dropout(0.3), Sigmoid output)
"""

from __future__ import annotations

import pickle
from pathlib import Path
from typing import Optional

import torch
import torch.nn as nn

# Canonical feature ordering — must match training pipeline
FEATURE_ORDER = [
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


class HumanEntropyClassifier(nn.Module):
    """Feed-forward binary classifier for covert channel detection.

    The model is split into a feature extraction trunk (``self.features``) and
    a linear output head (``self.head``).  This avoids baking Sigmoid into the
    Sequential so that raw logits are always accessible via ``model.logits(x)``,
    which is required by ``BCEWithLogitsLoss`` during training.

    ``forward()`` returns probabilities in [0, 1] — the interface used by
    ``predict()`` and ``ClassifierLayer.check()`` is unchanged.
    """

    def __init__(self) -> None:
        super().__init__()
        self.features = nn.Sequential(
            nn.Linear(11, 64),
            nn.BatchNorm1d(64),
            nn.ReLU(),
            nn.Dropout(0.3),
            nn.Linear(64, 32),
            nn.BatchNorm1d(32),
            nn.ReLU(),
            nn.Dropout(0.3),
        )
        self.head = nn.Linear(32, 1)

    def logits(self, x: torch.Tensor) -> torch.Tensor:
        """Return raw logits (pre-sigmoid) — use with BCEWithLogitsLoss."""
        return self.head(self.features(x))

    def forward(self, x: torch.Tensor) -> torch.Tensor:  # type: ignore[override]
        """Return probabilities in [0, 1]."""
        return torch.sigmoid(self.logits(x))


def load_model(path: str) -> HumanEntropyClassifier:
    """Load a ``HumanEntropyClassifier`` from *path* (.pt file).

    Returns the model in eval mode.

    Raises ``FileNotFoundError`` if *path* does not exist.
    """
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"Model file not found: {path}")

    model = HumanEntropyClassifier()
    state = torch.load(p, map_location="cpu", weights_only=True)
    model.load_state_dict(state)
    model.eval()
    return model


def predict(model: Optional[HumanEntropyClassifier], scaler, features: dict) -> float:
    """Return P(covert) in [0, 1], or ``-1.0`` if *model* is ``None``.

    *scaler* should be a fitted ``sklearn.preprocessing.StandardScaler``
    (or ``None`` to skip scaling).
    """
    if model is None:
        return -1.0

    import numpy as np  # local import — only needed here

    x = [features.get(f, 0.0) for f in FEATURE_ORDER]
    x_arr = np.array(x, dtype=np.float32).reshape(1, -1)

    if scaler is not None:
        x_arr = scaler.transform(x_arr).astype(np.float32)

    with torch.no_grad():
        tensor = torch.from_numpy(x_arr)
        prob = model(tensor).item()

    return float(prob)


class ClassifierLayer:
    """Wraps a ``HumanEntropyClassifier`` + scaler for pipeline use."""

    COVERT_THRESHOLD = 0.5

    def __init__(
        self,
        model: Optional[HumanEntropyClassifier] = None,
        scaler=None,
    ) -> None:
        self.model = model
        self.scaler = scaler

    @property
    def loaded(self) -> bool:
        return self.model is not None

    @classmethod
    def from_paths(
        cls,
        model_path: Optional[str] = None,
        scaler_path: Optional[str] = None,
    ) -> "ClassifierLayer":
        """Construct from optional file paths.  Returns an unloaded instance
        (loaded=False) when paths are missing rather than raising."""
        model = None
        if model_path:
            try:
                model = load_model(model_path)
            except (FileNotFoundError, Exception):
                pass

        scaler = None
        if scaler_path:
            try:
                with open(scaler_path, "rb") as fh:
                    scaler = pickle.load(fh)
            except Exception:
                pass

        return cls(model=model, scaler=scaler)


class ProtocolRouter:
    """
    Routes each flow to the appropriate specialized classifier based on protocol
    and destination port.

    Phase 3.3 — protocol-specialized NNs:
      classifier_tls.pt     → TLS flows (port 443, 8443, 465, 993, 995)
      classifier_generic.pt → all other flows (current model)

    When a specialized model is not loaded, falls back to the generic classifier.
    The DNS path is handled separately by DNSDetector before this runs.

    Loading:
        router = ProtocolRouter.from_config(
            tls_model="models/classifier_tls.pt",
            tls_scaler="models/scaler_tls.pkl",
            generic_model="models/classifier.pt",
            generic_scaler="models/scaler.pkl",
        )
    """

    _TLS_PORTS = {443, 8443, 465, 587, 993, 995, 8883}

    def __init__(
        self,
        tls: Optional[ClassifierLayer] = None,
        generic: Optional[ClassifierLayer] = None,
        tls_threshold: float = 0.9,
        generic_threshold: float = 0.9,
    ) -> None:
        self._tls     = tls
        self._generic = generic
        self._tls_threshold     = tls_threshold
        self._generic_threshold = generic_threshold

    @classmethod
    def from_config(
        cls,
        generic_model: Optional[str] = None,
        generic_scaler: Optional[str] = None,
        tls_model: Optional[str] = None,
        tls_scaler: Optional[str] = None,
    ) -> "ProtocolRouter":
        import json as _json
        from pathlib import Path as _Path

        generic = ClassifierLayer.from_paths(generic_model, generic_scaler)
        tls     = ClassifierLayer.from_paths(tls_model, tls_scaler)

        def _load_threshold(model_path: Optional[str], fallback_name: str) -> float:
            if model_path:
                # Check for a model-specific threshold file first (e.g. threshold_tls.json)
                stem = _Path(model_path).stem  # e.g. "classifier_tls"
                suffix = stem.replace("classifier", "threshold")  # "threshold_tls"
                specific = _Path(model_path).parent / f"{suffix}.json"
                generic_file = _Path(model_path).parent / "threshold.json"
                for path in (specific, generic_file):
                    if path.exists():
                        try:
                            return float(_json.loads(path.read_text()).get("threshold", 0.9))
                        except Exception:
                            pass
            return 0.9

        return cls(
            tls=tls,
            generic=generic,
            tls_threshold=_load_threshold(tls_model, "tls"),
            generic_threshold=_load_threshold(generic_model, "generic"),
        )

    @property
    def any_loaded(self) -> bool:
        return (self._generic is not None and self._generic.loaded) or \
               (self._tls is not None and self._tls.loaded)

    def classify(self, features: dict) -> tuple[float | None, str, float]:
        """
        Return (probability, model_name, threshold) for the best matching classifier.

        Returns (None, "none", 0.9) if no model is loaded.
        """
        meta     = features.get("metadata", {})
        dst_port = int(meta.get("service_port", 0) or
                       features.get("dst_port", 0) or 0)

        if dst_port in self._TLS_PORTS and self._tls and self._tls.loaded:
            prob = float(predict(self._tls.model, self._tls.scaler, features))
            return prob, "classifier_tls", self._tls_threshold

        if self._generic and self._generic.loaded:
            prob = float(predict(self._generic.model, self._generic.scaler, features))
            return prob, "classifier_generic", self._generic_threshold

        return None, "none", 0.9

