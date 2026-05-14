"""
Gradient boosting + neural network ensemble for covert channel detection.

Usage (CLI):
    python -m src.engine.ensemble --data data/processed/synthetic.csv --out models/ensemble.pkl
"""

from __future__ import annotations

import argparse
import logging
import pickle
import sys
from pathlib import Path

import numpy as np
import torch
import torch.nn as nn
from torch.utils.data import DataLoader, TensorDataset

_ROOT = Path(__file__).resolve().parents[2]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from src.engine.classifier import HumanEntropyClassifier  # noqa: E402
from src.training.dataset import fit_scaler, load_csv, split_dataset  # noqa: E402

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
)
log = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Helpers shared with train.py (duplicated to keep this module self-contained)
# ---------------------------------------------------------------------------

def _make_loader(X: np.ndarray, y: np.ndarray, batch_size: int, shuffle: bool) -> DataLoader:
    dataset = TensorDataset(
        torch.from_numpy(X),
        torch.from_numpy(y).unsqueeze(1),
    )
    return DataLoader(dataset, batch_size=batch_size, shuffle=shuffle)



def _train_nn(
    X_train: np.ndarray,
    y_train: np.ndarray,
    X_val: np.ndarray,
    y_val: np.ndarray,
    epochs: int = 50,
    lr: float = 0.001,
    batch_size: int = 32,
    pos_weight: float = 5.0,
    early_stop: int = 10,
) -> HumanEntropyClassifier:
    """Train a HumanEntropyClassifier and return the best checkpoint."""
    loader = _make_loader(X_train, y_train, batch_size, shuffle=True)
    model = HumanEntropyClassifier()
    loss_fn = nn.BCEWithLogitsLoss(pos_weight=torch.tensor([pos_weight]))
    optimizer = torch.optim.Adam(model.parameters(), lr=lr)
    scheduler = torch.optim.lr_scheduler.ReduceLROnPlateau(
        optimizer, patience=5, factor=0.5
    )

    best_val_loss = float("inf")
    best_state: dict = {}
    no_improve = 0

    model.train()
    for epoch in range(1, epochs + 1):
        for X_b, y_b in loader:
            optimizer.zero_grad()
            loss = loss_fn(model.logits(X_b), y_b)
            loss.backward()
            optimizer.step()

        model.eval()
        with torch.no_grad():
            X_vt = torch.from_numpy(X_val)
            y_vt = torch.from_numpy(y_val).unsqueeze(1)
            v_loss = loss_fn(model.logits(X_vt), y_vt).item()
        model.train()

        scheduler.step(v_loss)

        if v_loss < best_val_loss:
            best_val_loss = v_loss
            best_state = {k: v.clone() for k, v in model.state_dict().items()}
            no_improve = 0
        else:
            no_improve += 1
            if no_improve >= early_stop:
                log.info("NN early stopping at epoch %d", epoch)
                break

    model.load_state_dict(best_state)
    model.eval()
    return model


# ---------------------------------------------------------------------------
# EnsembleDetector
# ---------------------------------------------------------------------------

class EnsembleDetector:
    """XGBoost + neural net ensemble for covert channel detection."""

    def __init__(self, nn_weight: float = 0.4, xgb_weight: float = 0.6) -> None:
        # XGBoost usually wins on tabular data, hence higher weight
        self.nn_weight = nn_weight
        self.xgb_weight = xgb_weight

        self._nn: HumanEntropyClassifier | None = None
        self._xgb = None          # xgboost.XGBClassifier
        self._scaler = None       # sklearn StandardScaler

    # ------------------------------------------------------------------
    # Training
    # ------------------------------------------------------------------

    def fit(
        self,
        X_train: np.ndarray,
        y_train: np.ndarray,
        X_val: np.ndarray,
        y_val: np.ndarray,
        *,
        epochs: int = 50,
        lr: float = 0.001,
        batch_size: int = 32,
        nn_pos_weight: float = 5.0,
        early_stop_nn: int = 10,
    ) -> "EnsembleDetector":
        """Train both XGBoost and the neural network, store fitted scaler.

        Parameters
        ----------
        X_train, y_train : raw (unscaled) training features and labels
        X_val, y_val     : raw (unscaled) validation features and labels
        epochs           : max NN training epochs
        lr               : NN learning rate
        batch_size       : NN mini-batch size
        nn_pos_weight    : positive-class weight for BCEWithLogitsLoss
        early_stop_nn    : NN early-stopping patience in epochs
        """
        import xgboost as xgb  # imported here so the rest of the module works without xgboost

        # --- Scale features ---
        self._scaler = fit_scaler(X_train)
        X_tr_s = self._scaler.transform(X_train).astype(np.float32)
        X_vl_s = self._scaler.transform(X_val).astype(np.float32)

        # --- XGBoost ---
        log.info("Training XGBoost ...")
        self._xgb = xgb.XGBClassifier(
            n_estimators=300,
            max_depth=6,
            learning_rate=0.05,
            subsample=0.8,
            colsample_bytree=0.8,
            scale_pos_weight=5.0,
            eval_metric="logloss",
            early_stopping_rounds=20,
            random_state=42,
            use_label_encoder=False,
        )
        self._xgb.fit(
            X_tr_s, y_train.astype(int),
            eval_set=[(X_vl_s, y_val.astype(int))],
            verbose=False,
        )
        log.info(
            "XGBoost best iteration: %d",
            self._xgb.best_iteration if hasattr(self._xgb, "best_iteration") else -1,
        )

        # --- Neural network ---
        log.info("Training neural network ...")
        self._nn = _train_nn(
            X_tr_s, y_train, X_vl_s, y_val,
            epochs=epochs,
            lr=lr,
            batch_size=batch_size,
            pos_weight=nn_pos_weight,
            early_stop=early_stop_nn,
        )
        log.info("Ensemble training complete.")
        return self

    # ------------------------------------------------------------------
    # Inference
    # ------------------------------------------------------------------

    def _scale(self, X: np.ndarray) -> np.ndarray:
        if self._scaler is None:
            raise RuntimeError("EnsembleDetector has not been fitted yet.")
        return self._scaler.transform(X).astype(np.float32)

    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        """Return P(covert) as a 1-D array, shape (n_samples,).

        Combines XGBoost and NN predictions via weighted average:
            prob = xgb_weight * xgb_prob + nn_weight * nn_prob
        """
        if self._xgb is None or self._nn is None:
            raise RuntimeError("EnsembleDetector has not been fitted yet.")

        X_s = self._scale(X)

        # XGBoost probability for the positive class
        xgb_prob = self._xgb.predict_proba(X_s)[:, 1]  # shape (n,)

        # Neural network probability
        self._nn.eval()
        with torch.no_grad():
            nn_prob = self._nn(torch.from_numpy(X_s)).squeeze(1).numpy()  # shape (n,)

        return self.xgb_weight * xgb_prob + self.nn_weight * nn_prob

    def predict(self, X: np.ndarray, threshold: float = 0.5) -> np.ndarray:
        """Return binary predictions (0 or 1), shape (n_samples,)."""
        return (self.predict_proba(X) >= threshold).astype(np.int32)

    # ------------------------------------------------------------------
    # Persistence
    # ------------------------------------------------------------------

    def save(self, path: str) -> None:
        """Save both models + scaler + weights as a single pickle bundle."""
        nn_state = self._nn.state_dict() if self._nn is not None else None
        bundle = {
            "nn_weight": self.nn_weight,
            "xgb_weight": self.xgb_weight,
            "nn_state_dict": nn_state,
            "xgb_model": self._xgb,
            "scaler": self._scaler,
        }
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        with open(path, "wb") as fh:
            pickle.dump(bundle, fh)
        log.info("Ensemble saved -> %s", path)

    @classmethod
    def load(cls, path: str) -> "EnsembleDetector":
        """Load an EnsembleDetector from a pickle bundle produced by save()."""
        with open(path, "rb") as fh:
            bundle = pickle.load(fh)

        obj = cls(
            nn_weight=bundle["nn_weight"],
            xgb_weight=bundle["xgb_weight"],
        )
        obj._scaler = bundle["scaler"]
        obj._xgb = bundle["xgb_model"]

        if bundle["nn_state_dict"] is not None:
            nn = HumanEntropyClassifier()
            nn.load_state_dict(bundle["nn_state_dict"])
            nn.eval()
            obj._nn = nn

        return obj


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

def _parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Train XGBoost + neural net ensemble and save to disk."
    )
    p.add_argument("--data", required=True, help="Path to feature CSV")
    p.add_argument(
        "--out",
        default="models/ensemble.pkl",
        help="Output path for the ensemble pickle bundle (default: models/ensemble.pkl)",
    )
    p.add_argument("--epochs", type=int, default=50, help="NN max epochs (default: 50)")
    p.add_argument("--lr", type=float, default=0.001, help="NN learning rate (default: 0.001)")
    p.add_argument("--batch-size", type=int, default=32, help="NN batch size (default: 32)")
    p.add_argument(
        "--nn-weight", type=float, default=0.4, help="NN blend weight (default: 0.4)"
    )
    p.add_argument(
        "--xgb-weight", type=float, default=0.6, help="XGBoost blend weight (default: 0.6)"
    )
    p.add_argument(
        "--early-stop", type=int, default=10, metavar="N",
        help="NN early-stop patience in epochs (default: 10)",
    )
    return p.parse_args()


def main() -> None:
    args = _parse_args()

    log.info("Loading data from %s ...", args.data)
    X, y = load_csv(args.data)
    log.info("  %d samples, class balance: %.3f positive", len(X), y.mean())

    X_train, X_val, X_test, y_train, y_val, y_test = split_dataset(X, y)
    log.info(
        "  Split: %d train / %d val / %d test",
        len(X_train), len(X_val), len(X_test),
    )

    detector = EnsembleDetector(nn_weight=args.nn_weight, xgb_weight=args.xgb_weight)
    detector.fit(
        X_train, y_train, X_val, y_val,
        epochs=args.epochs,
        lr=args.lr,
        batch_size=args.batch_size,
        early_stop_nn=args.early_stop,
    )

    # Quick evaluation on test set
    from sklearn.metrics import accuracy_score, roc_auc_score, f1_score

    preds = detector.predict(X_test)
    probs = detector.predict_proba(X_test)
    log.info(
        "Test  accuracy=%.4f  AUC=%.4f  F1=%.4f",
        accuracy_score(y_test.astype(int), preds),
        roc_auc_score(y_test.astype(int), probs),
        f1_score(y_test.astype(int), preds, zero_division=0),
    )

    detector.save(args.out)


if __name__ == "__main__":
    main()
