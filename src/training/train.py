"""
Training script for HumanEntropyClassifier.

Usage:
    python train.py --data data/flows.csv
    python train.py --data data/flows.csv --epochs 100 --lr 0.0005 --batch-size 64
    python train.py --data data/flows.csv --cv 5
    python train.py --data data/flows.csv --early-stop 10 --pos-weight 5.0
"""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

import numpy as np
import torch
import torch.nn as nn
from torch.utils.data import DataLoader, TensorDataset

# Allow importing from src/ regardless of cwd
_ROOT = Path(__file__).resolve().parents[2]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from src.engine.classifier import HumanEntropyClassifier  # noqa: E402
from src.training.dataset import (  # noqa: E402
    fit_scaler,
    load_csv,
    save_scaler,
    split_dataset,
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
)
log = logging.getLogger(__name__)


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Train HumanEntropyClassifier")
    p.add_argument("--data", required=True, help="Path to feature CSV")
    p.add_argument(
        "--model-out",
        default="models/classifier.pt",
        help="Output path for model state_dict (default: models/classifier.pt)",
    )
    p.add_argument(
        "--scaler-out",
        default="models/scaler.pkl",
        help="Output path for fitted scaler (default: models/scaler.pkl)",
    )
    p.add_argument("--epochs", type=int, default=50)
    p.add_argument("--lr", type=float, default=0.001)
    p.add_argument("--batch-size", type=int, default=32)
    p.add_argument(
        "--early-stop",
        type=int,
        default=10,
        metavar="N",
        help="Stop training if val loss does not improve for N epochs (default: 10)",
    )
    p.add_argument(
        "--cv",
        type=int,
        default=0,
        metavar="K",
        help="If K > 0, run stratified K-fold cross-validation instead of a single split (default: 0)",
    )
    p.add_argument(
        "--pos-weight",
        type=float,
        default=None,
        help=(
            "Positive-class weight for BCEWithLogitsLoss. If omitted, "
            "compute it automatically as negatives/positives from the dataset."
        ),
    )
    return p.parse_args()


def make_loader(X: np.ndarray, y: np.ndarray, batch_size: int, shuffle: bool) -> DataLoader:
    dataset = TensorDataset(
        torch.from_numpy(X),
        torch.from_numpy(y).unsqueeze(1),
    )
    return DataLoader(dataset, batch_size=batch_size, shuffle=shuffle, drop_last=shuffle)



def val_metrics(
    model: HumanEntropyClassifier,
    X_val: np.ndarray,
    y_val: np.ndarray,
    loss_fn: nn.Module,
    threshold: float = 0.5,
) -> tuple[float, float]:
    """Return (val_loss, val_accuracy) without modifying model state."""
    model.eval()
    with torch.no_grad():
        X_t = torch.from_numpy(X_val)
        y_t = torch.from_numpy(y_val).unsqueeze(1)
        logits = model.logits(X_t)
        loss = loss_fn(logits, y_t).item()
        probs = torch.sigmoid(logits)
        preds = (probs >= threshold).float().squeeze()
        acc = (preds == torch.from_numpy(y_val)).float().mean().item()
    model.train()
    return loss, acc


def train_model(
    X_train: np.ndarray,
    y_train: np.ndarray,
    X_val: np.ndarray,
    y_val: np.ndarray,
    epochs: int,
    lr: float,
    batch_size: int,
    pos_weight: float,
    early_stop: int,
    decision_threshold: float = 0.5,
) -> tuple[HumanEntropyClassifier, float, float]:
    """Train one model and return (model, best_val_loss, best_val_acc).

    Saves the best checkpoint (lowest val loss) rather than the final epoch.
    Uses ReduceLROnPlateau and early stopping.
    """
    train_loader = make_loader(X_train, y_train, batch_size, shuffle=True)

    model = HumanEntropyClassifier()
    loss_fn = nn.BCEWithLogitsLoss(pos_weight=torch.tensor([pos_weight]))
    optimizer = torch.optim.Adam(model.parameters(), lr=lr)
    scheduler = torch.optim.lr_scheduler.ReduceLROnPlateau(
        optimizer, patience=5, factor=0.5
    )

    best_val_loss = float("inf")
    best_val_acc = 0.0
    best_state: dict = {}
    epochs_no_improve = 0

    model.train()
    for epoch in range(1, epochs + 1):
        epoch_loss = 0.0
        for X_batch, y_batch in train_loader:
            optimizer.zero_grad()
            logits = model.logits(X_batch)
            loss = loss_fn(logits, y_batch)
            loss.backward()
            optimizer.step()
            epoch_loss += loss.item() * len(X_batch)

        avg_train_loss = epoch_loss / len(X_train)
        v_loss, v_acc = val_metrics(model, X_val, y_val, loss_fn, threshold=decision_threshold)
        scheduler.step(v_loss)

        if epoch % 5 == 0 or epoch == 1:
            log.info(
                "Epoch %4d/%d  train_loss=%.4f  val_loss=%.4f  val_acc=%.4f",
                epoch, epochs, avg_train_loss, v_loss, v_acc,
            )

        if v_loss < best_val_loss:
            best_val_loss = v_loss
            best_val_acc = v_acc
            best_state = {k: v.clone() for k, v in model.state_dict().items()}
            epochs_no_improve = 0
        else:
            epochs_no_improve += 1
            if epochs_no_improve >= early_stop:
                log.info(
                    "Early stopping at epoch %d (no val loss improvement for %d epochs)",
                    epoch, early_stop,
                )
                break

    model.load_state_dict(best_state)
    return model, best_val_loss, best_val_acc


def run_cross_validation(
    X: np.ndarray,
    y: np.ndarray,
    k: int,
    epochs: int,
    lr: float,
    batch_size: int,
    pos_weight: float,
    early_stop: int,
) -> None:
    """Run stratified K-fold CV and log mean ± std for each metric."""
    from sklearn.model_selection import StratifiedKFold
    from sklearn.metrics import precision_score, recall_score, f1_score, roc_auc_score

    skf = StratifiedKFold(n_splits=k, shuffle=True, random_state=42)
    y_int = y.astype(int)

    precisions, recalls, f1s, aucs = [], [], [], []

    for fold, (train_idx, val_idx) in enumerate(skf.split(X, y_int), start=1):
        log.info("=== CV Fold %d/%d ===", fold, k)
        X_tr, X_vl = X[train_idx], X[val_idx]
        y_tr, y_vl = y[train_idx], y[val_idx]

        scaler = fit_scaler(X_tr)
        X_tr_s = scaler.transform(X_tr).astype(np.float32)
        X_vl_s = scaler.transform(X_vl).astype(np.float32)

        model, _, _ = train_model(
            X_tr_s, y_tr, X_vl_s, y_vl,
            epochs, lr, batch_size, pos_weight, early_stop,
        )

        model.eval()
        with torch.no_grad():
            probs = model(torch.from_numpy(X_vl_s)).squeeze().numpy()
        preds = (probs >= 0.5).astype(int)
        labels = y_vl.astype(int)

        precisions.append(precision_score(labels, preds, zero_division=0))
        recalls.append(recall_score(labels, preds, zero_division=0))
        f1s.append(f1_score(labels, preds, zero_division=0))
        aucs.append(roc_auc_score(labels, probs))

    log.info("=== Cross-Validation Results (%d folds) ===", k)
    log.info("Precision : %.4f ± %.4f", np.mean(precisions), np.std(precisions))
    log.info("Recall    : %.4f ± %.4f", np.mean(recalls), np.std(recalls))
    log.info("F1        : %.4f ± %.4f", np.mean(f1s), np.std(f1s))
    log.info("AUC-ROC   : %.4f ± %.4f", np.mean(aucs), np.std(aucs))


def main() -> None:
    args = parse_args()

    log.info("Loading data from %s ...", args.data)
    X, y = load_csv(args.data)
    log.info("  %d samples, class balance: %.3f positive", len(X), y.mean())

    if args.pos_weight is None:
        positives = float(y.sum())
        negatives = float(len(y) - positives)
        args.pos_weight = (negatives / positives) if positives > 0 else 1.0
        log.info("  Auto pos_weight=%.4f", args.pos_weight)

    # --- Cross-validation path ---
    if args.cv > 0:
        log.info("Running %d-fold stratified cross-validation ...", args.cv)
        run_cross_validation(
            X, y,
            k=args.cv,
            epochs=args.epochs,
            lr=args.lr,
            batch_size=args.batch_size,
            pos_weight=args.pos_weight,
            early_stop=args.early_stop,
        )
        log.info("Retraining final model on 100%% of data ...")
        # For the final model we need a small held-out set to drive early stopping;
        # use 10% of the data as a validation proxy.
        from sklearn.model_selection import train_test_split
        X_tr, X_vl, y_tr, y_vl = train_test_split(
            X, y, test_size=0.10, random_state=42, stratify=y.astype(int)
        )
        scaler = fit_scaler(X_tr)
        X_tr_s = scaler.transform(X_tr).astype(np.float32)
        X_vl_s = scaler.transform(X_vl).astype(np.float32)
        model, best_loss, best_acc = train_model(
            X_tr_s, y_tr, X_vl_s, y_vl,
            args.epochs, args.lr, args.batch_size, args.pos_weight, args.early_stop,
        )
    else:
        # --- Single split path ---
        X_train, X_val, X_test, y_train, y_val, y_test = split_dataset(X, y)
        log.info(
            "  Split: %d train / %d val / %d test",
            len(X_train), len(X_val), len(X_test),
        )

        scaler = fit_scaler(X_train)
        X_train = scaler.transform(X_train).astype(np.float32)
        X_val = scaler.transform(X_val).astype(np.float32)

        log.info(
            "Training for %d epochs (lr=%s, batch=%d, early_stop=%d, pos_weight=%.1f)",
            args.epochs, args.lr, args.batch_size, args.early_stop, args.pos_weight,
        )
        model, best_loss, best_acc = train_model(
            X_train, y_train, X_val, y_val,
            args.epochs, args.lr, args.batch_size, args.pos_weight, args.early_stop,
        )

    log.info("Final best val_loss=%.4f  val_acc=%.4f", best_loss, best_acc)

    # Ensure output directories exist
    Path(args.model_out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.scaler_out).parent.mkdir(parents=True, exist_ok=True)

    torch.save(model.state_dict(), args.model_out)
    save_scaler(scaler, args.scaler_out)
    log.info("Model saved  -> %s", args.model_out)
    log.info("Scaler saved -> %s", args.scaler_out)

    # --- Compute optimal detection threshold ---
    import json as _json
    from sklearn.metrics import precision_recall_curve, f1_score as _f1

    # CV path uses the held-out validation set; single-split uses the test set
    if 'X_test' not in dir():
        X_test, y_test = X_vl, y_vl

    X_test_scaled = scaler.transform(X_test).astype(np.float32)
    model.eval()
    with torch.no_grad():
        test_probs = torch.sigmoid(
            model(torch.tensor(X_test_scaled))
        ).squeeze().numpy()

    precisions, recalls, thresholds = precision_recall_curve(y_test.astype(int), test_probs)
    # F1 at each threshold (precisions/recalls have one extra entry)
    f1s = 2 * precisions[:-1] * recalls[:-1] / (precisions[:-1] + recalls[:-1] + 1e-9)
    best_idx = int(np.argmax(f1s))
    optimal_threshold = float(thresholds[best_idx])
    optimal_f1 = float(f1s[best_idx])
    test_preds = (test_probs >= optimal_threshold).astype(int)
    test_acc = float((test_preds == y_test.astype(int)).mean())

    log.info(
        "Test set  — optimal threshold=%.4f  F1=%.4f  acc=%.4f",
        optimal_threshold, optimal_f1, test_acc,
    )

    threshold_path = Path(args.model_out).parent / "threshold.json"
    threshold_data = {
        "threshold": round(optimal_threshold, 4),
        "f1": round(optimal_f1, 4),
        "test_acc": round(test_acc, 4),
        "n_test": int(len(y_test)),
    }
    threshold_path.write_text(_json.dumps(threshold_data, indent=2))
    log.info("Threshold saved -> %s  (%.4f)", threshold_path, optimal_threshold)


if __name__ == "__main__":
    main()
