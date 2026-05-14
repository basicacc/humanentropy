"""
Evaluation script for HumanEntropyClassifier.

Usage:
    python evaluate.py --data data/flows.csv --model models/classifier.pt --scaler models/scaler.pkl
    python evaluate.py --data data/flows.csv --model models/classifier.pt --scaler models/scaler.pkl --shap
    python evaluate.py --data data/flows.csv --model models/classifier.pt --scaler models/scaler.pkl \\
        --shap --ensemble models/ensemble.pkl --out results/eval.json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import numpy as np
import torch
from sklearn.metrics import (
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)

_ROOT = Path(__file__).resolve().parents[2]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from src.engine.classifier import FEATURE_ORDER, HumanEntropyClassifier  # noqa: E402
from src.engine.heuristics import THRESHOLDS, heuristic_check  # noqa: E402
from src.training.dataset import load_csv, load_scaler, split_dataset  # noqa: E402


# ---------------------------------------------------------------------------
# Argument parsing
# ---------------------------------------------------------------------------

def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Evaluate HumanEntropyClassifier")
    p.add_argument("--data", required=True, help="Path to feature CSV")
    p.add_argument(
        "--model",
        default="models/classifier.pt",
        help="Path to model state_dict .pt file",
    )
    p.add_argument(
        "--scaler",
        default="models/scaler.pkl",
        help="Path to fitted scaler .pkl file",
    )
    p.add_argument(
        "--shap",
        action="store_true",
        help="Run SHAP feature importance analysis on the test set",
    )
    p.add_argument(
        "--ensemble",
        default=None,
        metavar="PATH",
        help=(
            "Path to ensemble.pkl (optional). If provided, use the XGBoost "
            "component for SHAP via TreeExplainer (more interpretable)."
        ),
    )
    p.add_argument(
        "--out",
        default=None,
        metavar="PATH",
        help="If provided, save full evaluation results as JSON to this path.",
    )
    p.add_argument(
        "--split",
        action="store_true",
        help=(
            "Apply the training-style 70/15/15 split to the provided CSV and "
            "evaluate only on the held-out test partition. By default, the "
            "full provided CSV is evaluated."
        ),
    )
    p.add_argument(
        "--threshold",
        type=float,
        default=0.5,
        help="Decision threshold for positive classification (default: 0.5).",
    )
    p.add_argument(
        "--sweep",
        action="store_true",
        help="Print metrics at several thresholds to help choose an operating point.",
    )
    p.add_argument(
        "--permutation-importance",
        action="store_true",
        help="Run permutation importance analysis (no extra deps, saves to results/feature_importance.json).",
    )
    return p.parse_args()


# ---------------------------------------------------------------------------
# Helper: load full CSV rows so we can access channel/mode columns
# ---------------------------------------------------------------------------

def load_csv_full(path: str):
    """Return (X, y, rows) where rows is the raw list of DictReader dicts."""
    import csv
    from src.training.dataset import FEATURE_COLS, LABEL_COL

    rows = []
    with open(path, newline="") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            rows.append(row)

    if not rows:
        raise ValueError(f"CSV is empty: {path}")

    X = np.array(
        [[float(r[col]) for col in FEATURE_COLS] for r in rows],
        dtype=np.float32,
    )
    y = np.array([float(r[LABEL_COL]) for r in rows], dtype=np.float32)
    return X, y, rows


def threshold_metrics(y_true: np.ndarray, probs: np.ndarray, threshold: float) -> dict:
    preds = (probs >= threshold).astype(int)
    precision = precision_score(y_true, preds, zero_division=0)
    recall = recall_score(y_true, preds, zero_division=0)
    f1 = f1_score(y_true, preds, zero_division=0)
    tn = int(((preds == 0) & (y_true == 0)).sum())
    fp = int(((preds == 1) & (y_true == 0)).sum())
    tp = int(((preds == 1) & (y_true == 1)).sum())
    fn = int(((preds == 0) & (y_true == 1)).sum())
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    return {
        "threshold": threshold,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "fpr": fpr,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "preds": preds,
    }


def print_threshold_sweep(y_true: np.ndarray, probs: np.ndarray) -> list[dict]:
    thresholds = [0.5, 0.7, 0.8, 0.9, 0.95, 0.99]
    rows = []
    print("\n--- Threshold Sweep ---")
    print("  thr    precision  recall    f1        fpr       tp   fp   fn")
    for thr in thresholds:
        metrics = threshold_metrics(y_true, probs, thr)
        rows.append({k: v for k, v in metrics.items() if k != "preds"})
        print(
            f"  {thr:0.2f}   {metrics['precision']:.4f}     {metrics['recall']:.4f}    "
            f"{metrics['f1']:.4f}    {metrics['fpr']:.6f}   {metrics['tp']:3d}  {metrics['fp']:3d}  {metrics['fn']:3d}"
        )
    return rows


# ---------------------------------------------------------------------------
# Per-protocol breakdown
# ---------------------------------------------------------------------------

def per_group_metrics(
    y_true: np.ndarray,
    preds: np.ndarray,
    group_values,
    group_name: str,
) -> dict:
    """Compute and print P/R/F1 for each distinct value in group_values."""
    unique = sorted(set(group_values))
    results = {}
    print(f"\n--- Per-{group_name} Breakdown ---")
    for val in unique:
        mask = np.array([g == val for g in group_values])
        y_g = y_true[mask]
        p_g = preds[mask]
        if len(y_g) == 0:
            continue
        prec = precision_score(y_g, p_g, zero_division=0)
        rec = recall_score(y_g, p_g, zero_division=0)
        f1 = f1_score(y_g, p_g, zero_division=0)
        tp = int(((p_g == 1) & (y_g == 1)).sum())
        fp = int(((p_g == 1) & (y_g == 0)).sum())
        tn = int(((p_g == 0) & (y_g == 0)).sum())
        fn = int(((p_g == 0) & (y_g == 1)).sum())
        print(
            f"  {group_name}={val:12s}  n={len(y_g):5d}  "
            f"P={prec:.4f}  R={rec:.4f}  F1={f1:.4f}  "
            f"TP={tp}  FP={fp}  TN={tn}  FN={fn}"
        )
        results[val] = {
            "n": int(len(y_g)),
            "precision": prec, "recall": rec, "f1": f1,
            "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        }
    return results


# ---------------------------------------------------------------------------
# Per-channel confusion matrix
# ---------------------------------------------------------------------------

def per_channel_confusion(
    y_true: np.ndarray,
    preds: np.ndarray,
    channels,
) -> dict:
    """Print TP/FP/TN/FN for each channel type."""
    unique = sorted(set(channels))
    results = {}
    print("\n--- Per-Channel Confusion Matrix ---")
    print(f"  {'Channel':<14}  {'TP':>6}  {'FP':>6}  {'TN':>6}  {'FN':>6}")
    for ch in unique:
        mask = np.array([c == ch for c in channels])
        y_g = y_true[mask]
        p_g = preds[mask]
        tp = int(((p_g == 1) & (y_g == 1)).sum())
        fp = int(((p_g == 1) & (y_g == 0)).sum())
        tn = int(((p_g == 0) & (y_g == 0)).sum())
        fn = int(((p_g == 0) & (y_g == 1)).sum())
        print(f"  {ch:<14}  {tp:>6}  {fp:>6}  {tn:>6}  {fn:>6}")
        results[ch] = {"tp": tp, "fp": fp, "tn": tn, "fn": fn}
    return results


# ---------------------------------------------------------------------------
# Layer contribution stats — fixed to use real heuristic thresholds
# ---------------------------------------------------------------------------

def layer3_simulation(
    X_test_unscaled: np.ndarray,
    y_test: np.ndarray,
    rows_meta: list | None = None,
    threshold: float = 0.01,
    consecutive_required: int = 3,
    window_gap_seconds: float = 50.0,
) -> dict:
    """Simulate Layer 3 evaluation offline by replaying feature sequences.

    Groups test rows into virtual flows by (channel, mode) so that mixed-mode
    data doesn't break each other's consecutive chains. Each group is treated
    as one persistent flow arriving over time.

    A flow is "caught" by Layer 3 if ANY window in its sequence triggers FLAGGED.
    Returns TP, FP, flagged count, per-group results, and flow count.
    """
    import sys
    from collections import defaultdict
    from pathlib import Path
    _ROOT = Path(__file__).resolve().parents[2]
    if str(_ROOT) not in sys.path:
        sys.path.insert(0, str(_ROOT))
    from src.engine.second_order import SecondOrderMonitor

    # Build group labels: (channel, mode) if available, else (label,)
    if rows_meta:
        groups = [
            f"{r.get('channel', 'unknown')}_{r.get('mode', 'unknown')}"
            for r in rows_meta
        ]
    else:
        groups = ["covert" if y == 1 else "benign" for y in y_test]

    # Collect indices per group
    group_indices = defaultdict(list)
    for i, g in enumerate(groups):
        group_indices[g].append(i)

    monitor = SecondOrderMonitor(
        threshold=threshold,
        consecutive_required=consecutive_required,
    )

    tp = 0
    fp = 0
    n_flows = 0
    per_group = {}

    for group_name, indices in sorted(group_indices.items()):
        n_flows += 1
        is_covert = any(y_test[i] == 1 for i in indices)
        flagged_this_flow = False
        windows_until_flag = None

        for seq_num, idx in enumerate(indices):
            row = X_test_unscaled[idx]
            feat = {name: float(row[j]) for j, name in enumerate(FEATURE_ORDER)}
            result = monitor.update(
                f"vflow_{group_name}",
                feat,
                float(seq_num) * window_gap_seconds,
            )
            if result == "FLAGGED" and not flagged_this_flow:
                flagged_this_flow = True
                windows_until_flag = seq_num + 1

        if flagged_this_flow:
            if is_covert:
                tp += 1
            else:
                fp += 1

        per_group[group_name] = {
            "n_windows": len(indices),
            "is_covert": is_covert,
            "flagged": flagged_this_flow,
            "windows_until_flag": windows_until_flag,
        }

    flagged = tp + fp
    covert_windows = int((y_test == 1).sum())
    benign_windows = int((y_test == 0).sum())

    print("\n--- Layer 3 Simulation (per virtual flow) ---")
    print(f"  threshold={threshold}  consecutive_required={consecutive_required}")
    print(f"  {'Group':<28}  {'Windows':>7}  {'Flagged':>8}  {'Windows→Flag':>13}")
    for g, res in sorted(per_group.items()):
        flag_str = f"YES (window #{res['windows_until_flag']})" if res["flagged"] else "no"
        covert_tag = " [covert]" if res["is_covert"] else ""
        print(f"  {g+covert_tag:<28}  {res['n_windows']:>7}  {flag_str:>8}")

    return {
        "tp": tp,
        "fp": fp,
        "flagged": flagged,
        "n_flows": n_flows,
        "threshold": threshold,
        "consecutive_required": consecutive_required,
        "covert_windows": covert_windows,
        "benign_windows": benign_windows,
        "per_group": per_group,
    }


def layer_contribution_stats(
    model: HumanEntropyClassifier,
    X_test_scaled: np.ndarray,
    X_test_unscaled: np.ndarray,
    y_test: np.ndarray,
    scaler,
    rows_meta: list | None = None,
) -> dict:
    """Print per-layer contribution stats using real heuristic thresholds.

    Layer 1 (heuristic): applies ``heuristic_check`` to each unscaled test
    sample, reconstructing the feature dict from the raw array.  This uses
    the same THRESHOLDS as the production engine.

    Layer 2 is the neural classifier.  Layer 3 requires live sliding-window
    data and cannot be evaluated offline.
    """
    # Layer 1 — real heuristic_check on unscaled features
    layer1_flags = np.zeros(len(X_test_unscaled), dtype=bool)
    for i, row in enumerate(X_test_unscaled):
        feat = {name: float(row[j]) for j, name in enumerate(FEATURE_ORDER)}
        verdict, _ = heuristic_check(feat)
        layer1_flags[i] = verdict == "SUSPICIOUS"

    l1_tp = int(((layer1_flags) & (y_test == 1)).sum())
    l1_fp = int(((layer1_flags) & (y_test == 0)).sum())
    l1_total = int(layer1_flags.sum())

    # Layer 2 — neural classifier
    model.eval()
    with torch.no_grad():
        probs_l2 = model(torch.from_numpy(X_test_scaled)).squeeze().numpy()
    preds_l2 = (probs_l2 >= 0.5).astype(int)

    l2_flags = preds_l2 == 1
    l2_tp = int(((l2_flags) & (y_test == 1)).sum())
    l2_fp = int(((l2_flags) & (y_test == 0)).sum())
    l2_total = int(l2_flags.sum())

    # Layer 3 — simulate temporal flow sequences grouped by (channel, mode)
    l3_results = layer3_simulation(X_test_unscaled, y_test, rows_meta=rows_meta)

    print("\n--- Per-Layer Contribution ---")
    print(
        f"  Active THRESHOLDS: cv<{THRESHOLDS['cv']}  "
        f"payload_entropy<{THRESHOLDS['payload_entropy']}  "
        f"second_order_var<{THRESHOLDS['second_order_var']}"
    )
    print(f"  Layer 1 (heuristic)        : {l1_total:4d} flagged  |  TP={l1_tp}  FP={l1_fp}")
    print(f"  Layer 2 (neural classifier): {l2_total:4d} flagged  |  TP={l2_tp}  FP={l2_fp}")
    print(
        f"  Layer 3 (second-order sim) : {l3_results['flagged']:4d} flagged  |  "
        f"TP={l3_results['tp']}  FP={l3_results['fp']}  "
        f"(simulated: {l3_results['n_flows']} virtual flows, "
        f"threshold={l3_results['threshold']:.4f})"
    )

    return {
        "layer1": {"flagged": l1_total, "tp": l1_tp, "fp": l1_fp},
        "layer2": {"flagged": l2_total, "tp": l2_tp, "fp": l2_fp},
        "layer3": l3_results,
    }


# ---------------------------------------------------------------------------
# SHAP analysis
# ---------------------------------------------------------------------------

def permutation_importance(
    model: HumanEntropyClassifier,
    X_test_scaled: np.ndarray,
    y_test: np.ndarray,
    feature_names: list[str],
    n_repeats: int = 10,
) -> dict:
    """Compute permutation importance: shuffle each feature and measure AUC drop.

    Returns a dict mapping feature name -> mean AUC decrease (higher = more important).
    Also saves to results/feature_importance.json.
    """
    model.eval()
    X_tensor = torch.from_numpy(X_test_scaled)

    with torch.no_grad():
        baseline_probs = model(X_tensor).squeeze().numpy()
    baseline_auc = roc_auc_score(y_test, baseline_probs)

    importances = {}
    rng = np.random.default_rng(seed=42)

    print(f"\n--- Permutation Importance (baseline AUC={baseline_auc:.4f}, {n_repeats} repeats) ---")

    for i, name in enumerate(feature_names):
        drops = []
        for _ in range(n_repeats):
            X_perm = X_test_scaled.copy()
            X_perm[:, i] = rng.permutation(X_perm[:, i])
            with torch.no_grad():
                perm_probs = model(torch.from_numpy(X_perm)).squeeze().numpy()
            perm_auc = roc_auc_score(y_test, perm_probs)
            drops.append(baseline_auc - perm_auc)
        mean_drop = float(np.mean(drops))
        std_drop = float(np.std(drops))
        importances[name] = {"mean_auc_drop": mean_drop, "std": std_drop}

    ranked = sorted(importances.items(), key=lambda t: t[1]["mean_auc_drop"], reverse=True)
    for rank, (name, vals) in enumerate(ranked, start=1):
        print(f"  {rank:2d}. {name:<22}  AUC drop = {vals['mean_auc_drop']:+.6f} +/- {vals['std']:.6f}")

    # Save to results/
    out = {
        "baseline_auc": baseline_auc,
        "n_repeats": n_repeats,
        "features": {name: vals for name, vals in ranked},
    }
    out_path = Path("results/feature_importance.json")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "w") as f:
        json.dump(out, f, indent=2)
    print(f"\n  Saved to {out_path}")

    return {name: vals["mean_auc_drop"] for name, vals in ranked}


def shap_analysis(
    model: HumanEntropyClassifier,
    X_test_scaled: np.ndarray,
    feature_names: list[str],
    n_samples: int = 200,
    ensemble=None,
) -> dict:
    """Compute and print SHAP-based feature importance.

    If *ensemble* is provided and contains an XGBoost component, uses
    ``shap.TreeExplainer`` on that component (faster and more interpretable).
    Otherwise, uses ``shap.GradientExplainer`` on the neural network.

    Parameters
    ----------
    model       : the HumanEntropyClassifier (NN)
    X_test_scaled : full scaled test set (float32 numpy array)
    feature_names : ordered list of feature names
    n_samples   : number of test samples to subsample for speed
    ensemble    : optional loaded ensemble object (expects .estimators_ or
                  similar XGBoost-accessible attribute)

    Returns a dict mapping feature name → mean |SHAP value|.
    """
    try:
        import shap
    except ImportError:
        print("\n[SHAP] shap package not installed — skipping (pip install shap)")
        return {}

    rng = np.random.default_rng(seed=42)
    idx = rng.choice(len(X_test_scaled), size=min(n_samples, len(X_test_scaled)), replace=False)
    X_sample = X_test_scaled[idx]

    shap_vals = None

    # Try TreeExplainer path via ensemble XGBoost component
    if ensemble is not None:
        xgb_model = None
        # Support common ensemble patterns: list of estimators, or a dict
        if hasattr(ensemble, "estimators_"):
            for est in ensemble.estimators_:
                try:
                    import xgboost as xgb  # noqa: F401
                    if isinstance(est, xgb.XGBClassifier):
                        xgb_model = est
                        break
                except ImportError:
                    pass
        elif hasattr(ensemble, "xgb") and ensemble.xgb is not None:
            xgb_model = ensemble.xgb

        if xgb_model is not None:
            print("\n[SHAP] Using TreeExplainer on XGBoost ensemble component ...")
            explainer = shap.TreeExplainer(xgb_model)
            shap_vals = explainer.shap_values(X_sample)
        else:
            print(
                "\n[SHAP] Ensemble provided but no XGBoost component found — "
                "falling back to GradientExplainer on NN ..."
            )

    if shap_vals is None:
        print("\n[SHAP] Using GradientExplainer on neural network ...")
        model.eval()
        # GradientExplainer needs a background dataset — use the sample itself
        background = torch.from_numpy(X_sample[:50])
        X_tensor = torch.from_numpy(X_sample)

        # Wrap model to return logits for SHAP (avoids saturation issues with Sigmoid)
        class _LogitsWrapper(torch.nn.Module):
            def __init__(self, m):
                super().__init__()
                self._m = m
            def forward(self, x):
                return self._m.logits(x)

        wrapped = _LogitsWrapper(model)
        explainer = shap.GradientExplainer(wrapped, background)
        shap_vals = explainer.shap_values(X_tensor)
        if isinstance(shap_vals, list):
            shap_vals = shap_vals[0]
        if isinstance(shap_vals, torch.Tensor):
            shap_vals = shap_vals.detach().numpy()

    shap_vals = np.array(shap_vals).squeeze()  # remove trailing output dim if present
    if shap_vals.ndim == 1:
        shap_vals = shap_vals.reshape(1, -1)
    mean_abs = np.abs(shap_vals).mean(axis=0).flatten()
    ranked = sorted(zip(feature_names, mean_abs.tolist()), key=lambda t: t[1], reverse=True)

    print("\n[SHAP] Feature importance (mean |SHAP value|) — ranked:")
    for rank, (name, score) in enumerate(ranked, start=1):
        print(f"  {rank:2d}. {name:<22}  {score:.6f}")

    return {name: score for name, score in ranked}


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> None:
    args = parse_args()

    print(f"Loading data from {args.data} ...")
    X, y, rows = load_csv_full(args.data)

    # Detect optional metadata columns
    has_channel = rows and "channel" in rows[0]
    has_mode = rows and "mode" in rows[0]

    if args.split:
        _, _, X_test_raw, _, _, y_test = split_dataset(X, y)
        print(f"  Test set: {len(X_test_raw)} samples (held-out split)")

        # Reconstruct matching metadata for test split using same seed
        rng = np.random.default_rng(42)
        idx = rng.permutation(len(X))
        n = len(X)
        n_train = int(n * 0.7)
        n_val = int(n * 0.15)
        test_idx = idx[n_train + n_val:]

        channels_test = [rows[i].get("channel", "unknown") for i in test_idx] if has_channel else None
        modes_test = [rows[i].get("mode", "unknown") for i in test_idx] if has_mode else None
    else:
        X_test_raw = X
        y_test = y
        print(f"  Test set: {len(X_test_raw)} samples (full input)")
        channels_test = [row.get("channel", "unknown") for row in rows] if has_channel else None
        modes_test = [row.get("mode", "unknown") for row in rows] if has_mode else None

    scaler = load_scaler(args.scaler)
    X_test_scaled = scaler.transform(X_test_raw).astype(np.float32)

    model = HumanEntropyClassifier()
    state = torch.load(args.model, map_location="cpu", weights_only=True)
    model.load_state_dict(state)
    model.eval()

    with torch.no_grad():
        probs = model(torch.from_numpy(X_test_scaled)).squeeze().numpy()

    metrics = threshold_metrics(y_test, probs, args.threshold)
    preds = metrics.pop("preds")

    precision = metrics["precision"]
    recall = metrics["recall"]
    f1 = metrics["f1"]
    roc_auc = roc_auc_score(y_test, probs)

    tn = metrics["tn"]
    fp = metrics["fp"]
    tp = metrics["tp"]
    fn = metrics["fn"]
    fpr = metrics["fpr"]

    print("\n--- Evaluation Results ---")
    print(f"  Precision : {precision:.4f}")
    print(f"  Recall    : {recall:.4f}")
    print(f"  F1        : {f1:.4f}")
    print(f"  FPR       : {fpr:.4f}")
    print(f"  ROC-AUC   : {roc_auc:.4f}")
    print(f"  TP={tp}  FP={fp}  TN={tn}  FN={fn}")

    results: dict = {
        "overall": {
            "threshold": args.threshold,
            "precision": precision, "recall": recall, "f1": f1,
            "fpr": fpr, "roc_auc": roc_auc,
            "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        }
    }

    if args.sweep:
        results["threshold_sweep"] = print_threshold_sweep(y_test, probs)

    # Per-channel breakdown
    if has_channel:
        ch_metrics = per_group_metrics(y_test, preds, channels_test, "channel")
        ch_confusion = per_channel_confusion(y_test, preds, channels_test)
        results["per_channel"] = ch_metrics
        results["per_channel_confusion"] = ch_confusion
    else:
        print("\n[info] No 'channel' column found — skipping per-channel breakdown.")

    # Per-mode breakdown (evasion degradation)
    if has_mode:
        mode_metrics = per_group_metrics(y_test, preds, modes_test, "mode")
        results["per_mode"] = mode_metrics
    else:
        print("[info] No 'mode' column found — skipping per-mode breakdown.")

    # Layer contribution stats — pass row metadata for Layer 3 simulation
    test_rows_meta = None
    if args.split:
        rng = np.random.default_rng(42)
        idx = rng.permutation(len(X))
        n = len(X)
        n_train = int(n * 0.7)
        n_val = int(n * 0.15)
        test_idx = idx[n_train + n_val:]
        test_rows_meta = [rows[i] for i in test_idx]
    else:
        test_rows_meta = rows

    layer_stats = layer_contribution_stats(
        model, X_test_scaled, X_test_raw, y_test, scaler, rows_meta=test_rows_meta
    )
    results["layer_contribution"] = layer_stats

    # Permutation importance
    if args.permutation_importance:
        perm_scores = permutation_importance(
            model, X_test_scaled, y_test, FEATURE_ORDER, n_repeats=10
        )
        results["permutation_importance"] = perm_scores

    # SHAP analysis
    if args.shap:
        ensemble = None
        if args.ensemble:
            import pickle
            with open(args.ensemble, "rb") as fh:
                ensemble = pickle.load(fh)
            print(f"[SHAP] Loaded ensemble from {args.ensemble}")

        shap_scores = shap_analysis(
            model, X_test_scaled, FEATURE_ORDER, n_samples=200, ensemble=ensemble
        )
        results["shap_importance"] = shap_scores

    # Save JSON output
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        with open(out_path, "w") as fh:
            json.dump(results, fh, indent=2)
        print(f"\nResults saved to {args.out}")


if __name__ == "__main__":
    main()
