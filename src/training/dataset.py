"""
Dataset utilities for HumanEntropy training pipeline.

CSV column order: iat_mean, iat_var, cv, payload_entropy, payload_var,
                  second_order_var, dir_ratio, burst_coeff,
                  destination_entropy, new_destination_ratio, per_dst_cv, label
"""

from __future__ import annotations

import pickle
from typing import Tuple

import numpy as np
from sklearn.preprocessing import StandardScaler

FEATURE_COLS = [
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
LABEL_COL = "label"


def load_csv(path: str) -> Tuple[np.ndarray, np.ndarray]:
    """Load feature CSV and return (X, y).

    The CSV must contain columns matching FEATURE_COLS plus a label column.
    A header row is expected; columns may appear in any order.

    Returns
    -------
    X : np.ndarray, shape (n_samples, 11), dtype float32
    y : np.ndarray, shape (n_samples,), dtype float32
    """
    import csv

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
    return X, y


def split_dataset(
    X: np.ndarray,
    y: np.ndarray,
    train: float = 0.7,
    val: float = 0.15,
    test: float = 0.15,
    seed: int = 42,
) -> Tuple[
    np.ndarray, np.ndarray, np.ndarray, np.ndarray, np.ndarray, np.ndarray
]:
    """Randomly split (X, y) into train / val / test partitions.

    Parameters
    ----------
    train, val, test : proportions that must sum to 1.0

    Returns
    -------
    X_train, X_val, X_test, y_train, y_val, y_test
    """
    assert abs(train + val + test - 1.0) < 1e-6, "Proportions must sum to 1.0"

    rng = np.random.default_rng(seed)
    idx = rng.permutation(len(X))

    n = len(X)
    n_train = int(n * train)
    n_val = int(n * val)

    train_idx = idx[:n_train]
    val_idx = idx[n_train : n_train + n_val]
    test_idx = idx[n_train + n_val :]

    return (
        X[train_idx], X[val_idx], X[test_idx],
        y[train_idx], y[val_idx], y[test_idx],
    )


def fit_scaler(X_train: np.ndarray) -> StandardScaler:
    """Fit a StandardScaler on X_train and return it."""
    scaler = StandardScaler()
    scaler.fit(X_train)
    return scaler


def save_scaler(scaler: StandardScaler, path: str) -> None:
    """Pickle scaler to path."""
    with open(path, "wb") as fh:
        pickle.dump(scaler, fh)


def load_scaler(path: str) -> StandardScaler:
    """Load a pickled StandardScaler from path."""
    with open(path, "rb") as fh:
        return pickle.load(fh)
