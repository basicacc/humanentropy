"""
Synthetic training data generator for the HumanEntropy covert channel detector.

Generates labeled flow-feature vectors for:
  - Covert flows (label=1): 4 channel types × 3 evasion modes
  - Benign flows  (label=0): human traffic statistical model

Usage
-----
python generate.py --n-covert 5000 --n-benign 10000 \
                   --out data/processed/synthetic.csv --seed 42

Optional:
  --protocol doh websocket   # generate only specific channels
"""

from __future__ import annotations

import argparse
import csv
import os
import sys
from typing import Callable, Iterator

import numpy as np

# ---------------------------------------------------------------------------
# Column definitions (must match dataset.py FEATURE_COLS order)
# ---------------------------------------------------------------------------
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
ALL_COLS = FEATURE_COLS + ["label", "channel", "mode"]

# Physical plausibility clips applied after noise injection
CLIP_RANGES = {
    "iat_mean":              (1e-4, None),
    "iat_var":               (0.0,  None),
    "cv":                    (1e-6, None),
    "payload_entropy":       (0.0,  None),
    "payload_var":           (0.0,  None),
    "second_order_var":      (0.0,  None),
    "dir_ratio":             (0.0,  None),
    "burst_coeff":           (1.0,  None),
    "destination_entropy":   (0.0,  None),
    "new_destination_ratio": (0.0,  1.0),
    "per_dst_cv":            (0.0,  None),
}

NOISE_SIGMA = 0.01  # 1 % of value


# ---------------------------------------------------------------------------
# Helper samplers
# ---------------------------------------------------------------------------

def _u(rng: np.random.Generator, lo: float, hi: float, n: int) -> np.ndarray:
    """Uniform samples in [lo, hi]."""
    return rng.uniform(lo, hi, size=n)


def _logu(rng: np.random.Generator, lo: float, hi: float, n: int) -> np.ndarray:
    """Log-uniform samples in [lo, hi]."""
    return np.exp(rng.uniform(np.log(lo), np.log(hi), size=n))


def _add_noise(rng: np.random.Generator, arr: np.ndarray) -> np.ndarray:
    """Add Gaussian noise scaled to 1 % of each value."""
    noise = rng.normal(0.0, NOISE_SIGMA * np.abs(arr))
    return arr + noise


def _clip(arr: np.ndarray, col: str) -> np.ndarray:
    lo, hi = CLIP_RANGES[col]
    return np.clip(arr, lo, hi)


def _apply_noise_and_clip(
    rng: np.random.Generator, vectors: dict[str, np.ndarray]
) -> dict[str, np.ndarray]:
    """Apply noise then clip for every feature column."""
    out = {}
    for col in FEATURE_COLS:
        noisy = _add_noise(rng, vectors[col])
        out[col] = _clip(noisy, col)
    return out


def _covert_profile(
    rng: np.random.Generator,
    n: int,
    *,
    iat_range: tuple[float, float],
    cv_range: tuple[float, float],
    entropy_range: tuple[float, float],
    payload_var_range: tuple[float, float],
    second_order_range: tuple[float, float],
    dir_ratio_range: tuple[float, float],
    burst_range: tuple[float, float],
    iat_var_scale_range: tuple[float, float],
) -> dict[str, np.ndarray]:
    """Generate a correlated covert profile rather than independent columns.

    The previous generator sampled each feature independently from fixed
    uniform ranges. That made modes overly separable and too clean. This
    version keeps the same coarse protocol/mode intuition but couples the
    features so timing regularity, payload variability, and burstiness move
    together in a more realistic way.
    """
    iat_mean = _logu(rng, *iat_range, n)
    cv = _u(rng, *cv_range, n)

    # iat_var should broadly follow (mu * cv)^2, not a disconnected range.
    iat_var = (iat_mean * cv) ** 2 * _u(rng, *iat_var_scale_range, n)

    payload_entropy = _u(rng, *entropy_range, n)
    payload_var = _logu(rng, *payload_var_range, n) * (1.2 - np.clip(payload_entropy / 6.0, 0.0, 0.9))

    burst_coeff = _u(rng, *burst_range, n)
    second_order_var = _logu(rng, *second_order_range, n) * (
        0.7 + 0.6 * np.clip(cv, 0.0, 2.0) + 0.05 * np.clip(burst_coeff - 1.0, 0.0, 20.0)
    )

    dir_ratio = _u(rng, *dir_ratio_range, n)

    # Covert channels typically talk to 1-2 destinations → low entropy
    destination_entropy = _u(rng, 0.0, 0.5, n)
    # C2 targets are usually not in baseline → high ratio
    new_destination_ratio = _u(rng, 0.6, 1.0, n)
    # Per-destination CV mirrors the overall CV (single target = same regularity)
    per_dst_cv = cv * _u(rng, 0.8, 1.2, n)

    return {
        "iat_mean": iat_mean,
        "iat_var": iat_var,
        "cv": cv,
        "payload_entropy": payload_entropy,
        "payload_var": payload_var,
        "second_order_var": second_order_var,
        "dir_ratio": dir_ratio,
        "burst_coeff": burst_coeff,
        "destination_entropy": destination_entropy,
        "new_destination_ratio": new_destination_ratio,
        "per_dst_cv": per_dst_cv,
    }


def _benign_profile(
    rng: np.random.Generator,
    n: int,
    *,
    iat_range: tuple[float, float],
    cv_range: tuple[float, float],
    entropy_range: tuple[float, float],
    payload_var_range: tuple[float, float],
    second_order_range: tuple[float, float],
    dir_ratio_range: tuple[float, float],
    burst_range: tuple[float, float],
) -> dict[str, np.ndarray]:
    """Generate one benign traffic subtype."""
    iat_mean = _logu(rng, *iat_range, n)
    cv = _u(rng, *cv_range, n)
    iat_var = (iat_mean * cv) ** 2 * _u(rng, 0.7, 1.4, n)
    payload_entropy = _u(rng, *entropy_range, n)
    payload_var = _logu(rng, *payload_var_range, n) * (0.8 + payload_entropy / 5.0)
    burst_coeff = _u(rng, *burst_range, n)
    second_order_var = _logu(rng, *second_order_range, n) * (
        0.8 + 0.7 * np.clip(cv, 0.0, 4.0) + 0.04 * np.clip(burst_coeff, 0.0, 20.0)
    )
    dir_ratio = _u(rng, *dir_ratio_range, n)

    # Per-window destination entropy: single-flow windows often talk to just
    # 1-2 IPs (dst_entropy≈0), mixed browsing windows hit many.
    destination_entropy = _u(rng, 0.0, 4.0, n)
    # Most destinations are in the org baseline → low new ratio, but
    # single-flow windows to known sites can also have 0.0
    new_destination_ratio = _u(rng, 0.0, 0.4, n)
    # Per-destination CV varies widely — single-flow can be low or high
    per_dst_cv = _u(rng, 0.0, 3.0, n)

    return {
        "iat_mean": iat_mean,
        "iat_var": iat_var,
        "cv": cv,
        "payload_entropy": payload_entropy,
        "payload_var": payload_var,
        "second_order_var": second_order_var,
        "dir_ratio": dir_ratio,
        "burst_coeff": burst_coeff,
        "destination_entropy": destination_entropy,
        "new_destination_ratio": new_destination_ratio,
        "per_dst_cv": per_dst_cv,
    }


# ---------------------------------------------------------------------------
# Covert flow generators
# ---------------------------------------------------------------------------

# --- DoH ---------------------------------------------------------------

def _gen_doh_normal(rng: np.random.Generator, n: int) -> dict[str, np.ndarray]:
    return _covert_profile(
        rng, n,
        iat_range=(2.5, 35.0),
        cv_range=(0.01, 0.06),
        entropy_range=(0.35, 0.85),
        payload_var_range=(2.0, 60.0),
        second_order_range=(1e-6, 8e-4),
        dir_ratio_range=(0.04, 0.16),
        burst_range=(1.0, 1.12),
        iat_var_scale_range=(0.5, 1.1),
    )


def _gen_doh_jitter(rng: np.random.Generator, n: int) -> dict[str, np.ndarray]:
    return _covert_profile(
        rng, n,
        iat_range=(2.5, 35.0),
        cv_range=(0.10, 0.40),
        entropy_range=(0.35, 0.9),
        payload_var_range=(3.0, 90.0),
        second_order_range=(1e-3, 2e-2),
        dir_ratio_range=(0.04, 0.18),
        burst_range=(1.05, 1.8),
        iat_var_scale_range=(0.8, 1.5),
    )


def _gen_doh_burst(rng: np.random.Generator, n: int) -> dict[str, np.ndarray]:
    return _covert_profile(
        rng, n,
        iat_range=(0.04, 0.9),
        cv_range=(0.08, 0.28),
        entropy_range=(0.35, 0.9),
        payload_var_range=(3.0, 120.0),
        second_order_range=(8e-5, 1.2e-2),
        dir_ratio_range=(0.04, 0.18),
        burst_range=(2.8, 9.0),
        iat_var_scale_range=(0.7, 1.3),
    )


def _gen_doh_random(rng: np.random.Generator, n: int) -> dict[str, np.ndarray]:
    return _covert_profile(
        rng, n,
        iat_range=(0.2, 45.0),
        cv_range=(0.35, 1.2),
        entropy_range=(0.45, 1.3),
        payload_var_range=(15.0, 300.0),
        second_order_range=(1e-2, 2e-1),
        dir_ratio_range=(0.05, 0.22),
        burst_range=(1.4, 6.0),
        iat_var_scale_range=(0.8, 1.6),
    )


# --- HTTPS -------------------------------------------------------------
# Same structure as DoH but payload_entropy slightly higher (0.4–0.75).

def _gen_https_normal(rng: np.random.Generator, n: int) -> dict[str, np.ndarray]:
    v = _gen_doh_normal(rng, n)
    v["payload_entropy"] = _u(rng, 0.55, 1.1, n)
    v["payload_var"] *= _u(rng, 1.4, 2.6, n)
    return v


def _gen_https_jitter(rng: np.random.Generator, n: int) -> dict[str, np.ndarray]:
    v = _gen_doh_jitter(rng, n)
    v["payload_entropy"] = _u(rng, 0.55, 1.15, n)
    v["payload_var"] *= _u(rng, 1.5, 3.0, n)
    return v


def _gen_https_burst(rng: np.random.Generator, n: int) -> dict[str, np.ndarray]:
    v = _gen_doh_burst(rng, n)
    v["payload_entropy"] = _u(rng, 0.55, 1.15, n)
    v["payload_var"] *= _u(rng, 1.5, 3.2, n)
    return v


def _gen_https_random(rng: np.random.Generator, n: int) -> dict[str, np.ndarray]:
    v = _gen_doh_random(rng, n)
    v["payload_entropy"] = _u(rng, 0.7, 1.5, n)
    v["payload_var"] *= _u(rng, 1.8, 3.8, n)
    return v


# --- WebSocket ---------------------------------------------------------
# payload_entropy even lower (0.2–0.5); burst_coeff near 1.0 in normal mode.

def _gen_websocket_normal(rng: np.random.Generator, n: int) -> dict[str, np.ndarray]:
    return _covert_profile(
        rng, n,
        iat_range=(2.0, 25.0),
        cv_range=(0.008, 0.045),
        entropy_range=(0.15, 0.45),
        payload_var_range=(1.0, 25.0),
        second_order_range=(1e-6, 4e-4),
        dir_ratio_range=(0.04, 0.14),
        burst_range=(1.0, 1.03),
        iat_var_scale_range=(0.45, 1.0),
    )


def _gen_websocket_jitter(rng: np.random.Generator, n: int) -> dict[str, np.ndarray]:
    return _covert_profile(
        rng, n,
        iat_range=(2.0, 25.0),
        cv_range=(0.09, 0.34),
        entropy_range=(0.15, 0.5),
        payload_var_range=(1.0, 35.0),
        second_order_range=(1e-3, 1.8e-2),
        dir_ratio_range=(0.04, 0.16),
        burst_range=(1.05, 1.7),
        iat_var_scale_range=(0.8, 1.45),
    )


def _gen_websocket_burst(rng: np.random.Generator, n: int) -> dict[str, np.ndarray]:
    return _covert_profile(
        rng, n,
        iat_range=(0.03, 0.8),
        cv_range=(0.07, 0.22),
        entropy_range=(0.15, 0.48),
        payload_var_range=(1.0, 45.0),
        second_order_range=(6e-5, 1e-2),
        dir_ratio_range=(0.04, 0.16),
        burst_range=(3.2, 10.0),
        iat_var_scale_range=(0.7, 1.3),
    )


def _gen_websocket_random(rng: np.random.Generator, n: int) -> dict[str, np.ndarray]:
    return _covert_profile(
        rng, n,
        iat_range=(0.15, 40.0),
        cv_range=(0.25, 1.0),
        entropy_range=(0.25, 0.9),
        payload_var_range=(8.0, 150.0),
        second_order_range=(5e-3, 1.4e-1),
        dir_ratio_range=(0.05, 0.18),
        burst_range=(1.4, 5.5),
        iat_var_scale_range=(0.85, 1.6),
    )


# --- ICMP --------------------------------------------------------------
# iat_mean shorter (0.5–5 s); payload_entropy very low (0.15–0.4).

def _gen_icmp_normal(rng: np.random.Generator, n: int) -> dict[str, np.ndarray]:
    return _covert_profile(
        rng, n,
        iat_range=(0.3, 8.0),
        cv_range=(0.01, 0.06),
        entropy_range=(0.08, 0.35),
        payload_var_range=(0.6, 10.0),
        second_order_range=(1e-6, 7e-4),
        dir_ratio_range=(0.04, 0.15),
        burst_range=(1.0, 1.12),
        iat_var_scale_range=(0.5, 1.1),
    )


def _gen_icmp_jitter(rng: np.random.Generator, n: int) -> dict[str, np.ndarray]:
    return _covert_profile(
        rng, n,
        iat_range=(0.3, 8.0),
        cv_range=(0.12, 0.42),
        entropy_range=(0.08, 0.38),
        payload_var_range=(0.8, 14.0),
        second_order_range=(1e-3, 2.2e-2),
        dir_ratio_range=(0.04, 0.16),
        burst_range=(1.05, 1.8),
        iat_var_scale_range=(0.8, 1.45),
    )


def _gen_icmp_burst(rng: np.random.Generator, n: int) -> dict[str, np.ndarray]:
    return _covert_profile(
        rng, n,
        iat_range=(0.08, 1.8),
        cv_range=(0.08, 0.24),
        entropy_range=(0.08, 0.38),
        payload_var_range=(0.8, 16.0),
        second_order_range=(6e-5, 1.2e-2),
        dir_ratio_range=(0.04, 0.16),
        burst_range=(3.0, 9.0),
        iat_var_scale_range=(0.7, 1.25),
    )


def _gen_icmp_random(rng: np.random.Generator, n: int) -> dict[str, np.ndarray]:
    return _covert_profile(
        rng, n,
        iat_range=(0.08, 10.0),
        cv_range=(0.25, 1.1),
        entropy_range=(0.12, 0.7),
        payload_var_range=(2.0, 40.0),
        second_order_range=(5e-3, 1.6e-1),
        dir_ratio_range=(0.05, 0.2),
        burst_range=(1.5, 6.0),
        iat_var_scale_range=(0.9, 1.6),
    )


# ---------------------------------------------------------------------------
# Variant generators — DoH with different record types
# ---------------------------------------------------------------------------

def _gen_doh_txt(rng, n, mode_gen):
    """DoH TXT record queries: longer subdomains, higher payload_var."""
    v = mode_gen(rng, n)
    v["payload_entropy"] = _u(rng, 0.6, 1.8, n)   # hex/longer payload
    v["payload_var"] *= _u(rng, 1.5, 3.5, n)
    v["dir_ratio"] = _u(rng, 0.02, 0.12, n)        # more one-directional
    return v

def _gen_doh_aaaa(rng, n, mode_gen):
    """DoH AAAA queries: shorter labels, very low entropy (hex-encoded)."""
    v = mode_gen(rng, n)
    v["payload_entropy"] = _u(rng, 0.2, 0.7, n)
    v["payload_var"] *= _u(rng, 0.5, 1.2, n)
    return v

# DoH TXT variants
def _gen_doh_txt_normal(rng, n): return _gen_doh_txt(rng, n, _gen_doh_normal)
def _gen_doh_txt_jitter(rng, n): return _gen_doh_txt(rng, n, _gen_doh_jitter)
def _gen_doh_txt_burst(rng, n):  return _gen_doh_txt(rng, n, _gen_doh_burst)
def _gen_doh_txt_random(rng, n): return _gen_doh_txt(rng, n, _gen_doh_random)

# DoH AAAA variants
def _gen_doh_aaaa_normal(rng, n): return _gen_doh_aaaa(rng, n, _gen_doh_normal)
def _gen_doh_aaaa_jitter(rng, n): return _gen_doh_aaaa(rng, n, _gen_doh_jitter)
def _gen_doh_aaaa_burst(rng, n):  return _gen_doh_aaaa(rng, n, _gen_doh_burst)
def _gen_doh_aaaa_random(rng, n): return _gen_doh_aaaa(rng, n, _gen_doh_random)


# ---------------------------------------------------------------------------
# HTTPS method variants
# ---------------------------------------------------------------------------

def _gen_https_cookie(rng, n, mode_gen):
    """Cookie-based: larger cookie header, higher entropy."""
    v = mode_gen(rng, n)
    v["payload_entropy"] = _u(rng, 0.8, 1.6, n)
    v["payload_var"] *= _u(rng, 2.0, 4.0, n)
    return v

def _gen_https_useragent(rng, n, mode_gen):
    """UA-based: embedded short token, mixed entropy."""
    v = mode_gen(rng, n)
    v["payload_entropy"] = _u(rng, 0.5, 1.1, n)
    v["payload_var"] *= _u(rng, 0.8, 2.0, n)
    return v

def _gen_https_path(rng, n, mode_gen):
    """Path-based: URL tokens, moderate entropy."""
    v = mode_gen(rng, n)
    v["payload_entropy"] = _u(rng, 0.4, 0.9, n)
    v["payload_var"] *= _u(rng, 1.0, 2.5, n)
    return v

def _gen_https_query(rng, n, mode_gen):
    """Query-param based: slightly larger requests."""
    v = mode_gen(rng, n)
    v["payload_entropy"] = _u(rng, 0.5, 1.2, n)
    v["payload_var"] *= _u(rng, 1.2, 2.8, n)
    return v

for _mode, _base in [("normal", _gen_https_normal), ("jitter", _gen_https_jitter),
                      ("burst", _gen_https_burst), ("random", _gen_https_random)]:
    globals()[f"_gen_https_cookie_{_mode}"]    = (lambda rng, n, b=_base: _gen_https_cookie(rng, n, b))
    globals()[f"_gen_https_useragent_{_mode}"] = (lambda rng, n, b=_base: _gen_https_useragent(rng, n, b))
    globals()[f"_gen_https_path_{_mode}"]      = (lambda rng, n, b=_base: _gen_https_path(rng, n, b))
    globals()[f"_gen_https_query_{_mode}"]     = (lambda rng, n, b=_base: _gen_https_query(rng, n, b))


# ---------------------------------------------------------------------------
# WebSocket frame-type variants
# ---------------------------------------------------------------------------

def _gen_ws_binary(rng, n, mode_gen):
    """Binary frames: very high entropy, variable sizes."""
    v = mode_gen(rng, n)
    v["payload_entropy"] = _u(rng, 2.5, 4.5, n)   # raw bytes = high entropy
    v["payload_var"] *= _u(rng, 2.0, 5.0, n)
    return v

def _gen_ws_ping(rng, n, mode_gen):
    """Ping/pong: tiny payloads (max 125B), very low variance."""
    v = mode_gen(rng, n)
    v["payload_entropy"] = _u(rng, 0.1, 0.5, n)
    v["payload_var"] = _logu(rng, 0.5, 10.0, n)
    v["burst_coeff"] = _u(rng, 1.0, 1.4, n)
    return v

for _mode, _base in [("normal", _gen_websocket_normal), ("jitter", _gen_websocket_jitter),
                      ("burst", _gen_websocket_burst), ("random", _gen_websocket_random)]:
    globals()[f"_gen_ws_binary_{_mode}"] = (lambda rng, n, b=_base: _gen_ws_binary(rng, n, b))
    globals()[f"_gen_ws_ping_{_mode}"]   = (lambda rng, n, b=_base: _gen_ws_ping(rng, n, b))


# ---------------------------------------------------------------------------
# ICMP payload-size variants
# ---------------------------------------------------------------------------

def _gen_icmp_small(rng, n, mode_gen):
    """Small payload (8B): very low payload_var."""
    v = mode_gen(rng, n)
    v["payload_var"] = _logu(rng, 0.1, 2.0, n)
    v["payload_entropy"] = _u(rng, 0.05, 0.25, n)
    return v

def _gen_icmp_large(rng, n, mode_gen):
    """Large payload (128B): higher payload_var."""
    v = mode_gen(rng, n)
    v["payload_var"] = _logu(rng, 5.0, 80.0, n)
    v["payload_entropy"] = _u(rng, 0.1, 0.5, n)
    return v

def _gen_icmp_variable(rng, n, mode_gen):
    """Variable payload size: high payload_var, high second_order_var."""
    v = mode_gen(rng, n)
    v["payload_var"] = _logu(rng, 1.0, 100.0, n)
    v["second_order_var"] *= _u(rng, 1.5, 3.0, n)
    return v

for _mode, _base in [("normal", _gen_icmp_normal), ("jitter", _gen_icmp_jitter),
                      ("burst", _gen_icmp_burst), ("random", _gen_icmp_random)]:
    globals()[f"_gen_icmp_small_{_mode}"]    = (lambda rng, n, b=_base: _gen_icmp_small(rng, n, b))
    globals()[f"_gen_icmp_large_{_mode}"]    = (lambda rng, n, b=_base: _gen_icmp_large(rng, n, b))
    globals()[f"_gen_icmp_variable_{_mode}"] = (lambda rng, n, b=_base: _gen_icmp_variable(rng, n, b))


# ---------------------------------------------------------------------------
# DNS-TXT exfil (new channel) — raw UDP, very low payload entropy
# ---------------------------------------------------------------------------

def _gen_dns_txt_normal(rng, n):
    return _covert_profile(rng, n,
        iat_range=(1.5, 20.0),
        cv_range=(0.01, 0.05),
        entropy_range=(0.05, 0.25),    # hex-encoded subdomains = very low entropy
        payload_var_range=(0.5, 8.0),  # fixed-size UDP DNS packets
        second_order_range=(1e-6, 5e-4),
        dir_ratio_range=(0.02, 0.10),
        burst_range=(1.0, 1.08),
        iat_var_scale_range=(0.5, 1.0),
    )

def _gen_dns_txt_jitter(rng, n):
    return _covert_profile(rng, n,
        iat_range=(1.5, 20.0),
        cv_range=(0.08, 0.35),
        entropy_range=(0.05, 0.28),
        payload_var_range=(0.5, 12.0),
        second_order_range=(5e-4, 1.5e-2),
        dir_ratio_range=(0.02, 0.12),
        burst_range=(1.04, 1.6),
        iat_var_scale_range=(0.8, 1.4),
    )

def _gen_dns_txt_burst(rng, n):
    return _covert_profile(rng, n,
        iat_range=(0.03, 0.6),
        cv_range=(0.06, 0.20),
        entropy_range=(0.05, 0.28),
        payload_var_range=(0.5, 15.0),
        second_order_range=(4e-5, 8e-3),
        dir_ratio_range=(0.02, 0.12),
        burst_range=(3.0, 10.0),
        iat_var_scale_range=(0.6, 1.2),
    )

def _gen_dns_txt_random(rng, n):
    return _covert_profile(rng, n,
        iat_range=(0.05, 30.0),
        cv_range=(0.25, 1.2),
        entropy_range=(0.05, 0.45),
        payload_var_range=(1.0, 50.0),
        second_order_range=(3e-3, 1.2e-1),
        dir_ratio_range=(0.02, 0.18),
        burst_range=(1.5, 7.0),
        iat_var_scale_range=(0.8, 1.6),
    )


# ---------------------------------------------------------------------------
# Data exfiltration — screenshots, audio, files, keylogger dumps
# Slow intervals, large variable payloads, unidirectional
# ---------------------------------------------------------------------------

def _gen_exfil_normal(rng, n):
    return _covert_profile(rng, n,
        iat_range=(10.0, 120.0),
        cv_range=(0.01, 0.15),
        entropy_range=(0.0, 0.4),
        payload_var_range=(1e6, 1e11),
        second_order_range=(1.0, 1e4),
        dir_ratio_range=(0.85, 1.0),
        burst_range=(1.0, 1.2),
        iat_var_scale_range=(0.5, 1.2),
    )

def _gen_exfil_jitter(rng, n):
    return _covert_profile(rng, n,
        iat_range=(10.0, 120.0),
        cv_range=(0.15, 0.50),
        entropy_range=(0.0, 0.5),
        payload_var_range=(1e6, 1e11),
        second_order_range=(10.0, 1e4),
        dir_ratio_range=(0.80, 1.0),
        burst_range=(1.05, 1.8),
        iat_var_scale_range=(0.8, 1.5),
    )

def _gen_exfil_burst(rng, n):
    return _covert_profile(rng, n,
        iat_range=(0.5, 30.0),
        cv_range=(0.10, 0.35),
        entropy_range=(0.0, 0.5),
        payload_var_range=(1e5, 1e10),
        second_order_range=(1.0, 5e3),
        dir_ratio_range=(0.75, 1.0),
        burst_range=(2.5, 8.0),
        iat_var_scale_range=(0.7, 1.3),
    )

def _gen_exfil_random(rng, n):
    return _covert_profile(rng, n,
        iat_range=(5.0, 300.0),
        cv_range=(0.30, 1.5),
        entropy_range=(0.0, 0.6),
        payload_var_range=(1e5, 1e11),
        second_order_range=(5.0, 1e4),
        dir_ratio_range=(0.70, 1.0),
        burst_range=(1.3, 6.0),
        iat_var_scale_range=(0.8, 1.6),
    )


# ---------------------------------------------------------------------------
# Slow beacon — long-interval C2 keepalives (30s–600s)
# ---------------------------------------------------------------------------

def _gen_slow_beacon_normal(rng, n):
    return _covert_profile(rng, n,
        iat_range=(30.0, 600.0),
        cv_range=(0.01, 0.08),
        entropy_range=(0.05, 0.35),
        payload_var_range=(1.0, 100.0),
        second_order_range=(1e-4, 0.05),
        dir_ratio_range=(0.04, 0.20),
        burst_range=(1.0, 1.1),
        iat_var_scale_range=(0.5, 1.1),
    )

def _gen_slow_beacon_jitter(rng, n):
    return _covert_profile(rng, n,
        iat_range=(30.0, 600.0),
        cv_range=(0.10, 0.45),
        entropy_range=(0.05, 0.4),
        payload_var_range=(1.0, 200.0),
        second_order_range=(1e-2, 0.5),
        dir_ratio_range=(0.04, 0.25),
        burst_range=(1.05, 1.8),
        iat_var_scale_range=(0.8, 1.5),
    )

def _gen_slow_beacon_random(rng, n):
    return _covert_profile(rng, n,
        iat_range=(15.0, 600.0),
        cv_range=(0.30, 1.3),
        entropy_range=(0.05, 0.6),
        payload_var_range=(5.0, 500.0),
        second_order_range=(0.05, 2.0),
        dir_ratio_range=(0.05, 0.30),
        burst_range=(1.3, 5.0),
        iat_var_scale_range=(0.8, 1.6),
    )


# ---------------------------------------------------------------------------
# Registry — original 16 + 48 variants + 4 dns_txt + 4 exfil + 3 slow_beacon = 75 total
# ---------------------------------------------------------------------------

COVERT_GENERATORS: dict[tuple[str, str], Callable[[np.random.Generator, int], dict[str, np.ndarray]]] = {
    # Original channels
    ("doh",       "normal"): _gen_doh_normal,
    ("doh",       "jitter"): _gen_doh_jitter,
    ("doh",       "burst"):  _gen_doh_burst,
    ("doh",       "random"): _gen_doh_random,
    ("https",     "normal"): _gen_https_normal,
    ("https",     "jitter"): _gen_https_jitter,
    ("https",     "burst"):  _gen_https_burst,
    ("https",     "random"): _gen_https_random,
    ("websocket", "normal"): _gen_websocket_normal,
    ("websocket", "jitter"): _gen_websocket_jitter,
    ("websocket", "burst"):  _gen_websocket_burst,
    ("websocket", "random"): _gen_websocket_random,
    ("icmp",      "normal"): _gen_icmp_normal,
    ("icmp",      "jitter"): _gen_icmp_jitter,
    ("icmp",      "burst"):  _gen_icmp_burst,
    ("icmp",      "random"): _gen_icmp_random,
    # DoH variants
    ("doh_txt",   "normal"): _gen_doh_txt_normal,
    ("doh_txt",   "jitter"): _gen_doh_txt_jitter,
    ("doh_txt",   "burst"):  _gen_doh_txt_burst,
    ("doh_txt",   "random"): _gen_doh_txt_random,
    ("doh_aaaa",  "normal"): _gen_doh_aaaa_normal,
    ("doh_aaaa",  "jitter"): _gen_doh_aaaa_jitter,
    ("doh_aaaa",  "burst"):  _gen_doh_aaaa_burst,
    ("doh_aaaa",  "random"): _gen_doh_aaaa_random,
    # HTTPS method variants
    ("https_cookie",    "normal"): globals()["_gen_https_cookie_normal"],
    ("https_cookie",    "jitter"): globals()["_gen_https_cookie_jitter"],
    ("https_cookie",    "burst"):  globals()["_gen_https_cookie_burst"],
    ("https_cookie",    "random"): globals()["_gen_https_cookie_random"],
    ("https_useragent", "normal"): globals()["_gen_https_useragent_normal"],
    ("https_useragent", "jitter"): globals()["_gen_https_useragent_jitter"],
    ("https_useragent", "burst"):  globals()["_gen_https_useragent_burst"],
    ("https_useragent", "random"): globals()["_gen_https_useragent_random"],
    ("https_path",      "normal"): globals()["_gen_https_path_normal"],
    ("https_path",      "jitter"): globals()["_gen_https_path_jitter"],
    ("https_path",      "burst"):  globals()["_gen_https_path_burst"],
    ("https_path",      "random"): globals()["_gen_https_path_random"],
    ("https_query",     "normal"): globals()["_gen_https_query_normal"],
    ("https_query",     "jitter"): globals()["_gen_https_query_jitter"],
    ("https_query",     "burst"):  globals()["_gen_https_query_burst"],
    ("https_query",     "random"): globals()["_gen_https_query_random"],
    # WebSocket frame variants
    ("ws_binary", "normal"): globals()["_gen_ws_binary_normal"],
    ("ws_binary", "jitter"): globals()["_gen_ws_binary_jitter"],
    ("ws_binary", "burst"):  globals()["_gen_ws_binary_burst"],
    ("ws_binary", "random"): globals()["_gen_ws_binary_random"],
    ("ws_ping",   "normal"): globals()["_gen_ws_ping_normal"],
    ("ws_ping",   "jitter"): globals()["_gen_ws_ping_jitter"],
    ("ws_ping",   "burst"):  globals()["_gen_ws_ping_burst"],
    ("ws_ping",   "random"): globals()["_gen_ws_ping_random"],
    # ICMP size variants
    ("icmp_small",    "normal"): globals()["_gen_icmp_small_normal"],
    ("icmp_small",    "jitter"): globals()["_gen_icmp_small_jitter"],
    ("icmp_small",    "burst"):  globals()["_gen_icmp_small_burst"],
    ("icmp_small",    "random"): globals()["_gen_icmp_small_random"],
    ("icmp_large",    "normal"): globals()["_gen_icmp_large_normal"],
    ("icmp_large",    "jitter"): globals()["_gen_icmp_large_jitter"],
    ("icmp_large",    "burst"):  globals()["_gen_icmp_large_burst"],
    ("icmp_large",    "random"): globals()["_gen_icmp_large_random"],
    ("icmp_variable", "normal"): globals()["_gen_icmp_variable_normal"],
    ("icmp_variable", "jitter"): globals()["_gen_icmp_variable_jitter"],
    ("icmp_variable", "burst"):  globals()["_gen_icmp_variable_burst"],
    ("icmp_variable", "random"): globals()["_gen_icmp_variable_random"],
    # DNS-TXT exfil (new channel)
    ("dns_txt",   "normal"): _gen_dns_txt_normal,
    ("dns_txt",   "jitter"): _gen_dns_txt_jitter,
    ("dns_txt",   "burst"):  _gen_dns_txt_burst,
    ("dns_txt",   "random"): _gen_dns_txt_random,
    # Data exfiltration (screenshots, audio, files)
    ("exfil",     "normal"): _gen_exfil_normal,
    ("exfil",     "jitter"): _gen_exfil_jitter,
    ("exfil",     "burst"):  _gen_exfil_burst,
    ("exfil",     "random"): _gen_exfil_random,
    # Slow beacon (long-interval C2 keepalives)
    ("slow_beacon", "normal"): _gen_slow_beacon_normal,
    ("slow_beacon", "jitter"): _gen_slow_beacon_jitter,
    ("slow_beacon", "random"): _gen_slow_beacon_random,
}

ALL_CHANNELS = ["doh", "https", "websocket", "icmp",
                "doh_txt", "doh_aaaa",
                "https_cookie", "https_useragent", "https_path", "https_query",
                "ws_binary", "ws_ping",
                "icmp_small", "icmp_large", "icmp_variable",
                "dns_txt",
                "exfil", "slow_beacon"]
ALL_MODES    = ["normal", "jitter", "burst", "random"]


# ---------------------------------------------------------------------------
# Benign flow generator
# ---------------------------------------------------------------------------

def _gen_benign(rng: np.random.Generator, n: int) -> dict[str, np.ndarray]:
    """Mixture model for benign traffic subtypes.

    This stays labeled as channel=benign/mode=benign so it remains compatible
    with the existing pipeline, but the underlying rows come from several
    different benign behaviors instead of one oversized statistical blob.
    """
    subtype_profiles = [
        # Light browsing / documentation / search (small pages)
        dict(
            weight=0.18,
            iat_range=(0.4, 12.0),
            cv_range=(0.45, 2.4),
            entropy_range=(1.4, 3.8),
            payload_var_range=(3e2, 2e4),
            second_order_range=(0.04, 1.0),
            dir_ratio_range=(0.18, 0.72),
            burst_range=(2.0, 10.0),
        ),
        # Heavy web browsing (Wikipedia, news, forums — large mixed pages)
        dict(
            weight=0.14,
            iat_range=(0.5, 20.0),
            cv_range=(0.5, 3.0),
            entropy_range=(1.0, 3.5),
            payload_var_range=(1e6, 1e12),
            second_order_range=(0.05, 2.0),
            dir_ratio_range=(0.6, 1.0),
            burst_range=(1.5, 8.0),
        ),
        # Streaming / media consumption
        dict(
            weight=0.22,
            iat_range=(0.08, 4.0),
            cv_range=(0.18, 1.0),
            entropy_range=(1.2, 2.8),
            payload_var_range=(2e3, 6e4),
            second_order_range=(0.015, 0.35),
            dir_ratio_range=(0.05, 0.28),
            burst_range=(1.2, 4.5),
        ),
        # Social scrolling / mixed page bursts
        dict(
            weight=0.20,
            iat_range=(0.15, 8.0),
            cv_range=(0.7, 3.0),
            entropy_range=(1.5, 4.2),
            payload_var_range=(6e2, 2.5e4),
            second_order_range=(0.07, 1.6),
            dir_ratio_range=(0.12, 0.6),
            burst_range=(3.0, 14.0),
        ),
        # Background polling / updates / feeds
        dict(
            weight=0.16,
            iat_range=(2.0, 60.0),
            cv_range=(0.25, 1.6),
            entropy_range=(1.0, 3.2),
            payload_var_range=(1e2, 8e3),
            second_order_range=(0.01, 0.6),
            dir_ratio_range=(0.08, 0.5),
            burst_range=(1.4, 6.0),
        ),
        # Downloads / package activity
        dict(
            weight=0.08,
            iat_range=(0.03, 2.5),
            cv_range=(0.12, 0.8),
            entropy_range=(1.0, 2.4),
            payload_var_range=(5e3, 8e4),
            second_order_range=(0.008, 0.25),
            dir_ratio_range=(0.02, 0.2),
            burst_range=(1.1, 3.5),
        ),
        # Cloud uploads / backups (large files to known services)
        dict(
            weight=0.08,
            iat_range=(1.0, 60.0),
            cv_range=(0.3, 2.0),
            entropy_range=(1.0, 3.0),
            payload_var_range=(1e5, 1e10),
            second_order_range=(0.1, 50.0),
            dir_ratio_range=(0.6, 0.95),
            burst_range=(1.1, 4.0),
        ),
        # OS updates / heartbeats / periodic services
        dict(
            weight=0.06,
            iat_range=(10.0, 300.0),
            cv_range=(0.05, 0.5),
            entropy_range=(0.8, 2.5),
            payload_var_range=(1e2, 1e6),
            second_order_range=(0.01, 5.0),
            dir_ratio_range=(0.1, 0.6),
            burst_range=(1.0, 2.5),
        ),
        # Remote desktop / VNC / screen-share (one-directional, low entropy, fast)
        dict(
            weight=0.06,
            iat_range=(0.5, 5.0),
            cv_range=(0.2, 0.8),
            entropy_range=(0.0, 1.5),
            payload_var_range=(1e2, 1e7),
            second_order_range=(0.01, 1.0),
            dir_ratio_range=(0.85, 1.0),
            burst_range=(1.1, 2.5),
        ),
        # ICMP / keepalive / zero-payload probes
        dict(
            weight=0.04,
            iat_range=(1.0, 30.0),
            cv_range=(0.5, 2.5),
            entropy_range=(0.0, 0.3),
            payload_var_range=(1.0, 100.0),
            second_order_range=(0.001, 1.0),
            dir_ratio_range=(0.9, 1.0),
            burst_range=(1.0, 5.0),
        ),
    ]

    weights = np.array([p["weight"] for p in subtype_profiles], dtype=float)
    weights /= weights.sum()
    counts = rng.multinomial(n, weights)

    parts = []
    for profile, count in zip(subtype_profiles, counts):
        if count == 0:
            continue
        parts.append(_benign_profile(rng, count, **{k: v for k, v in profile.items() if k != "weight"}))

    if not parts:
        return _benign_profile(
            rng, n,
            iat_range=(0.4, 12.0),
            cv_range=(0.45, 2.4),
            entropy_range=(1.4, 3.8),
            payload_var_range=(3e2, 2e4),
            second_order_range=(0.04, 1.0),
            dir_ratio_range=(0.18, 0.72),
            burst_range=(2.0, 10.0),
        )

    merged = {col: np.concatenate([part[col] for part in parts]) for col in FEATURE_COLS}
    order = rng.permutation(len(next(iter(merged.values()))))
    return {col: merged[col][order] for col in FEATURE_COLS}


# ---------------------------------------------------------------------------
# Row iterator
# ---------------------------------------------------------------------------

def _iter_rows(
    rng: np.random.Generator,
    vectors: dict[str, np.ndarray],
    label: int,
    channel: str,
    mode: str,
) -> Iterator[dict]:
    n = len(next(iter(vectors.values())))
    for i in range(n):
        row: dict = {col: float(vectors[col][i]) for col in FEATURE_COLS}
        row["label"]   = label
        row["channel"] = channel
        row["mode"]    = mode
        yield row


# ---------------------------------------------------------------------------
# Main generation logic
# ---------------------------------------------------------------------------

def generate(
    n_covert: int,
    n_benign: int,
    seed: int,
    protocol_filter: list[str] | None,
    include_random: bool,
) -> list[dict]:
    rng = np.random.default_rng(seed)

    # Determine which (channel, mode) keys to generate
    active_keys = [
        (ch, mo) for (ch, mo) in COVERT_GENERATORS
        if (protocol_filter is None or ch in protocol_filter)
        and (include_random or mo != "random")
    ]

    if not active_keys:
        sys.exit(
            f"[generate] No matching channels for filter: {protocol_filter}. "
            f"Valid channels: {ALL_CHANNELS}"
        )

    n_modes = len(active_keys)
    # Distribute n_covert as evenly as possible across active modes
    base, remainder = divmod(n_covert, n_modes)
    counts = [base + (1 if i < remainder else 0) for i in range(n_modes)]

    rows: list[dict] = []

    # --- Covert ---
    for (channel, mode), n in zip(active_keys, counts):
        if n == 0:
            continue
        gen_fn = COVERT_GENERATORS[(channel, mode)]
        raw = gen_fn(rng, n)
        vectors = _apply_noise_and_clip(rng, raw)
        rows.extend(_iter_rows(rng, vectors, label=1, channel=channel, mode=mode))

    # --- Benign ---
    if n_benign > 0:
        raw = _gen_benign(rng, n_benign)
        vectors = _apply_noise_and_clip(rng, raw)
        rows.extend(_iter_rows(rng, vectors, label=0, channel="benign", mode="benign"))

    # Shuffle so covert and benign are interleaved
    indices = rng.permutation(len(rows))
    rows = [rows[i] for i in indices]

    return rows


# ---------------------------------------------------------------------------
# Summary table
# ---------------------------------------------------------------------------

def _print_summary(rows: list[dict]) -> None:
    from collections import Counter

    counts: Counter = Counter()
    for r in rows:
        key = (r["channel"], r["mode"], int(r["label"]))
        counts[key] += 1

    # Determine column widths
    header = f"{'Channel':<12}  {'Mode':<8}  {'Label':>5}  {'Count':>7}"
    sep = "-" * len(header)
    print()
    print("=== Generation Summary ===")
    print(header)
    print(sep)

    total_covert = 0
    total_benign = 0
    for (channel, mode, label) in sorted(counts):
        n = counts[(channel, mode, label)]
        print(f"{channel:<12}  {mode:<8}  {label:>5}  {n:>7}")
        if label == 1:
            total_covert += n
        else:
            total_benign += n

    print(sep)
    print(f"{'TOTAL covert':<12}  {'':8}  {'1':>5}  {total_covert:>7}")
    print(f"{'TOTAL benign':<12}  {'':8}  {'0':>5}  {total_benign:>7}")
    print(f"{'GRAND TOTAL':<12}  {'':8}  {'':>5}  {total_covert + total_benign:>7}")
    print()


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Generate synthetic training data for HumanEntropy."
    )
    parser.add_argument(
        "--n-covert",
        type=int,
        default=5000,
        metavar="N",
        help="Total covert samples (split evenly across active channel/mode combos).",
    )
    parser.add_argument(
        "--n-benign",
        type=int,
        default=10000,
        metavar="N",
        help="Total benign samples.",
    )
    parser.add_argument(
        "--out",
        type=str,
        default="data/processed/synthetic.csv",
        metavar="PATH",
        help="Output CSV path.",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=42,
        help="Random seed for reproducibility.",
    )
    parser.add_argument(
        "--protocol",
        nargs="+",
        choices=ALL_CHANNELS,
        metavar="CHANNEL",
        default=None,
        help=(
            "Generate only the specified channel(s). "
            f"Choices: {ALL_CHANNELS}. Default: all."
        ),
    )
    parser.add_argument(
        "--include-random",
        action="store_true",
        help="Include the harder 'random' covert evasion mode in synthetic generation.",
    )
    return parser.parse_args()


def main() -> None:
    args = _parse_args()

    # Ensure output directory exists
    out_dir = os.path.dirname(os.path.abspath(args.out))
    os.makedirs(out_dir, exist_ok=True)

    print(
        f"[generate] seed={args.seed}  n_covert={args.n_covert}  "
        f"n_benign={args.n_benign}  out={args.out}"
    )
    if args.protocol:
        print(f"[generate] protocol filter: {args.protocol}")

    rows = generate(
        n_covert=args.n_covert,
        n_benign=args.n_benign,
        seed=args.seed,
        protocol_filter=args.protocol,
        include_random=args.include_random,
    )

    # Write CSV
    with open(args.out, "w", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=ALL_COLS)
        writer.writeheader()
        writer.writerows(rows)

    print(f"[generate] Wrote {len(rows)} rows to {args.out}")
    _print_summary(rows)


if __name__ == "__main__":
    main()
