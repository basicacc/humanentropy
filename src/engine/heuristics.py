"""
Layer 1 — Heuristic filter.

Returns "SUSPICIOUS" or "BENIGN" based on configurable thresholds.
"""

from __future__ import annotations

THRESHOLDS: dict = {
    "cv": 0.05,
    "payload_entropy": 0.12,
    "second_order_var": 5e-5,
    "destination_entropy": 0.5,
    "new_destination_ratio": 0.7,
    "min_votes": 2,
}


def set_thresholds(d: dict) -> None:
    """Update THRESHOLDS at runtime with values from *d*."""
    THRESHOLDS.update(d)


def heuristic_check(features: dict) -> str:
    """Return ``"SUSPICIOUS"`` or ``"BENIGN"`` for *features*.

    Flags a flow as SUSPICIOUS if enough votes are cast from:

    * ``cv < 0.05``                    — suspiciously regular inter-arrival timing
    * ``payload_entropy < 0.12``       — fixed-size payloads
    * ``second_order_var < 5e-5``      — unnaturally stable variance
    * ``destination_entropy < 0.5``    — talks to very few destinations
    * ``new_destination_ratio > 0.7``  — most destinations are unknown to baseline
    """
    cv = features.get("cv")
    payload_entropy = features.get("payload_entropy")
    second_order_var = features.get("second_order_var")
    dest_entropy = features.get("destination_entropy")
    new_dest_ratio = features.get("new_destination_ratio")

    # When NetFlow reports zero bytes (common in containerised softflowd),
    # second_order_var and payload_entropy are computed from empty data and
    # collapse to 0.0 / near-0 — don't vote on them in that case.
    zero_bytes = (
        features.get("bytes_sent", -1) == 0
        and features.get("bytes_recv", -1) == 0
    )

    votes = 0
    if cv is not None and cv < THRESHOLDS["cv"]:
        votes += 1
    if not zero_bytes and payload_entropy is not None and payload_entropy < THRESHOLDS["payload_entropy"]:
        votes += 1
    if not zero_bytes and second_order_var is not None and second_order_var < THRESHOLDS["second_order_var"]:
        votes += 1
    if dest_entropy is not None and dest_entropy < THRESHOLDS["destination_entropy"]:
        votes += 1
    if new_dest_ratio is not None and new_dest_ratio > THRESHOLDS["new_destination_ratio"]:
        votes += 1

    max_votes = 5
    if votes >= int(THRESHOLDS.get("min_votes", 2)):
        return "SUSPICIOUS", round(votes / max_votes, 2)

    return "BENIGN", 0.0
