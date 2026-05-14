"""
Context-aware alert score adjuster.

Takes a raw detection score (0.0–1.0) from any detection layer and adjusts it
based on destination context fields populated by the enrichment tier.

This is the primary FP-reduction mechanism. A destination that is a known CDN,
has hundreds of peer clients, or has a long-lived TLS certificate is almost
certainly benign regardless of its timing pattern. Rather than filtering it
outright (which hides real C2 using CDN infrastructure), we reduce the score
proportionally — if a real C2 is using Cloudflare as a relay its behavior still
needs to be extreme to overcome the CDN multiplier.

Conversely, context that strengthens the case for C2 boosts the score: a new
destination never seen before in the segment, nighttime-only activity, and
consistent byte sizes across sessions all increase suspicion.
"""

from __future__ import annotations

from ..transport.schema import FlowEvent


# ---------------------------------------------------------------------------
# Multiplier table
# ---------------------------------------------------------------------------
# Values < 1.0 reduce suspicion (FP reduction)
# Values > 1.0 increase suspicion (TP amplification)
# Applied multiplicatively — order does not matter.

_MULTIPLIERS: list[tuple[str, float, str]] = [
    # --- FP reducers ---
    ("is_known_cdn",         0.05,  "known CDN destination"),
    ("is_cloud_provider",    0.15,  "major cloud provider"),
    ("peer_count_high",      0.20,  "high peer count (many internal hosts share this dst)"),
    ("peer_count_medium",    0.50,  "moderate peer count"),
    ("ja3_browser",          0.30,  "JA3 matches known browser fingerprint"),

    # --- TP amplifiers ---
    ("ja3_malicious",        3.00,  "JA3 fingerprint in known-malicious list"),
    ("new_destination",      1.50,  "destination never seen before in this segment"),
    ("nighttime_only",       1.40,  "activity concentrated outside business hours"),
    ("consistent_byte_size", 1.80,  "near-identical byte count every session"),
    ("high_regularity",      1.30,  "cv < 0.10 — extremely regular timing"),
]


def _build_context_flags(event: FlowEvent, extra: dict | None = None) -> dict[str, bool]:
    """Derive boolean context flags from a FlowEvent and optional extra fields."""
    ctx = dict(extra or {})

    ctx["is_known_cdn"]      = bool(event.is_known_cdn)
    ctx["is_cloud_provider"] = bool(event.is_cloud_provider) and not event.is_known_cdn
    ctx["peer_count_high"]   = event.peer_count >= 50
    ctx["peer_count_medium"] = 10 <= event.peer_count < 50
    ctx["ja3_malicious"]     = bool(event.ja3_known_malicious)
    ctx["high_regularity"]   = event.cv > 0 and event.cv < 0.10

    return ctx


def adjust_score(
    base_score: float,
    event: FlowEvent,
    extra_context: dict | None = None,
) -> tuple[float, list[str]]:
    """
    Adjust a raw detection score using destination context.

    Returns (adjusted_score, reasons) where reasons is a list of multiplier
    descriptions that fired.

    The adjusted score is clamped to [0.0, 1.0].
    """
    ctx = _build_context_flags(event, extra_context)
    score = base_score
    reasons = []

    for flag, multiplier, description in _MULTIPLIERS:
        if ctx.get(flag):
            score *= multiplier
            reasons.append(f"{description} (×{multiplier:.2f})")

    return min(max(score, 0.0), 1.0), reasons


def should_suppress(event: FlowEvent, extra_context: dict | None = None) -> tuple[bool, str]:
    """
    Return (True, reason) if the flow should be completely skipped before scoring.

    Hard suppression is only for traffic that can never be C2 — pure link-local,
    loopback, DHCP, etc. Everything else goes through adjust_score() instead of
    being filtered outright.
    """
    dst = event.dst_ip or ""

    # Loopback and link-local — never route to the internet
    if dst.startswith("127.") or dst == "::1":
        return True, "loopback destination"
    if dst.startswith("169.254."):
        return True, "link-local destination"
    if dst.startswith(("224.", "225.", "226.", "227.", "228.",
                        "229.", "230.", "231.", "232.", "233.",
                        "234.", "235.", "236.", "237.", "238.", "239.")):
        return True, "multicast destination"
    if dst == "255.255.255.255" or dst.endswith(".255"):
        return True, "broadcast destination"

    # DHCP (src/dst port 67/68) — not network traffic, infrastructure noise
    svc = event.service_port()
    if svc in (67, 68):
        return True, "DHCP traffic"

    return False, ""
