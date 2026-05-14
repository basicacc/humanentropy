"""
DNS C2 detector — identifies DNS tunneling and DNS-based C2 beacons.

Operates entirely on flow metadata (no payload inspection needed):
  - query name entropy      — DGA domains have high character entropy
  - query name length       — DGA/tunnel subdomains are long
  - subdomain fan-out       — tunneling uses many distinct subdomains per base domain
  - queries-per-minute      — beacons query at a fixed rate
  - NXDOMAIN response ratio — DGA misses many names
  - TTL distribution        — C2 uses very low TTLs for fast IP rotation

This detector replaces the old approach of simply filtering port 53.
Filtering port 53 hid real DNS C2. This detector scores it instead.

Input: FlowEvent records where service_port() == 53, plus a dns_meta dict
that can be populated by a DNS-aware capture agent (optional).

Without dns_meta, operates on flow-level features only (bytes, timing).
With dns_meta (from a DNS-parsing agent), uses query-level features.

Usage:
    detector = DNSDetector()
    score, reason = detector.score(event, dns_meta={
        "query_name": "a8f3d.evil.com",
        "response_code": 0,
        "ttl": 60,
        "query_type": "TXT",
    })
"""

from __future__ import annotations

import math
import re
import time
from collections import defaultdict, deque
from typing import Optional

from ..transport.schema import FlowEvent


# ---------------------------------------------------------------------------
# Domain analysis helpers
# ---------------------------------------------------------------------------

def _char_entropy(s: str) -> float:
    """Shannon entropy of a string's character distribution."""
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for c in s:
        counts[c] = counts.get(c, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


_VOWELS = set("aeiou")
_COMMON_TLDS = frozenset({
    "com", "net", "org", "gov", "edu", "io", "co", "uk", "de", "fr",
    "jp", "cn", "ru", "br", "au", "ca", "nl", "se", "no", "fi",
})

def _extract_base_domain(name: str) -> str:
    """Return the registrable domain (e.g., 'evil.com' from 'a.b.evil.com')."""
    parts = name.rstrip(".").split(".")
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return name


def _subdomain_label(name: str) -> str:
    """Return the leftmost subdomain label (e.g., 'a8f3d' from 'a8f3d.evil.com')."""
    parts = name.rstrip(".").split(".")
    return parts[0] if len(parts) >= 3 else ""


def _dga_score(label: str) -> float:
    """
    Heuristic DGA likelihood for a single domain label (0.0 = clearly benign, 1.0 = likely DGA).
    Based on: entropy, length, consonant ratio, digit ratio, n-gram unusualness.
    """
    if not label or len(label) < 4:
        return 0.0

    entropy = _char_entropy(label)
    length = len(label)
    digit_ratio = sum(1 for c in label if c.isdigit()) / length
    vowel_ratio = sum(1 for c in label.lower() if c in _VOWELS) / max(1, sum(1 for c in label if c.isalpha()))

    score = 0.0

    # Long labels are suspicious (DGA tends to be 12–32 chars)
    if length > 20:
        score += 0.25
    elif length > 12:
        score += 0.10

    # High entropy in a domain label is suspicious
    if entropy > 3.5:
        score += 0.35
    elif entropy > 2.8:
        score += 0.15

    # Consonant-heavy (low vowel ratio) is DGA-like
    if vowel_ratio < 0.25:
        score += 0.20

    # High digit ratio is suspicious (hex-like DGA)
    if digit_ratio > 0.4:
        score += 0.15

    return min(score, 1.0)


# ---------------------------------------------------------------------------
# Per-domain state tracking
# ---------------------------------------------------------------------------

class _DomainState:
    __slots__ = [
        "queries", "nxdomain_count", "total_count",
        "subdomains", "ttls", "last_seen",
        "byte_history", "query_times",
    ]

    def __init__(self) -> None:
        self.queries: deque = deque(maxlen=200)      # (timestamp, query_name)
        self.nxdomain_count: int = 0
        self.total_count: int = 0
        self.subdomains: set[str] = set()
        self.ttls: list[int] = []
        self.last_seen: float = 0.0
        self.byte_history: deque = deque(maxlen=50)  # bytes per session
        self.query_times: deque = deque(maxlen=100)  # timestamps of queries


# ---------------------------------------------------------------------------
# DNS detector
# ---------------------------------------------------------------------------

class DNSDetector:
    """Score DNS flows for C2 / tunneling behavior."""

    def __init__(
        self,
        subdomain_threshold: int = 15,        # fan-out: unique subdomains in 10 min
        nxdomain_ratio_threshold: float = 0.4,
        min_ttl_threshold: int = 120,          # TTL below this is suspicious
        queries_per_min_threshold: float = 6.0,
        bytes_per_query_threshold: int = 150,  # DNS tunneling sends large payloads
        lookback_seconds: float = 600.0,
    ) -> None:
        self.subdomain_threshold = subdomain_threshold
        self.nxdomain_ratio_threshold = nxdomain_ratio_threshold
        self.min_ttl_threshold = min_ttl_threshold
        self.queries_per_min_threshold = queries_per_min_threshold
        self.bytes_per_query_threshold = bytes_per_query_threshold
        self.lookback_seconds = lookback_seconds

        self._states: dict[str, _DomainState] = defaultdict(_DomainState)

    def _trim_state(self, state: _DomainState, now: float) -> None:
        cutoff = now - self.lookback_seconds
        while state.queries and state.queries[0][0] < cutoff:
            state.queries.popleft()
        while state.query_times and state.query_times[0] < cutoff:
            state.query_times.popleft()

    def update(
        self,
        event: FlowEvent,
        dns_meta: Optional[dict] = None,
        now: Optional[float] = None,
    ) -> None:
        """Record a DNS flow observation. Call before score()."""
        if now is None:
            now = time.time()

        dst = event.dst_ip
        state = self._states[dst]
        state.last_seen = now
        state.total_count += 1
        state.query_times.append(now)
        state.byte_history.append(event.bytes_sent)

        self._trim_state(state, now)

        if dns_meta:
            query_name = dns_meta.get("query_name", "")
            rcode = int(dns_meta.get("response_code", 0))
            ttl = dns_meta.get("ttl")
            query_type = dns_meta.get("query_type", "A")

            if query_name:
                state.queries.append((now, query_name))
                sub = _subdomain_label(query_name)
                if sub:
                    state.subdomains.add(sub)

            if rcode == 3:  # NXDOMAIN
                state.nxdomain_count += 1

            if ttl is not None:
                state.ttls.append(int(ttl))
                if len(state.ttls) > 100:
                    state.ttls = state.ttls[-100:]

    def score(
        self,
        event: FlowEvent,
        dns_meta: Optional[dict] = None,
        now: Optional[float] = None,
    ) -> tuple[float, str]:
        """
        Score a DNS destination for C2 / tunneling.

        Returns (score, reason) where score is 0.0–1.0.
        """
        if now is None:
            now = time.time()

        dst = event.dst_ip
        state = self._states.get(dst)

        score = 0.0
        reasons: list[str] = []

        # --- Flow-level scoring (no dns_meta required) ---

        # Large DNS payloads indicate tunneling
        if event.bytes_sent > self.bytes_per_query_threshold:
            score += 0.35
            reasons.append(f"large DNS payload ({event.bytes_sent}B > {self.bytes_per_query_threshold}B)")

        # High query rate to this specific resolver
        if state and len(state.query_times) >= 3:
            span = state.query_times[-1] - state.query_times[0]
            if span > 0:
                qpm = len(state.query_times) / (span / 60.0)
                if qpm > self.queries_per_min_threshold:
                    score += 0.20
                    reasons.append(f"high query rate ({qpm:.1f}/min)")

        # Beacon timing — regular inter-query intervals indicate a C2 polling loop.
        # Legitimate recursive DNS is driven by user activity (high CV).
        # A C2 implant sleeping a fixed interval has CV << 0.3.
        # Score scales linearly with regularity: cv→0 gives +0.70, cv→0.30 gives +0.40.
        if state and len(state.query_times) >= 5:
            import numpy as np
            qt = list(state.query_times)
            gaps = np.diff(qt)
            mean_gap = float(np.mean(gaps))
            if mean_gap > 0:
                cv = float(np.std(gaps) / mean_gap)
                if cv < 0.30:
                    beacon_score = 0.40 + 0.30 * (1.0 - cv / 0.30)
                    score += beacon_score
                    reasons.append(
                        f"regular beacon timing (gap_cv={cv:.3f}, mean={mean_gap:.0f}s, score={beacon_score:.2f})"
                    )

        # --- Query-level scoring (requires dns_meta) ---
        if dns_meta:
            query_name = dns_meta.get("query_name", "")
            query_type = dns_meta.get("query_type", "A")
            ttl = dns_meta.get("ttl")

            # Suspicious record types (used for tunneling)
            if query_type in ("TXT", "NULL", "CNAME", "MX"):
                score += 0.15
                reasons.append(f"unusual record type ({query_type})")

            # DGA score on the subdomain label
            if query_name:
                sub = _subdomain_label(query_name)
                dga = _dga_score(sub)
                if dga >= 0.5:
                    score += 0.40 * dga
                    reasons.append(f"DGA-like subdomain '{sub}' (score={dga:.2f})")

            # Low TTL (fast rotation — C2 uses this for resilience)
            if ttl is not None and int(ttl) < self.min_ttl_threshold:
                score += 0.10
                reasons.append(f"low TTL ({ttl}s < {self.min_ttl_threshold}s)")

            # Subdomain fan-out (tunneling encodes data in subdomains)
            if state and len(state.subdomains) >= self.subdomain_threshold:
                score += 0.30
                reasons.append(
                    f"high subdomain fan-out ({len(state.subdomains)} unique subdomains)"
                )

            # NXDOMAIN ratio (DGA misses many names)
            if state and state.total_count >= 10:
                nx_ratio = state.nxdomain_count / state.total_count
                if nx_ratio >= self.nxdomain_ratio_threshold:
                    score += 0.25
                    reasons.append(f"high NXDOMAIN ratio ({nx_ratio:.1%})")

        return min(score, 1.0), "; ".join(reasons) if reasons else "normal DNS pattern"
