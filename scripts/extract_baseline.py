#!/usr/bin/env python3
"""
Extract a baseline destination registry from one or more pcap files.

Scans all IP traffic in the pcaps and records unique (dst_ip, dst_port) pairs,
along with aggregate statistics for baseline quality reporting.

Usage:
    python scripts/extract_baseline.py --pcap data/uploads/baseline.pcap
    python scripts/extract_baseline.py --pcap data/uploads/*.pcap --out data/baseline/destinations.json

Output (data/baseline/destinations.json):
    {
      "destinations": [["93.184.216.34", 443], ["8.8.8.8", 53], ...],
      "stats": {
        "total_packets": 142847,
        "unique_destinations": 312,
        "time_span_hours": 6.2,
        "iat_cv": 0.73,
        "sources": ["baseline.pcap"]
      }
    }
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np
from scapy.all import IP, TCP, UDP, PcapReader  # type: ignore


def extract_destinations(pcap_paths: list[str]) -> dict:
    """Scan pcaps and return baseline registry dict."""
    destinations: set[tuple[str, int]] = set()
    dst_counter: Counter = Counter()
    timestamps: list[float] = []
    total_packets = 0
    sources = []

    for pcap_path in pcap_paths:
        p = Path(pcap_path)
        if not p.exists():
            print(f"[baseline] WARNING: {pcap_path} not found, skipping", file=sys.stderr)
            continue

        sources.append(p.name)
        print(f"[baseline] Processing {p.name}...", file=sys.stderr)

        with PcapReader(str(p)) as reader:
            for pkt in reader:
                if not pkt.haslayer(IP):
                    continue

                total_packets += 1
                ip = pkt[IP]
                dst_ip = ip.dst

                if pkt.haslayer(TCP):
                    dst_port = int(pkt[TCP].dport)
                elif pkt.haslayer(UDP):
                    dst_port = int(pkt[UDP].dport)
                else:
                    dst_port = 0

                pair = (dst_ip, dst_port)
                destinations.add(pair)
                dst_counter[pair] += 1

                try:
                    timestamps.append(float(pkt.time))
                except Exception:
                    pass

    # Compute stats
    time_span_hours = 0.0
    iat_cv = 0.0
    if len(timestamps) >= 2:
        timestamps.sort()
        time_span_hours = (timestamps[-1] - timestamps[0]) / 3600.0
        iats = np.diff(timestamps)
        if len(iats) > 1:
            mean_iat = np.mean(iats)
            if mean_iat > 0:
                iat_cv = float(np.std(iats) / mean_iat)

    # Sort destinations by frequency (most common first)
    sorted_dests = sorted(destinations, key=lambda d: dst_counter[d], reverse=True)

    registry = {
        "destinations": [[ip, port] for ip, port in sorted_dests],
        "destination_ips": sorted(set(ip for ip, _ in sorted_dests)),
        "stats": {
            "total_packets": total_packets,
            "unique_destinations": len(destinations),
            "unique_ips": len(set(ip for ip, _ in destinations)),
            "time_span_hours": round(time_span_hours, 2),
            "iat_cv": round(iat_cv, 4),
            "sources": sources,
        },
    }
    return registry


def quality_report(registry: dict) -> str:
    """Generate human-readable quality report."""
    stats = registry["stats"]
    lines = [
        "Baseline quality report:",
        f"  Packets captured:     {stats['total_packets']:,}",
        f"  Unique destinations:  {stats['unique_destinations']:,} (IPs: {stats['unique_ips']})",
        f"  Time span:            {stats['time_span_hours']:.1f} hours",
        f"  IAT diversity (cv):   {stats['iat_cv']:.2f}",
    ]

    # Warnings
    if stats["time_span_hours"] < 24:
        lines.append(
            f"  Warning: only {stats['time_span_hours']:.1f} hours — recommend capturing "
            "a full work week to cover backup jobs, batch processes, and varied app patterns"
        )
    if stats["iat_cv"] < 0.3:
        lines.append(
            "  Warning: low IAT diversity — traffic may be too uniform (synthetic or single-app capture)"
        )
    if stats["unique_ips"] < 20:
        lines.append(
            "  Warning: few unique IPs — baseline may not cover enough of the org's normal traffic"
        )

    # Quality indicators
    checks = []
    if stats["iat_cv"] >= 0.5:
        checks.append("iat_cv >= 0.5")
    if stats["time_span_hours"] >= 8:
        checks.append("time_span >= 8h")
    if stats["unique_ips"] >= 50:
        checks.append("unique_ips >= 50")
    if stats["total_packets"] >= 10000:
        checks.append("packets >= 10k")

    lines.append(f"  Quality checks passed: {len(checks)}/4 ({', '.join(checks) if checks else 'none'})")

    return "\n".join(lines)


def main():
    p = argparse.ArgumentParser(description="Extract baseline destination registry from pcaps")
    p.add_argument("--pcap", nargs="+", required=True, help="One or more pcap files")
    p.add_argument("--out", default="data/baseline/destinations.json",
                   help="Output path (default: data/baseline/destinations.json)")
    args = p.parse_args()

    registry = extract_destinations(args.pcap)

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "w") as f:
        json.dump(registry, f, indent=2)

    report = quality_report(registry)
    print(report)
    print(f"\n  Saved baseline to {out_path} ({registry['stats']['unique_destinations']} destinations)")


if __name__ == "__main__":
    main()
