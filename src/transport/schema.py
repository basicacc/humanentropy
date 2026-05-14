"""
Canonical flow event schema shared by all capture sources and consumers.

Every capture path (C collector, eBPF agent, NetFlow receiver, Scapy streamer)
normalizes its output to a FlowEvent before publishing to the transport layer.
The detection tier only ever sees FlowEvents — it has no knowledge of capture source.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field, asdict
from typing import Any


@dataclass
class FlowEvent:
    """A single flow observation from any capture source."""

    # Identity
    src_ip: str = ""
    dst_ip: str = ""
    src_port: int = 0
    dst_port: int = 0
    proto: int = 6          # IANA protocol number: 6=TCP, 17=UDP, 1=ICMP

    # Volume
    bytes_sent: int = 0     # src→dst bytes
    bytes_recv: int = 0     # dst→src bytes (0 if capture is unidirectional)
    packets: int = 0

    # Timing
    start_ts: float = 0.0
    end_ts: float = 0.0

    # Behavioral features (computed by capture source; 0.0 if not available)
    iat_mean: float = 0.0
    iat_var: float = 0.0
    cv: float = 0.0
    payload_entropy: float = 0.0
    payload_var: float = 0.0
    second_order_var: float = 0.0
    dir_ratio: float = 0.0
    burst_coeff: float = 0.0
    destination_entropy: float = 0.0
    new_destination_ratio: float = 0.0
    per_dst_cv: float = 0.0

    # Context (filled by enrichment tier)
    segment: str = ""           # e.g. "10.1.2.0/24"
    asn: int = 0
    asn_name: str = ""
    is_known_cdn: bool = False
    is_cloud_provider: bool = False
    peer_count: int = 0         # other internal hosts talking to dst_ip in last 24h
    ja3: str = ""
    ja3_known_malicious: bool = False

    # Source metadata
    collector: str = ""         # "netflow" | "ebpf" | "libpcap" | "scapy"
    interface: str = ""
    network_scope: str = ""     # "host" | "docker_bridge" | "datacenter"

    # Passthrough: raw events for LSTM / sequence models (Scapy path only)
    raw_events: list[dict] = field(default_factory=list)

    # Original flow_id string from collector (kept for backward compat with dashboard)
    flow_id: str = ""

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        return d

    def to_json(self) -> str:
        return json.dumps(self.to_dict())

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "FlowEvent":
        known = {f for f in cls.__dataclass_fields__}
        filtered = {k: v for k, v in d.items() if k in known}
        return cls(**filtered)

    @classmethod
    def from_json(cls, s: str) -> "FlowEvent":
        return cls.from_dict(json.loads(s))

    @classmethod
    def from_legacy(cls, d: dict[str, Any]) -> "FlowEvent":
        """Convert old pipeline.py JSON format (flow/metadata keys) to FlowEvent."""
        meta = d.get("metadata", {})
        raw_events = d.get("_raw_events", [])
        flow_id = d.get("flow") or d.get("flow_id", "")

        # Parse src/dst from flow_id if metadata is absent
        src_ip = meta.get("peer_a_ip", "")
        dst_ip = meta.get("peer_b_ip", "")
        if not src_ip and "->" in flow_id:
            try:
                left, right = flow_id.split("->")
                src_ip = left.rsplit(":", 1)[0].strip("[]")
                right_part = right.split("/")[0]
                dst_ip = right_part.rsplit(":", 1)[0].strip("[]")
            except Exception:
                pass

        ts = float(d.get("timestamp", time.time()))

        return cls(
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=int(meta.get("service_port", 0)),
            dst_port=int(meta.get("service_port", 0)),
            proto=int(meta.get("ip_proto", 6)),
            bytes_sent=0,
            start_ts=ts,
            end_ts=ts,
            iat_mean=float(d.get("iat_mean", 0.0)),
            iat_var=float(d.get("iat_var", 0.0)),
            cv=float(d.get("cv", 0.0)),
            payload_entropy=float(d.get("payload_entropy", 0.0)),
            payload_var=float(d.get("payload_var", 0.0)),
            second_order_var=float(d.get("second_order_var", 0.0)),
            dir_ratio=float(d.get("dir_ratio", 0.0)),
            burst_coeff=float(d.get("burst_coeff", 0.0)),
            destination_entropy=float(d.get("destination_entropy", 0.0)),
            new_destination_ratio=float(d.get("new_destination_ratio", 0.0)),
            per_dst_cv=float(d.get("per_dst_cv", 0.0)),
            interface=meta.get("interface", ""),
            network_scope=meta.get("network_scope", ""),
            collector="scapy",
            raw_events=raw_events,
            flow_id=flow_id,
        )

    def service_port(self) -> int:
        """Return the lower non-ephemeral port, matching legacy convention."""
        p1, p2 = self.src_port, self.dst_port
        if p1 > 0 and p2 > 0:
            return min(p1, p2)
        return p1 or p2

    def to_legacy_dict(self) -> dict[str, Any]:
        """Serialize back to the format pipeline.py / dashboard expects."""
        d: dict[str, Any] = {
            "flow": self.flow_id or f"{self.src_ip}:{self.src_port}->{self.dst_ip}:{self.dst_port}/{self.proto}",
            "timestamp": self.end_ts if self.end_ts > 0 else self.start_ts,
            "bytes_sent": self.bytes_sent,
            "bytes_recv": self.bytes_recv,
            "packets": self.packets,
            "iat_mean": self.iat_mean,
            "iat_var": self.iat_var,
            "cv": self.cv,
            "payload_entropy": self.payload_entropy,
            "payload_var": self.payload_var,
            "second_order_var": self.second_order_var,
            "dir_ratio": self.dir_ratio,
            "burst_coeff": self.burst_coeff,
            "destination_entropy": self.destination_entropy,
            "new_destination_ratio": self.new_destination_ratio,
            "per_dst_cv": self.per_dst_cv,
            "metadata": {
                "peer_a_ip": self.src_ip,
                "peer_b_ip": self.dst_ip,
                "service_port": self.service_port(),
                "ip_proto": self.proto,
                "interface": self.interface,
                "network_scope": self.network_scope,
                "asn": self.asn,
                "asn_name": self.asn_name,
                "is_known_cdn": self.is_known_cdn,
                "is_cloud_provider": self.is_cloud_provider,
                "peer_count": self.peer_count,
                "ja3": self.ja3,
                "ja3_known_malicious": self.ja3_known_malicious,
            },
        }
        if self.raw_events:
            d["_raw_events"] = self.raw_events
        return d
