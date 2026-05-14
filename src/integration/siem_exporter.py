"""
SIEM alert exporter — CEF and ECS formats over syslog.

Forwards alerts to a SIEM (Splunk, QRadar, Elastic, ArcSight) in industry-standard
formats. Consumes from the alerts Kafka topic or subscribes to the Flask /api/feed
endpoint as a fallback.

Formats:
  CEF  — Common Event Format (ArcSight, Splunk, QRadar, LogRhythm)
  ECS  — Elastic Common Schema (Elastic SIEM / OpenSearch)

Usage:
    python -m src.integration.siem_exporter \
        --format cef \
        --syslog-host splunk.corp \
        --syslog-port 514 \
        --poll-url http://localhost:5000 \
        --token $HUMANENTROPY_TOKEN
"""

from __future__ import annotations

import datetime
import hashlib
import hmac
import json
import logging
import logging.handlers
import os
import socket
import sys
import time
from typing import Iterator, Optional


# ---------------------------------------------------------------------------
# CEF formatting
# ---------------------------------------------------------------------------

_CEF_VENDOR  = "HumanEntropy"
_CEF_PRODUCT = "C2Detector"
_CEF_VERSION = "1.0"

_SEVERITY_MAP = {
    # confidence → CEF severity (0–10)
    0.0: 3,
    0.5: 5,
    0.6: 6,
    0.7: 7,
    0.8: 8,
    0.9: 9,
    1.0: 10,
}

def _cef_severity(confidence: float) -> int:
    for threshold in sorted(_SEVERITY_MAP.keys(), reverse=True):
        if confidence >= threshold:
            return _SEVERITY_MAP[threshold]
    return 3


def _cef_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace("|", "\\|").replace("=", "\\=")


def alert_to_cef(alert: dict) -> str:
    """Convert an alert dict to a CEF log line."""
    confidence = float(alert.get("confidence") or 0.0)
    layer = int(alert.get("layer", 0))
    severity = _cef_severity(confidence)
    meta = alert.get("features", {}).get("metadata") or alert.get("metadata", {})
    if isinstance(meta, str):
        try:
            meta = json.loads(meta)
        except Exception:
            meta = {}

    dst_ip   = meta.get("peer_b_ip") or meta.get("dst_ip", "")
    src_ip   = meta.get("peer_a_ip") or meta.get("src_ip", "")
    dst_port = meta.get("service_port") or meta.get("dst_port", 0)

    name = f"Layer{layer} C2 beacon detected"
    reason = alert.get("reason") or alert.get("features", {}).get("reason", "")

    ext_parts = [
        f"src={_cef_escape(str(src_ip))}",
        f"dst={_cef_escape(str(dst_ip))}",
        f"dpt={dst_port}",
        f"app=Layer{layer}",
        f"flexNumber1={confidence:.3f}",
        f"flexNumber1Label=confidence",
        f"msg={_cef_escape(reason[:200])}",
        f"externalId={_cef_escape(str(alert.get('id', '')))}",
    ]

    header = "|".join([
        "CEF:0",
        _cef_escape(_CEF_VENDOR),
        _cef_escape(_CEF_PRODUCT),
        _cef_escape(_CEF_VERSION),
        _cef_escape(f"L{layer}"),
        _cef_escape(name),
        str(severity),
    ])

    return f"{header}|{' '.join(ext_parts)}"


# ---------------------------------------------------------------------------
# ECS formatting
# ---------------------------------------------------------------------------

def alert_to_ecs(alert: dict) -> dict:
    """Convert an alert dict to an Elastic Common Schema document."""
    confidence = float(alert.get("confidence") or 0.0)
    layer = int(alert.get("layer", 0))
    meta = alert.get("features", {}).get("metadata") or alert.get("metadata", {})
    if isinstance(meta, str):
        try:
            meta = json.loads(meta)
        except Exception:
            meta = {}

    dst_ip   = meta.get("peer_b_ip") or meta.get("dst_ip", "")
    src_ip   = meta.get("peer_a_ip") or meta.get("src_ip", "")
    dst_port = meta.get("service_port") or meta.get("dst_port", 0)
    ts       = alert.get("timestamp", datetime.datetime.now(datetime.timezone.utc).isoformat())

    return {
        "@timestamp": ts,
        "event": {
            "provider": "humanentropy",
            "category": ["network", "intrusion_detection"],
            "type": ["alert"],
            "severity": int(_cef_severity(confidence)),
            "risk_score": round(confidence * 100, 1),
            "reason": alert.get("reason", ""),
            "id": str(alert.get("id", "")),
        },
        "source": {"ip": src_ip},
        "destination": {
            "ip": dst_ip,
            "port": dst_port,
        },
        "network": {
            "transport": "tcp",
            "application": f"layer{layer}",
        },
        "rule": {
            "name": f"HumanEntropy Layer {layer}",
            "description": f"Covert C2 channel detected by Layer {layer} detector",
        },
        "labels": {
            "layer": str(layer),
            "confidence": f"{confidence:.3f}",
            "asn": str(meta.get("asn", "")),
            "asn_name": str(meta.get("asn_name", "")),
        },
        "tags": ["humanentropy", "c2-detection", f"layer{layer}"],
    }


# ---------------------------------------------------------------------------
# Syslog transport
# ---------------------------------------------------------------------------

class SyslogExporter:
    """Send formatted alert strings to a syslog endpoint."""

    def __init__(
        self,
        host: str,
        port: int = 514,
        transport: str = "udp",  # "udp" | "tcp"
        facility: int = 1,       # LOG_USER
    ) -> None:
        self.host = host
        self.port = port
        self.transport = transport
        self.facility = facility
        self._logger = self._setup_logger()

    def _setup_logger(self) -> logging.Logger:
        logger = logging.getLogger("humanentropy.siem")
        logger.setLevel(logging.INFO)
        if self.transport == "tcp":
            handler = logging.handlers.SysLogHandler(
                address=(self.host, self.port),
                facility=self.facility,
                socktype=socket.SOCK_STREAM,
            )
        else:
            handler = logging.handlers.SysLogHandler(
                address=(self.host, self.port),
                facility=self.facility,
            )
        handler.setFormatter(logging.Formatter("%(message)s"))
        logger.addHandler(handler)
        return logger

    def send_cef(self, alert: dict) -> None:
        try:
            self._logger.info(alert_to_cef(alert))
        except Exception as exc:
            print(json.dumps({"warning": "siem_send_failed", "detail": str(exc)}),
                  file=sys.stderr, flush=True)

    def send_ecs(self, alert: dict) -> None:
        try:
            self._logger.info(json.dumps(alert_to_ecs(alert)))
        except Exception as exc:
            print(json.dumps({"warning": "siem_send_failed", "detail": str(exc)}),
                  file=sys.stderr, flush=True)


# ---------------------------------------------------------------------------
# Alert source: poll the dashboard /api/feed
# ---------------------------------------------------------------------------

def _poll_dashboard(
    base_url: str,
    token: str = "",
    min_confidence: float = 0.6,
    poll_interval: float = 30.0,
    session_cookie: str = "",
) -> Iterator[dict]:
    """Poll the dashboard /api/feed for new alerts. Yields new alerts only."""
    import urllib.request
    seen_ids: set[int] = set()
    url = f"{base_url.rstrip('/')}/api/feed"

    while True:
        try:
            headers = {}
            if token:
                headers["X-HumanEntropy-Token"] = token
            if session_cookie:
                headers["Cookie"] = session_cookie
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=10) as resp:
                data = json.loads(resp.read())
            for alert in data.get("alerts", []):
                aid = alert.get("id")
                if aid in seen_ids:
                    continue
                seen_ids.add(aid)
                if float(alert.get("confidence") or 0.0) >= min_confidence:
                    yield alert
        except Exception as exc:
            print(json.dumps({"warning": "dashboard_poll_failed", "detail": str(exc)}),
                  file=sys.stderr, flush=True)

        time.sleep(poll_interval)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main() -> None:
    import argparse
    p = argparse.ArgumentParser(description="HumanEntropy SIEM exporter")
    p.add_argument("--format", choices=["cef", "ecs"], default="cef")
    p.add_argument("--syslog-host", required=True)
    p.add_argument("--syslog-port", type=int, default=514)
    p.add_argument("--syslog-transport", choices=["udp", "tcp"], default="udp")
    p.add_argument("--poll-url", default="http://localhost:5000",
                   help="Dashboard base URL to poll for alerts")
    p.add_argument("--token", default=os.environ.get("HUMANENTROPY_TOKEN", ""))
    p.add_argument("--min-confidence", type=float, default=0.6)
    p.add_argument("--poll-interval", type=float, default=30.0)
    args = p.parse_args()

    exporter = SyslogExporter(
        host=args.syslog_host,
        port=args.syslog_port,
        transport=args.syslog_transport,
    )

    print(json.dumps({
        "info": "siem_exporter_started",
        "format": args.format,
        "target": f"{args.syslog_host}:{args.syslog_port}",
        "min_confidence": args.min_confidence,
    }), file=sys.stderr, flush=True)

    sent = 0
    for alert in _poll_dashboard(args.poll_url, args.token,
                                  args.min_confidence, args.poll_interval):
        if args.format == "cef":
            exporter.send_cef(alert)
        else:
            exporter.send_ecs(alert)
        sent += 1
        if sent % 100 == 0:
            print(json.dumps({"info": "siem_exporter_stats", "sent": sent}),
                  file=sys.stderr, flush=True)


if __name__ == "__main__":
    main()
