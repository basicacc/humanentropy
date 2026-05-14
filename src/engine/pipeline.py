"""
HumanEntropy detection pipeline — orchestrates all detection layers.

Usage
-----
Stdin (C collector / Scapy streamer output)::

    sudo ./src/capture/collector eth0 | python -m src.engine.pipeline

Config file::

    python -m src.engine.pipeline --config config/pipeline.yaml

NetFlow mode (receive directly from switches)::

    python -m src.engine.pipeline --config config/pipeline.yaml  # capture.mode: netflow

Each input line is normalized to a FlowEvent. All detection layers run on
every event. The pipeline emits alerts as JSON to stdout and POSTs to the
dashboard /ingest endpoint.

Layer architecture
------------------
Layer 1 — heuristic pre-filter   (rule-based, fast)
Layer 2 — NN classifier          (per-flow, protocol-routed)
        — DNS C2 detector        (replaces port-53 filter)
        — context score adjuster (ASN/peer-count/JA3 multipliers)
Layer 3 — temporal regularity    (cv + second_order_var, sliding buffer)
Layer 4 — long-term sparse C2    (session-level, background scan)
Baseline— per-segment anomaly    (IsolationForest, informs L2 threshold)
"""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
import threading
import time
from pathlib import Path
from typing import Optional

from .classifier import ClassifierLayer
from .heuristics import heuristic_check
from .lateral_detector import LateralMovementDetector
from .long_term_tracker import LongTermTracker
from .second_order import SecondOrderMonitor


# ---------------------------------------------------------------------------
# Cooldown state — persisted across restarts
# ---------------------------------------------------------------------------

_LAST_EMIT_TS: dict[tuple[int, str], float] = {}
_EMIT_COOLDOWNS = {
    1: 600.0,
    2: 180.0,
    3: 900.0,
    4: 3600.0,
    5: 600.0,
}

_DB_PATH: str | None = None
_INGEST_TOKEN: str | None = None


def _load_cooldowns(db_path: str) -> None:
    try:
        with sqlite3.connect(db_path) as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS emit_cooldowns (
                    layer   INTEGER NOT NULL,
                    flow_id TEXT    NOT NULL,
                    last_ts REAL    NOT NULL,
                    PRIMARY KEY (layer, flow_id)
                )
            """)
            for row in conn.execute(
                "SELECT layer, flow_id, last_ts FROM emit_cooldowns"
            ).fetchall():
                _LAST_EMIT_TS[(int(row[0]), str(row[1]))] = float(row[2])
    except Exception:
        pass


def _save_cooldown(key: tuple, ts: float) -> None:
    if _DB_PATH is None:
        return
    try:
        with sqlite3.connect(_DB_PATH) as conn:
            conn.execute(
                "INSERT OR REPLACE INTO emit_cooldowns (layer, flow_id, last_ts) "
                "VALUES (?, ?, ?)",
                (key[0], key[1], ts),
            )
            conn.commit()
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Alert emission
# ---------------------------------------------------------------------------

def _emit(alert: dict, dashboard_url: Optional[str] = None) -> None:
    flow_id   = str(alert.get("flow") or alert.get("flow_id") or "unknown")
    layer     = int(alert.get("layer", 0) or 0)
    timestamp = float(alert.get("timestamp") or time.time())
    cooldown  = _EMIT_COOLDOWNS.get(layer, 0.0)

    if cooldown > 0:
        key  = (layer, flow_id)
        last = _LAST_EMIT_TS.get(key)
        if last is not None and (timestamp - last) < cooldown:
            return
        _LAST_EMIT_TS[key] = timestamp
        _save_cooldown(key, timestamp)

    print(json.dumps(alert), flush=True)

    if dashboard_url:
        try:
            import urllib.request
            payload = json.dumps({
                "flow_id":    alert.get("flow") or alert.get("flow_id"),
                "layer":      alert["layer"],
                "confidence": alert.get("confidence") or 0.0,
                "features":   alert.get("features", {}),
                "metadata":   alert.get("metadata", {}),
                "timestamp":  alert.get("timestamp"),
            }).encode()
            headers = {"Content-Type": "application/json"}
            if _INGEST_TOKEN:
                headers["X-HumanEntropy-Token"] = _INGEST_TOKEN
            req = urllib.request.Request(
                f"{dashboard_url.rstrip('/')}/ingest",
                data=payload,
                headers=headers,
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=2) as resp:
                resp.read()
        except Exception as exc:
            print(
                json.dumps({"warning": "dashboard_post_failed", "detail": str(exc)}),
                file=sys.stderr, flush=True,
            )


# ---------------------------------------------------------------------------
# Hard traffic filter (multicast, broadcast, link-local, hard-suppressed ports)
# Kept for backward compat; soft suppression is handled by context_adjuster.
# ---------------------------------------------------------------------------

def _should_skip_flow(
    features: dict,
    filter_multicast: bool = True,
    filtered_ports: set | None = None,
    monitored_subnets: list | None = None,
) -> bool:
    flow_id = features.get("flow_id") or features.get("flow", "")
    meta    = features.get("metadata", {})

    if filter_multicast:
        ips = [meta.get(k, "") for k in ("peer_a_ip", "peer_b_ip") if meta.get(k)]
        if not ips and "<->" in flow_id:
            for part in flow_id.split("<->"):
                ip = part.split(":")[0].strip()
                if ip:
                    ips.append(ip)
        for ip in ips:
            if ip.startswith(("224.", "225.", "226.", "227.", "228.", "229.",
                              "230.", "231.", "232.", "233.", "234.", "235.",
                              "236.", "237.", "238.", "239.")):
                return True
            if ip in ("255.255.255.255",) or ip.endswith(".255"):
                return True
            if ip.startswith("169.254."):
                return True
            if ip.lower().startswith(("ff", "fe80")):
                return True
            if ip in ("0.0.0.0", "::"):
                return True

    if filtered_ports:
        svc = meta.get("service_port")
        if svc in filtered_ports:
            return True
        for port in filtered_ports:
            if f":{port}/" in flow_id:
                return True

    if monitored_subnets:
        import ipaddress as _ipaddress
        ips = [meta.get(k, "") for k in ("peer_a_ip", "peer_b_ip") if meta.get(k)]
        if not ips and "->" in flow_id:
            for part in flow_id.replace("->", " ").split():
                ip = part.rsplit(":", 1)[0].strip("[]")
                if ip:
                    ips.append(ip)
        in_scope = False
        for ip in ips:
            try:
                addr = _ipaddress.ip_address(ip)
                if any(addr in net for net in monitored_subnets):
                    in_scope = True
                    break
            except ValueError:
                pass
        if not in_scope:
            return True

    return False


# ---------------------------------------------------------------------------
# Core processing
# ---------------------------------------------------------------------------

def process_feature_vector(
    features: dict,
    classifier,
    monitor: SecondOrderMonitor,
    tracker: Optional[LongTermTracker] = None,
    timestamp: Optional[float] = None,
    nn_threshold: float = 0.7,
    dashboard_url: Optional[str] = None,
    # New architecture components — all optional for backward compat
    enricher=None,          # ASNEnricher
    dns_detector=None,      # DNSDetector
    segment_baseline=None,  # SegmentBaseline
    drift_monitor=None,     # DriftMonitor
    graph_analyzer=None,    # GraphAnalyzer
    tls_fingerprinter=None, # TLSFingerprinter
    # Deprecated — no longer runs, kept so callers don't break
    lstm_model=None,
    ensemble_mode: str = "max",
    lateral_detector: Optional[LateralMovementDetector] = None,
) -> None:
    """Run all detection layers on a flow event and emit alerts."""
    if timestamp is None:
        timestamp = time.time()

    flow_id  = features.get("flow_id") or features.get("flow", "unknown")
    metadata = dict(features.get("metadata", {}))

    # ------------------------------------------------------------------
    # Enrichment — ASN / peer count (mutates metadata in-place)
    # ------------------------------------------------------------------
    if enricher is not None:
        from ..transport.schema import FlowEvent
        ev = FlowEvent.from_legacy(features)
        enricher.enrich(ev)
        metadata.update({
            "asn":              ev.asn,
            "asn_name":         ev.asn_name,
            "is_known_cdn":     ev.is_known_cdn,
            "is_cloud_provider": ev.is_cloud_provider,
            "peer_count":       ev.peer_count,
        })
        # Sync enriched fields back so downstream code sees them
        features = dict(features)
        features["metadata"] = metadata
    else:
        ev = None

    # ------------------------------------------------------------------
    # TLS fingerprinting (if payload bytes available in features)
    # ------------------------------------------------------------------
    if tls_fingerprinter is not None and ev is not None:
        raw_hello = features.get("tls_hello")
        if isinstance(raw_hello, (bytes, bytearray)) and raw_hello:
            tls_fingerprinter.enrich(ev, raw_hello)
            metadata.update({
                "ja3":               ev.ja3 if hasattr(ev, "ja3") else "",
                "ja4":               ev.ja4 if hasattr(ev, "ja4") else "",
                "ja3_known_malicious": getattr(ev, "ja3_known_malicious", False),
                "sni":               getattr(ev, "sni", ""),
            })

    # ------------------------------------------------------------------
    # Graph analyzer — feed every flow for topology tracking
    # ------------------------------------------------------------------
    if graph_analyzer is not None:
        if ev is not None:
            graph_analyzer.ingest(ev)
        else:
            graph_analyzer.ingest(features)

    # ------------------------------------------------------------------
    # Soft suppression — context adjuster hard stops
    # ------------------------------------------------------------------
    if ev is not None:
        from ..detection.context_adjuster import should_suppress
        suppressed, suppress_reason = should_suppress(ev)
        if suppressed:
            return

    # ------------------------------------------------------------------
    # DNS C2 detection (runs instead of standard pipeline for port-53 flows)
    # ------------------------------------------------------------------
    svc_port = int(metadata.get("service_port", 0))
    if svc_port == 53 and dns_detector is not None:
        if ev is None:
            from ..transport.schema import FlowEvent
            ev = FlowEvent.from_legacy(features)
        dns_detector.update(ev)
        dns_score, dns_reason = dns_detector.score(ev)
        if dns_score >= 0.35:
            _emit({
                "flow":       flow_id,
                "layer":      2,
                "confidence": round(dns_score, 3),
                "features":   features,
                "metadata":   {**metadata, "detector": "dns", "reason": dns_reason},
                "timestamp":  timestamp,
            }, dashboard_url)
        # DNS flows still get recorded in Layer 4 (beacon timing matters)
        if tracker is not None and ev.dst_ip:
            tracker.record_session(
                ev.dst_ip, timestamp, bytes_sent=ev.bytes_sent,
                flow_id=flow_id, dst_port=svc_port,
            )
        return

    # ------------------------------------------------------------------
    # Segment baseline — anomaly score relative to this /24 subnet
    # ------------------------------------------------------------------
    baseline_score = 0.0
    if segment_baseline is not None:
        if ev is None:
            from ..transport.schema import FlowEvent
            ev = FlowEvent.from_legacy(features)
        baseline_score = segment_baseline.score(ev)
        segment_baseline.update(ev)
        metadata["segment_anomaly_score"] = round(baseline_score, 4)

    # ------------------------------------------------------------------
    # Concept drift monitoring — feed features into rolling window;
    # if critical drift is detected, suppress Layer 2 and emit a drift alert.
    # ------------------------------------------------------------------
    layer2_suppressed_by_drift = False
    if drift_monitor is not None:
        drift_monitor.update(features)
        if drift_monitor.is_critical():
            layer2_suppressed_by_drift = True
            alert = drift_monitor.try_alert_dict()
            if alert is not None:
                _emit(alert, dashboard_url)

    # ------------------------------------------------------------------
    # Layer 2 — protocol-routed NN classifier
    # ------------------------------------------------------------------
    ff_prob = None
    model_used = "none"
    # Skip L2/L1 when iat_mean==0 — either the enricher hasn't accumulated
    # enough records yet, or softflowd dumped a batch where all records share
    # the same timestamp. Zero-feature vectors produce the NN's bias (~0.999).
    layer2_suppressed_by_warmup = features.get("iat_mean", 0.0) == 0.0
    if layer2_suppressed_by_warmup:
        metadata["l2_suppressed"] = "enricher_warmup"
    model_threshold = nn_threshold  # per-model override from ProtocolRouter
    if not layer2_suppressed_by_drift and not layer2_suppressed_by_warmup:
        if hasattr(classifier, "classify"):
            # ProtocolRouter path (Phase 3.3)
            ff_prob, model_used, model_threshold = classifier.classify(features)
        elif classifier.loaded:
            from .classifier import predict
            ff_prob = float(predict(classifier.model, classifier.scaler, features))
            model_used = "classifier_generic"

    prob = ff_prob  # LSTM removed per Phase 3.4
    if model_used != "none":
        metadata["l2_model"] = model_used

    # Context-aware score adjustment
    adjusted_prob = prob
    if prob is not None and ev is not None:
        from ..detection.context_adjuster import adjust_score
        # Boost effective score when segment baseline agrees this flow is anomalous
        extra = {"new_destination": baseline_score > 0.7}
        adjusted_prob, adj_reasons = adjust_score(prob, ev, extra)
        if adj_reasons:
            metadata["score_adjustments"] = adj_reasons
        metadata["l2_raw_score"]      = round(prob, 6)
        metadata["l2_adjusted_score"] = round(adjusted_prob, 6)

    if adjusted_prob is not None:
        metadata["l2_score"]     = round(adjusted_prob, 6)
        metadata["l2_threshold"] = model_threshold
        metadata["l2_support"]   = adjusted_prob >= model_threshold

    # ------------------------------------------------------------------
    # Layer 1 — heuristic pre-filter
    # ------------------------------------------------------------------
    if not layer2_suppressed_by_warmup:
        l1_verdict, l1_conf = heuristic_check(features)
        if l1_verdict == "SUSPICIOUS":
            _emit({
                "flow":       flow_id,
                "layer":      1,
                "confidence": l1_conf,
                "features":   features,
                "metadata":   metadata,
                "timestamp":  timestamp,
            }, dashboard_url)

    # ------------------------------------------------------------------
    # Layer 2 — fire on adjusted score
    # ------------------------------------------------------------------
    # Suppress generic classifier on zero-entropy burst flows.
    # Short-lived TCP connections (SSH, SMB, LDAP) arrive in a burst of
    # microsecond-spaced packets with no application payload (all handshake
    # control frames). Their feature vector — iat_mean ≈ 50µs, payload_entropy=0 —
    # confusingly resembles C2 to the generic NN. Real C2 beacons have either:
    #   (a) iat_mean > 1s  — persistent connection (heartbeat every N seconds), OR
    #   (b) non-zero payload_entropy — actual application data
    # TLS-model detections are exempt (handled by classifier_tls with its own logic).
    _l2_burst_suppressed = (
        model_used == "classifier_generic"
        and features.get("payload_entropy", 0.0) == 0.0
        and 0.0 < features.get("iat_mean", 1.0) < 1.0
    )
    if adjusted_prob is not None and adjusted_prob >= model_threshold and not _l2_burst_suppressed:
        _emit({
            "flow":       flow_id,
            "layer":      2,
            "confidence": round(adjusted_prob, 3),
            "features":   features,
            "metadata":   metadata,
            "timestamp":  timestamp,
        }, dashboard_url)

    # ------------------------------------------------------------------
    # Layer 3 — temporal regularity monitor (cv + second_order_var)
    # ------------------------------------------------------------------
    if monitor.update(flow_id, features, timestamp) == "FLAGGED":
        _emit({
            "flow":          flow_id,
            "layer":         3,
            "confidence":    None,
            "features":      features,
            "metadata":      metadata,
            "timestamp":     timestamp,
            "monitor_status": monitor.get_status(flow_id),
        }, dashboard_url)

    # ------------------------------------------------------------------
    # Layer 4 — long-term sparse C2 tracker
    # ------------------------------------------------------------------
    _L4_SKIP_PORTS = {8125}  # 53 handled by DNS detector above
    if tracker is not None:
        dst_ip   = metadata.get("peer_b_ip") or metadata.get("suggested_inspect_target", "")
        dst_port = int(metadata.get("service_port", 0))
        if dst_ip and dst_port not in _L4_SKIP_PORTS:
            raw_events  = features.get("_raw_events")
            total_bytes = (
                int(sum(e.get("size", 0) for e in raw_events))
                if raw_events
                else int(ev.bytes_sent if ev else 0)
            )
            tracker.record_session(
                dst_ip, timestamp,
                bytes_sent=total_bytes,
                flow_id=flow_id,
                dst_port=dst_port,
            )

    # ------------------------------------------------------------------
    # Layer 5 — lateral movement / internal C2 relay detector
    # ------------------------------------------------------------------
    if lateral_detector is not None:
        src_ip = metadata.get("peer_a_ip", "")
        l5_dst = metadata.get("peer_b_ip", "")
        l5_port = int(metadata.get("service_port", 0))
        raw_events  = features.get("_raw_events")
        l5_bytes = (
            int(sum(e.get("size", 0) for e in raw_events))
            if raw_events
            else int(ev.bytes_sent if ev else 0)
        )
        if src_ip and l5_dst:
            lateral_detector.update(src_ip, l5_dst, l5_port, timestamp, l5_bytes)


# ---------------------------------------------------------------------------
# Layer 4 background scan
# ---------------------------------------------------------------------------

def _graph_scan_loop(graph_analyzer, interval: float, dashboard_url: Optional[str], stop: dict) -> None:
    while not stop.get("value"):
        for _ in range(int(interval)):
            if stop.get("value"):
                return
            time.sleep(1)
        try:
            for alert in graph_analyzer.scan():
                _emit(alert, dashboard_url)
        except Exception as exc:
            print(json.dumps({"error": "graph_scan_error", "detail": str(exc)}),
                  file=sys.stderr, flush=True)


def _layer4_scan_loop(
    tracker: LongTermTracker,
    interval: float,
    dashboard_url: Optional[str],
    stop: dict,
) -> None:
    while not stop.get("value"):
        for _ in range(int(interval)):
            if stop.get("value"):
                return
            time.sleep(1)
        try:
            for alert in tracker.scan():
                port       = alert.get("dst_port", 0)
                flow_label = f"L4:{alert['dst_ip']}:{port}" if port else f"L4:{alert['dst_ip']}"
                _emit({
                    "flow":       flow_label,
                    "layer":      4,
                    "confidence": alert["confidence"],
                    "features":   alert["features"],
                    "metadata":   {
                        "dst_ip": alert["dst_ip"],
                        "dst_port": port,
                        "reason": alert["reason"],
                    },
                    "timestamp":  alert["timestamp"],
                }, dashboard_url)
            tracker.cleanup(max_age_hours=168.0)
        except Exception as exc:
            print(
                json.dumps({"error": "layer4_scan_error", "detail": str(exc)}),
                file=sys.stderr, flush=True,
            )


# ---------------------------------------------------------------------------
# Layer 5 background scan
# ---------------------------------------------------------------------------

def _lateral_scan_loop(
    detector: LateralMovementDetector,
    interval: float,
    dashboard_url: Optional[str],
    stop: dict,
) -> None:
    while not stop.get("value"):
        for _ in range(int(interval)):
            if stop.get("value"):
                return
            time.sleep(1)
        try:
            for alert in detector.scan():
                _emit({
                    "flow":       alert["flow_id"],
                    "flow_id":    alert["flow_id"],
                    "layer":      5,
                    "confidence": alert["confidence"],
                    "features":   alert["features"],
                    "metadata":   alert["metadata"],
                    "timestamp":  time.time(),
                }, dashboard_url)
        except Exception as exc:
            print(
                json.dumps({"error": "lateral_scan_error", "detail": str(exc)}),
                file=sys.stderr, flush=True,
            )


# ---------------------------------------------------------------------------
# Segment baseline retrain background thread
# ---------------------------------------------------------------------------

def _baseline_retrain_loop(baseline, interval_hours: float, stop: dict) -> None:
    interval_s = interval_hours * 3600
    while not stop.get("value"):
        for _ in range(int(interval_s)):
            if stop.get("value"):
                return
            time.sleep(1)
        try:
            retrained = baseline.maybe_retrain()
            if retrained:
                print(
                    json.dumps({"info": "baseline_retrained", "segments": retrained}),
                    file=sys.stderr, flush=True,
                )
        except Exception as exc:
            print(
                json.dumps({"warning": "baseline_retrain_error", "detail": str(exc)}),
                file=sys.stderr, flush=True,
            )


# ---------------------------------------------------------------------------
# Config file loader
# ---------------------------------------------------------------------------

def _load_config(path: str) -> dict:
    try:
        import yaml  # type: ignore
        with open(path) as f:
            return yaml.safe_load(f) or {}
    except ImportError:
        pass
    except Exception as exc:
        print(
            json.dumps({"warning": "config_load_failed", "path": path, "detail": str(exc)}),
            file=sys.stderr, flush=True,
        )
    return {}


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="humanentropy-pipeline",
        description="HumanEntropy multi-layer covert-channel detection pipeline.",
    )
    p.add_argument("--config", metavar="PATH", default=None,
                   help="YAML config file (config/pipeline.yaml). CLI flags override config.")
    p.add_argument("--model", metavar="PATH", default="models/classifier.pt")
    p.add_argument("--scaler", metavar="PATH", default="models/scaler.pkl")
    p.add_argument("--tls-model", metavar="PATH", default="models/classifier_tls.pt",
                   help="TLS-specialized classifier (Phase 3.3). Optional.")
    p.add_argument("--tls-scaler", metavar="PATH", default="models/scaler_tls.pkl")
    p.add_argument("--socket", metavar="PATH", default=None,
                   help="Unix socket path instead of stdin.")
    p.add_argument("--nn-threshold", type=float, default=None, metavar="FLOAT",
                   help="Layer 2 threshold. Default: read from threshold.json.")
    p.add_argument("--threshold", type=float, default=0.005,
                   help="Layer 3 second_order_var threshold (default: 0.005).")
    p.add_argument("--consecutive", type=int, default=4,
                   help="Layer 3 consecutive readings to flag (default: 4).")
    p.add_argument("--dashboard-url", metavar="URL", default=None)
    p.add_argument("--db", metavar="PATH", default="humanentropy.db")
    p.add_argument("--baseline", metavar="PATH",
                   default="data/baseline/destinations.json")
    p.add_argument("--layer4-interval", type=float, default=600.0,
                   help="Layer 4 scan interval in seconds (default: 600).")
    p.add_argument("--no-filter-multicast", action="store_true", default=False)
    p.add_argument("--filtered-ports", default="67,68,514,5355",
                   help="Comma-separated ports to hard-suppress.")
    p.add_argument("--monitored-subnets", default=None,
                   help="Comma-separated CIDR subnets (e.g. 172.20.0.0/24,172.21.0.0/24). "
                        "When set, flows where neither IP is in any subnet are skipped.")
    p.add_argument("--ingest-token", default=None, metavar="TOKEN")
    p.add_argument("--no-enrichment", action="store_true", default=False,
                   help="Disable ASN/peer-count enrichment.")
    p.add_argument("--no-dns-detector", action="store_true", default=False,
                   help="Disable DNS C2 detector (port 53 flows will be skipped).")
    p.add_argument("--no-segment-baseline", action="store_true", default=False,
                   help="Disable per-segment IsolationForest baseline.")
    p.add_argument("--transport", choices=["stdin", "kafka", "socket"],
                   default="stdin",
                   help="Input transport (default: stdin).")
    p.add_argument("--kafka-brokers", default="localhost:9092",
                   help="Kafka broker list (comma-separated).")
    p.add_argument("--kafka-topic", default="raw-flows")
    p.add_argument("--no-drift-monitor", action="store_true", default=False,
                   help="Disable concept drift monitor.")
    p.add_argument("--no-graph", action="store_true", default=False,
                   help="Disable graph-based hub+spoke analyzer.")
    p.add_argument("--no-tls", action="store_true", default=False,
                   help="Disable TLS/JA3 fingerprinting.")
    # Deprecated — accepted silently so existing scripts don't break
    p.add_argument("--lstm", metavar="PATH", default=None,
                   help=argparse.SUPPRESS)
    p.add_argument("--ensemble-mode", default="max", help=argparse.SUPPRESS)
    return p


def main(argv=None) -> None:
    global _DB_PATH, _INGEST_TOKEN

    args = build_arg_parser().parse_args(argv)

    # Load YAML config — CLI flags take priority over config values
    cfg: dict = {}
    config_path = args.config or "config/pipeline.yaml"
    if Path(config_path).exists():
        cfg = _load_config(config_path)

    def _cfg(section: str, key: str, fallback):
        return cfg.get(section, {}).get(key, fallback)

    # Resolve settings (CLI > config > default)
    db_path        = args.db
    dashboard_url  = args.dashboard_url or _cfg("integration", "dashboard_url", None)
    layer4_interval = args.layer4_interval

    _DB_PATH     = db_path
    _INGEST_TOKEN = (
        args.ingest_token
        or os.environ.get("HUMANENTROPY_TOKEN")
        or _cfg("integration", "ingest_token", None)
        or None
    )

    _load_cooldowns(db_path)

    # NN threshold
    if args.nn_threshold is None:
        threshold_file = Path(args.model).parent / "threshold.json"
        if threshold_file.exists():
            try:
                stored = json.loads(threshold_file.read_text())
                args.nn_threshold = float(stored.get("threshold", 0.9))
                print(json.dumps({"info": "threshold loaded",
                                  "threshold": args.nn_threshold,
                                  "source": str(threshold_file)}),
                      file=sys.stderr, flush=True)
            except Exception:
                args.nn_threshold = 0.9
        else:
            args.nn_threshold = 0.9

    # Monitored subnets
    import ipaddress as _ipaddress
    _monitored_subnets: list | None = None
    subnets_str = args.monitored_subnets or _cfg("filtering", "monitored_subnets", None)
    if subnets_str:
        _monitored_subnets = []
        for s in str(subnets_str).split(","):
            s = s.strip()
            if s:
                try:
                    _monitored_subnets.append(_ipaddress.ip_network(s, strict=False))
                except ValueError:
                    pass
        if _monitored_subnets:
            print(json.dumps({"info": "subnet filter active",
                              "subnets": [str(n) for n in _monitored_subnets]}),
                  file=sys.stderr, flush=True)
        else:
            _monitored_subnets = None

    # Filtered ports
    _filtered_ports: set[int] = set()
    ports_str = args.filtered_ports or _cfg("filtering", "filtered_ports", "67,68,5355")
    if isinstance(ports_str, list):
        _filtered_ports = {int(p) for p in ports_str}
    else:
        for p in str(ports_str).split(","):
            p = p.strip()
            if p.isdigit():
                _filtered_ports.add(int(p))
    print(json.dumps({"info": "port filter active", "ports": sorted(_filtered_ports)}),
          file=sys.stderr, flush=True)

    # Layer 2 — protocol-routed classifier (Phase 3.3)
    from .classifier import ProtocolRouter
    classifier = ProtocolRouter.from_config(
        generic_model  = args.model,
        generic_scaler = args.scaler,
        tls_model      = args.tls_model,
        tls_scaler     = args.tls_scaler,
    )
    loaded_names = []
    if classifier._generic and classifier._generic.loaded:
        loaded_names.append("generic")
    if classifier._tls and classifier._tls.loaded:
        loaded_names.append("tls")
    print(
        json.dumps({"info": f"Layer 2 loaded: {loaded_names or ['none (heuristics + L3 only)']}",
                    "threshold": args.nn_threshold}),
        file=sys.stderr, flush=True,
    )

    if args.lstm:
        print(json.dumps({"warning": "LSTM support removed in Phase 3.4 — "
                          "--lstm flag ignored. Use segment baseline instead."}),
              file=sys.stderr, flush=True)

    # Layer 3
    monitor = SecondOrderMonitor(
        threshold=args.threshold,
        consecutive_required=args.consecutive,
    )

    # Resolve enterprise-internal subnets (ent-net only, excluding ext-net C2 subnets).
    # Used by both L4 (is_internal check) and L5 (lateral movement scope).
    lateral_subnets_raw = (
        os.environ.get("HE_LATERAL_SUBNETS")
        or _cfg("detection", "lateral_subnets", None)
    )
    if lateral_subnets_raw:
        lateral_subnets = [s.strip() for s in str(lateral_subnets_raw).split(",") if s.strip()]
    elif _monitored_subnets:
        import ipaddress as _ip2
        _ws_nets = [_ip2.ip_network("172.16.0.0/12"), _ip2.ip_network("192.168.0.0/16")]
        lateral_subnets = [
            str(n) for n in _monitored_subnets
            if any(n.subnet_of(w) or n.overlaps(w) for w in _ws_nets)
        ] or [str(_monitored_subnets[0])]
    else:
        lateral_subnets = ["172.22.0.0/24"]

    # Layer 4 — ext-net C2 IPs are "external" from L4's perspective (not in lateral_subnets)
    # so they get the is_new signal and fire at is_regular(0.4) + is_new(0.3) = 0.7
    baseline_path = args.baseline if Path(args.baseline).exists() else None
    tracker = LongTermTracker(
        db_path=db_path,
        baseline_path=baseline_path,
        monitored_subnets=lateral_subnets,
    )
    print(json.dumps({"info": "Layer 4 initialized", "db": db_path,
                      "baseline": baseline_path or "none",
                      "scan_interval_s": layer4_interval}),
          file=sys.stderr, flush=True)

    # Layer 5 — lateral movement detector (ent-net only)
    lateral_detector = LateralMovementDetector(monitored_subnets=lateral_subnets)
    print(json.dumps({"info": "Layer 5 initialized", "subnets": lateral_subnets}),
          file=sys.stderr, flush=True)

    # ASN enricher
    enricher = None
    if not args.no_enrichment and not _cfg("enrichment", "enabled", True) is False:
        try:
            from ..enrichment.asn import ASNEnricher
            enricher = ASNEnricher()
            print(json.dumps({"info": "ASN enrichment enabled"}),
                  file=sys.stderr, flush=True)
        except Exception as exc:
            print(json.dumps({"warning": "enrichment_init_failed", "detail": str(exc)}),
                  file=sys.stderr, flush=True)

    # DNS detector
    dns_detector = None
    if not args.no_dns_detector and _cfg("detection", "dns_detector", True):
        try:
            from ..detection.dns_detector import DNSDetector
            dns_detector = DNSDetector()
            print(json.dumps({"info": "DNS C2 detector enabled"}),
                  file=sys.stderr, flush=True)
        except Exception as exc:
            print(json.dumps({"warning": "dns_detector_init_failed", "detail": str(exc)}),
                  file=sys.stderr, flush=True)

    # Segment baseline
    segment_baseline = None
    if not args.no_segment_baseline and _cfg("detection", "segment_baseline", True):
        try:
            from ..detection.segment_baseline import SegmentBaseline
            segment_baseline = SegmentBaseline.load(
                _cfg("detection", "segment_baseline_dir", None)
            )
            print(json.dumps({"info": "Segment baseline enabled",
                              "segments_loaded": len(segment_baseline._models)}),
                  file=sys.stderr, flush=True)
        except Exception as exc:
            print(json.dumps({"warning": "segment_baseline_init_failed",
                              "detail": str(exc)}),
                  file=sys.stderr, flush=True)

    # Graph analyzer (Phase 6)
    graph_analyzer = None
    if not args.no_graph:
        try:
            from ..detection.graph_analyzer import GraphAnalyzer
            graph_analyzer = GraphAnalyzer()
            print(json.dumps({"info": "graph_analyzer_enabled"}),
                  file=sys.stderr, flush=True)
        except Exception as exc:
            print(json.dumps({"warning": "graph_analyzer_init_failed", "detail": str(exc)}),
                  file=sys.stderr, flush=True)

    # TLS fingerprinter (Phase 2.3)
    tls_fingerprinter = None
    if not args.no_tls:
        try:
            from ..enrichment.tls import TLSFingerprinter
            tls_fingerprinter = TLSFingerprinter.load(
                _cfg("enrichment", "ja3_list", None)
            )
        except Exception as exc:
            print(json.dumps({"warning": "tls_fingerprinter_init_failed",
                              "detail": str(exc)}),
                  file=sys.stderr, flush=True)

    # Drift monitor
    drift_monitor = None
    if not args.no_drift_monitor:
        try:
            from .drift_monitor import DriftMonitor
            drift_ref = _cfg("detection", "drift_ref", "models/drift_ref.json")
            drift_monitor = DriftMonitor.load(drift_ref)
        except Exception as exc:
            print(json.dumps({"warning": "drift_monitor_init_failed",
                              "detail": str(exc)}),
                  file=sys.stderr, flush=True)

    if dashboard_url:
        print(json.dumps({"info": "Dashboard relay enabled", "url": dashboard_url}),
              file=sys.stderr, flush=True)

    # Background threads
    stop = {"value": False}

    threading.Thread(
        target=_layer4_scan_loop,
        args=(tracker, layer4_interval, dashboard_url, stop),
        daemon=True,
    ).start()

    threading.Thread(
        target=_lateral_scan_loop,
        args=(lateral_detector, 120.0, dashboard_url, stop),
        daemon=True,
    ).start()

    if segment_baseline is not None:
        threading.Thread(
            target=_baseline_retrain_loop,
            args=(segment_baseline, 168.0, stop),  # retrain weekly
            daemon=True,
        ).start()

    if graph_analyzer is not None:
        threading.Thread(
            target=_graph_scan_loop,
            args=(graph_analyzer, 600.0, dashboard_url, stop),  # scan every 10 min
            daemon=True,
        ).start()

    if enricher is not None:
        def _enricher_cleanup_loop():
            while not stop.get("value"):
                time.sleep(3600)
                enricher.cleanup_peers()
        threading.Thread(target=_enricher_cleanup_loop, daemon=True).start()

    # Input source
    transport_mode = args.transport or _cfg("transport", "mode", "stdin")
    try:
        from ..transport.consumer import Consumer
        if transport_mode == "kafka":
            brokers = args.kafka_brokers.split(",") if args.kafka_brokers else ["localhost:9092"]
            source = Consumer.from_config(
                mode="kafka", brokers=brokers, topic=args.kafka_topic,
            )
        elif args.socket or transport_mode == "socket":
            source = Consumer.from_config(
                mode="socket", socket_path=args.socket,
            )
        else:
            source = Consumer.from_config(mode="stdin")
    except ImportError:
        # Transport layer not yet importable (shouldn't happen but fail gracefully)
        from ..transport.consumer import _StdinConsumer
        source = _StdinConsumer()

    # Main loop
    try:
        for event in source:
            try:
                # Consumer yields FlowEvent objects; convert to legacy dict for
                # backward compat with classifier/heuristics that expect dicts
                if hasattr(event, "to_legacy_dict"):
                    features = event.to_legacy_dict()
                    ts = event.end_ts or event.start_ts or time.time()
                else:
                    features = event  # already a dict (shouldn't happen)
                    ts = time.time()

                if _should_skip_flow(
                    features,
                    filter_multicast=not args.no_filter_multicast,
                    filtered_ports=_filtered_ports,
                    monitored_subnets=_monitored_subnets,
                ):
                    continue

                process_feature_vector(
                    features,
                    classifier,
                    monitor,
                    tracker=tracker,
                    timestamp=ts,
                    nn_threshold=args.nn_threshold,
                    dashboard_url=dashboard_url,
                    enricher=enricher,
                    dns_detector=dns_detector,
                    segment_baseline=segment_baseline,
                    drift_monitor=drift_monitor,
                    graph_analyzer=graph_analyzer,
                    tls_fingerprinter=tls_fingerprinter,
                    lateral_detector=lateral_detector,
                )
            except Exception as exc:
                print(
                    json.dumps({"error": "processing_error", "detail": str(exc)}),
                    file=sys.stderr, flush=True,
                )
    finally:
        stop["value"] = True
        source.close()


if __name__ == "__main__":
    main()
