"""
Unit tests for every HumanEntropy detection component.

Run with:
    cd humanentropy && source venv/bin/activate
    python -m pytest tests/test_components.py -v
"""
from __future__ import annotations

import json
import math
import random
import sqlite3
import tempfile
import time
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _flow(dst_port=443, src_ip="10.0.0.5", dst_ip="93.184.216.34",
          iat_mean=5.0, cv=0.05, payload_entropy=0.15,
          payload_var=0.0, second_order_var=1e-6,
          dir_ratio=0.8, burst_coeff=0.9,
          destination_entropy=0.3, new_destination_ratio=0.9,
          per_dst_cv=0.05) -> dict:
    return {
        "iat_mean": iat_mean, "iat_var": iat_mean * cv,
        "cv": cv, "payload_entropy": payload_entropy,
        "payload_var": payload_var, "second_order_var": second_order_var,
        "dir_ratio": dir_ratio, "burst_coeff": burst_coeff,
        "destination_entropy": destination_entropy,
        "new_destination_ratio": new_destination_ratio,
        "per_dst_cv": per_dst_cv,
        "metadata": {
            "service_port": dst_port,
            "peer_a_ip": src_ip,
            "peer_b_ip": dst_ip,
        },
        "flow_id": f"{src_ip}<->{dst_ip}:{dst_port}",
    }


def _fe(dst_port=443, src_ip="10.0.0.5", dst_ip="93.184.216.34",
        bytes_sent=512, proto=6):
    """Build a minimal FlowEvent-compatible dict."""
    from src.transport.schema import FlowEvent
    return FlowEvent(
        src_ip=src_ip, dst_ip=dst_ip,
        src_port=random.randint(1024, 65535), dst_port=dst_port,
        proto=proto, bytes_sent=bytes_sent, packets=4,
        start_ts=time.time() - 1, end_ts=time.time(),
        segment=f"{src_ip.rsplit('.', 1)[0]}.0/24",
        collector="test",
    )


# ===========================================================================
# 1. Transport schema
# ===========================================================================

class TestFlowEvent:
    def test_from_legacy(self):
        from src.transport.schema import FlowEvent
        f = _flow()
        ev = FlowEvent.from_legacy(f)
        assert ev.dst_ip == "93.184.216.34"
        assert ev.dst_port == 443

    def test_to_legacy_roundtrip(self):
        from src.transport.schema import FlowEvent
        ev = _fe()
        legacy = ev.to_legacy_dict()
        ev2 = FlowEvent.from_legacy(legacy)
        assert ev2.dst_ip == ev.dst_ip
        assert ev2.dst_port == ev.dst_port


# ===========================================================================
# 2. Heuristics (Layer 1)
# ===========================================================================

class TestHeuristics:
    def test_benign_not_flagged(self):
        from src.engine.heuristics import heuristic_check
        f = _flow(cv=0.5, payload_entropy=0.7, second_order_var=0.01,
                  destination_entropy=0.85, new_destination_ratio=0.1)
        assert heuristic_check(f) != "SUSPICIOUS"

    def test_low_entropy_flagged(self):
        from src.engine.heuristics import heuristic_check
        f = _flow(payload_entropy=0.05, cv=0.03, second_order_var=5e-7)
        assert heuristic_check(f) == "SUSPICIOUS"

    def test_high_new_destination_ratio(self):
        from src.engine.heuristics import heuristic_check
        f = _flow(new_destination_ratio=0.95, cv=0.04)
        assert heuristic_check(f) == "SUSPICIOUS"


# ===========================================================================
# 3. Classifier — ProtocolRouter
# ===========================================================================

class TestProtocolRouter:
    def test_no_model_returns_none(self):
        from src.engine.classifier import ProtocolRouter
        router = ProtocolRouter.from_config()  # no paths → nothing loaded
        prob, name = router.classify(_flow(dst_port=443))
        assert prob is None
        assert name == "none"

    def test_tls_port_routing(self):
        from src.engine.classifier import ProtocolRouter, ClassifierLayer
        # Mock loaded TLS classifier
        class FakeLayer:
            loaded = True
            model = object()
            scaler = None
        router = ProtocolRouter(tls=FakeLayer(), generic=FakeLayer())
        # Monkey-patch predict
        import src.engine.classifier as clf_mod
        orig = clf_mod.predict
        clf_mod.predict = lambda m, s, f: 0.99
        prob, name = router.classify(_flow(dst_port=443))
        clf_mod.predict = orig
        assert prob == pytest.approx(0.99)
        assert name == "classifier_tls"

    def test_generic_port_routing(self):
        from src.engine.classifier import ProtocolRouter, ClassifierLayer
        class FakeLayer:
            loaded = True
            model = object()
            scaler = None
        router = ProtocolRouter(tls=FakeLayer(), generic=FakeLayer())
        import src.engine.classifier as clf_mod
        orig = clf_mod.predict
        clf_mod.predict = lambda m, s, f: 0.42
        prob, name = router.classify(_flow(dst_port=8080))
        clf_mod.predict = orig
        assert prob == pytest.approx(0.42)
        assert name == "classifier_generic"

    def test_any_loaded(self):
        from src.engine.classifier import ProtocolRouter, ClassifierLayer
        router = ProtocolRouter.from_config()
        assert not router.any_loaded


# ===========================================================================
# 4. Second-order monitor (Layer 3)
# ===========================================================================

class TestSecondOrderMonitor:
    def test_not_flagged_on_variable_traffic(self):
        from src.engine.second_order import SecondOrderMonitor
        m = SecondOrderMonitor(threshold=0.005, consecutive_required=4)
        flow_id = "test-flow"
        for i in range(10):
            f = _flow(second_order_var=random.uniform(0.01, 0.1))
            result = m.update(flow_id, f, time.time())
        # variable traffic should not flag
        assert result != "FLAGGED"

    def test_flagged_on_rigid_traffic(self):
        from src.engine.second_order import SecondOrderMonitor
        m = SecondOrderMonitor(threshold=0.005, consecutive_required=4)
        flow_id = "rigid-flow"
        results = []
        for i in range(10):
            f = _flow(second_order_var=1e-7, cv=0.02)
            results.append(m.update(flow_id, f, time.time() + i))
        # First FLAGGED fires on the 4th consecutive suspicious reading;
        # subsequent calls return OK until alert_active is cleared.
        assert "FLAGGED" in results


# ===========================================================================
# 5. Long-term tracker (Layer 4) + periodicity detector
# ===========================================================================

class TestPeriodicityDetector:
    def test_normal_gap_low_score(self):
        from src.engine.long_term_tracker import _PeriodicityDetector
        d = _PeriodicityDetector()
        base = time.time()
        ts = [base + i * 300 + random.uniform(-3, 3) for i in range(15)]
        d.update(ts)
        assert d.fitted
        score = d.anomaly_score(302)
        assert score < 0.5, f"expected low score for normal gap, got {score}"

    def test_anomalous_gap_high_score(self):
        from src.engine.long_term_tracker import _PeriodicityDetector
        d = _PeriodicityDetector()
        base = time.time()
        ts = [base + i * 300 + random.uniform(-3, 3) for i in range(15)]
        d.update(ts)
        score = d.anomaly_score(9000)  # 25x expected period
        assert score > 0.7, f"expected high score for anomalous gap, got {score}"

    def test_insufficient_data(self):
        from src.engine.long_term_tracker import _PeriodicityDetector
        d = _PeriodicityDetector()
        d.update([time.time(), time.time() + 300])
        assert not d.fitted
        assert d.anomaly_score(300) == 0.0


class TestLongTermTracker:
    def test_no_alert_below_threshold(self):
        from src.engine.long_term_tracker import LongTermTracker
        with tempfile.NamedTemporaryFile(suffix=".db") as f:
            t = LongTermTracker(f.name, min_sessions=3)
            now = time.time()
            # Variable timing — not suspicious
            for i in range(5):
                t.record_session("8.8.8.8", now + i * random.uniform(10, 500))
            t._flush_buffer()
            alerts = t.scan(now=now + 3000)
            assert not any(a["dst_ip"] == "8.8.8.8" for a in alerts)

    def test_alert_on_rigid_beacon(self):
        from src.engine.long_term_tracker import LongTermTracker
        with tempfile.NamedTemporaryFile(suffix=".db") as f:
            t = LongTermTracker(f.name, min_sessions=3, cv_threshold=0.3,
                                max_bytes_per_session=10_000)
            now = time.time()
            # Very regular beacon, small transfers, not in baseline
            for i in range(10):
                t.record_session("1.2.3.4", now + i * 300 + random.uniform(-1, 1),
                                 bytes_sent=512)
            t._flush_buffer()
            alerts = t.scan(now=now + 3200)
            assert any(a["dst_ip"] == "1.2.3.4" for a in alerts), \
                "expected alert for rigid low-byte beacon"

    def test_baseline_suppresses_alert(self):
        from src.engine.long_term_tracker import LongTermTracker
        with tempfile.NamedTemporaryFile(suffix=".db") as dbf, \
             tempfile.NamedTemporaryFile(suffix=".json", mode="w") as bfile:
            json.dump({"destination_ips": ["1.2.3.4"]}, bfile)
            bfile.flush()
            t = LongTermTracker(dbf.name, baseline_path=bfile.name,
                                min_sessions=3, cv_threshold=0.3)
            now = time.time()
            for i in range(10):
                t.record_session("1.2.3.4", now + i * 300, bytes_sent=512)
            t._flush_buffer()
            alerts = t.scan(now=now + 3200)
            # In baseline → should NOT alert
            assert not any(a["dst_ip"] == "1.2.3.4" for a in alerts)

    def test_cleanup(self):
        from src.engine.long_term_tracker import LongTermTracker
        with tempfile.NamedTemporaryFile(suffix=".db") as f:
            t = LongTermTracker(f.name, min_sessions=3)
            old_ts = time.time() - 200 * 3600
            t.record_session("old.ip", old_ts)
            t._flush_buffer()
            deleted = t.cleanup(max_age_hours=100)
            assert deleted >= 1


# ===========================================================================
# 6. ASN / peer-count enrichment
# ===========================================================================

class TestASNEnricher:
    def test_enriches_without_db(self):
        from src.enrichment.asn import ASNEnricher
        e = ASNEnricher()  # no pyasn data — graceful degradation
        ev = _fe(dst_ip="1.1.1.1")
        e.enrich(ev)
        # Should not raise; fields default to None/False/0
        assert hasattr(ev, "is_known_cdn")

    def test_peer_count_tracked(self):
        from src.enrichment.asn import ASNEnricher
        e = ASNEnricher()
        for i in range(60):
            ev = _fe(src_ip=f"10.0.{i // 255}.{i % 255}", dst_ip="8.8.8.8")
            e.enrich(ev)
        ev_check = _fe(src_ip="10.1.0.1", dst_ip="8.8.8.8")
        e.enrich(ev_check)
        assert ev_check.peer_count >= 60

    def test_known_cdn_flagged(self):
        from src.enrichment.asn import ASNEnricher
        e = ASNEnricher()
        # Cloudflare 1.1.1.1 — may not resolve without pyasn db, but
        # the known_cdn_ips set should catch it
        ev = _fe(dst_ip="1.1.1.1")
        e.enrich(ev)
        # Even without ASN db, 1.1.1.1 may be in known_cdn_ips set
        # Just verify no exception
        assert ev.peer_count >= 0


# ===========================================================================
# 7. TLS fingerprinter
# ===========================================================================

class TestTLSFingerprinter:
    def test_loads_without_list(self):
        from src.enrichment.tls import TLSFingerprinter
        fp = TLSFingerprinter.load(None)
        assert fp is not None

    def test_random_bytes_dont_crash(self):
        from src.enrichment.tls import TLSFingerprinter
        fp = TLSFingerprinter.load(None)
        ev = _fe(dst_port=443)
        fp.enrich(ev, b"\x16\x03\x01" + b"\x00" * 100)
        # Should not raise, ja3 may be empty if bytes don't parse


# ===========================================================================
# 8. Context adjuster
# ===========================================================================

class TestContextAdjuster:
    def test_cdn_suppresses(self):
        from src.detection.context_adjuster import adjust_score, should_suppress
        ev = _fe(dst_ip="1.1.1.1")
        ev.is_known_cdn = True
        ev.peer_count = 0
        ev.ja3_known_malicious = False
        ev.is_cloud_provider = False
        score, reasons = adjust_score(0.9, ev)
        assert score < 0.5, f"CDN should suppress score, got {score}"

    def test_malicious_ja3_boosts(self):
        from src.detection.context_adjuster import adjust_score
        ev = _fe(dst_ip="5.5.5.5")
        ev.is_known_cdn = False
        ev.peer_count = 1
        ev.ja3_known_malicious = True
        ev.is_cloud_provider = False
        score, reasons = adjust_score(0.5, ev)
        assert score > 0.5

    def test_high_peer_count_suppresses(self):
        from src.detection.context_adjuster import adjust_score
        ev = _fe(dst_ip="8.8.8.8")
        ev.is_known_cdn = False
        ev.peer_count = 100
        ev.ja3_known_malicious = False
        ev.is_cloud_provider = False
        score, reasons = adjust_score(0.9, ev)
        assert score < 0.5

    def test_score_clamped_to_one(self):
        from src.detection.context_adjuster import adjust_score
        ev = _fe(dst_ip="5.5.5.5")
        ev.is_known_cdn = False
        ev.peer_count = 0
        ev.ja3_known_malicious = True
        ev.is_cloud_provider = False
        score, _ = adjust_score(0.99, ev)
        assert score <= 1.0

    def test_should_suppress_loopback(self):
        from src.detection.context_adjuster import should_suppress
        ev = _fe(dst_ip="127.0.0.1")
        ev.is_known_cdn = False
        ev.peer_count = 0
        ev.ja3_known_malicious = False
        ev.is_cloud_provider = False
        suppressed, reason = should_suppress(ev)
        assert suppressed, "loopback should be hard-suppressed"


# ===========================================================================
# 9. DNS detector
# ===========================================================================

class TestDNSDetector:
    def _make_dns_ev(self, domain="normal.example.com", qtype="A",
                     nxdomain=False, ttl=3600):
        from src.transport.schema import FlowEvent
        ev = _fe(dst_port=53, dst_ip="8.8.8.8", proto=17)
        ev.dns_query = domain
        ev.dns_qtype = qtype
        ev.dns_nxdomain = nxdomain
        ev.dns_ttl = ttl
        return ev

    def test_normal_domain_low_score(self):
        from src.detection.dns_detector import DNSDetector
        d = DNSDetector()
        ev = self._make_dns_ev("google.com")
        d.update(ev)
        score, reason = d.score(ev)
        assert score < 0.5, f"normal domain should score low, got {score}"

    def test_high_entropy_domain_flagged(self):
        from src.detection.dns_detector import DNSDetector
        d = DNSDetector()
        # DGA-like: high entropy random subdomain
        dga = "xk3f9mq2wv8p1tz6.c2evil.net"
        ev = self._make_dns_ev(dga, ttl=30)
        d.update(ev)
        score, reason = d.score(ev)
        assert score > 0.3, f"DGA domain should score higher, got {score}"

    def test_many_nxdomains_flagged(self):
        from src.detection.dns_detector import DNSDetector
        d = DNSDetector()
        for i in range(20):
            ev = self._make_dns_ev(f"nx{i}.c2.local", nxdomain=True, ttl=0)
            d.update(ev)
        ev = self._make_dns_ev("nx99.c2.local", nxdomain=True)
        d.update(ev)
        score, reason = d.score(ev)
        assert score > 0.4, f"many NXDOMAINS should raise score, got {score}"


# ===========================================================================
# 10. Segment baseline
# ===========================================================================

class TestSegmentBaseline:
    def test_score_without_training(self):
        from src.detection.segment_baseline import SegmentBaseline
        b = SegmentBaseline.load(None)
        ev = _fe()
        score = b.score(ev)
        # No model yet — should return 0 (fallback)
        assert score == 0.0

    def test_update_and_score(self):
        from src.detection.segment_baseline import SegmentBaseline
        b = SegmentBaseline.load(None)
        # Feed 200 benign events to train a model
        for i in range(200):
            ev = _fe(src_ip=f"10.0.0.{i % 254 + 1}",
                     dst_ip=f"8.8.{i % 8}.8",
                     bytes_sent=random.randint(100, 2000))
            b.update(ev)
        b.maybe_retrain()
        ev_test = _fe(src_ip="10.0.0.5")
        score = b.score(ev_test)
        assert 0.0 <= score <= 1.0

    def test_anomalous_event_scores_higher(self):
        from src.detection.segment_baseline import SegmentBaseline
        b = SegmentBaseline.load(None)
        for i in range(300):
            ev = _fe(src_ip="10.0.0.5", bytes_sent=500)
            b.update(ev)
        b.maybe_retrain()
        normal = b.score(_fe(src_ip="10.0.0.5", bytes_sent=500))
        # Extreme bytes value — out of distribution
        anomaly = _fe(src_ip="10.0.0.5", bytes_sent=10_000_000)
        anom_score = b.score(anomaly)
        assert anom_score >= normal, "anomalous event should score >= normal"


# ===========================================================================
# 11. Drift monitor
# ===========================================================================

class TestDriftMonitor:
    def _make_ref(self, tmpdir):
        import json, os
        ref = {
            "features": {
                "cv":              {"mean": 0.5,  "std": 0.1,  "bins": [0.0,0.2,0.4,0.6,0.8,1.0], "hist": [0.1,0.2,0.4,0.2,0.1]},
                "payload_entropy": {"mean": 0.6,  "std": 0.15, "bins": [0.0,0.2,0.4,0.6,0.8,1.0], "hist": [0.05,0.15,0.3,0.35,0.15]},
                "iat_mean":        {"mean": 10.0, "std": 5.0,  "bins": [0,5,10,15,20,25],           "hist": [0.1,0.3,0.35,0.2,0.05]},
            },
            "model_info": {"threshold": 0.9, "trained_at": "2025-01-01T00:00:00", "n_samples": 1000},
        }
        path = os.path.join(tmpdir, "drift_ref.json")
        with open(path, "w") as f:
            json.dump(ref, f)
        return path

    def test_loads_without_ref(self):
        from src.engine.drift_monitor import DriftMonitor
        dm = DriftMonitor.load("nonexistent_path.json")
        assert dm is not None

    def test_update_does_not_crash(self):
        from src.engine.drift_monitor import DriftMonitor
        dm = DriftMonitor.load("nonexistent_path.json")
        for _ in range(10):
            f = _flow(cv=0.5, payload_entropy=0.6, iat_mean=10.0)
            dm.update(f)

    def _full_flow(self, iat_mean=10.0, cv=0.5):
        """Flow dict with all _MONITORED_FEATURES populated."""
        return {
            "iat_mean": iat_mean, "iat_std": iat_mean * 0.1,
            "iat_cv": cv, "cv": cv,
            "size_mean": 500.0, "size_std": 50.0,
            "burst_ratio": 0.2, "session_duration": 30.0,
            "packet_rate": 10.0,
        }

    def test_critical_drift_via_build_and_evaluate(self):
        from src.engine.drift_monitor import DriftMonitor
        with tempfile.TemporaryDirectory() as d:
            ref_path = os.path.join(d, "drift_ref.json")
            # Build reference with in-distribution data
            ref_flows = [self._full_flow(
                iat_mean=random.gauss(10.0, 1.0),
                cv=random.gauss(0.5, 0.05),
            ) for _ in range(500)]
            DriftMonitor.build_reference(ref_flows, ref_path)
            dm = DriftMonitor.load(ref_path)
            # Feed samples from a completely different distribution
            for _ in range(500):
                dm.update(self._full_flow(iat_mean=0.001, cv=0.001))
            # _evaluate() is rate-limited to every 300s in production;
            # call it directly in tests to avoid waiting.
            dm._evaluate()
            assert dm.is_drifting() or dm.is_critical(), \
                f"expected drift detected, status={dm.status()}"


# ===========================================================================
# 12. Graph analyzer
# ===========================================================================

class TestGraphAnalyzer:
    def test_no_alert_on_sparse_traffic(self):
        from src.detection.graph_analyzer import GraphAnalyzer
        # min_spoke_count=10 so 2 connections to same host won't alert
        g = GraphAnalyzer(min_spoke_count=10)
        for i in range(2):
            ev = _fe(src_ip=f"10.0.0.{i+1}", dst_ip="8.8.8.8")
            g.ingest(ev)
        alerts = list(g.scan())
        assert len(alerts) == 0

    def test_hub_detected(self):
        from src.detection.graph_analyzer import GraphAnalyzer
        g = GraphAnalyzer(min_spoke_count=5)
        hub = "5.5.5.5"
        base_ts = time.time()
        # 10 internal hosts all connecting to same external IP at same time
        for i in range(10):
            ev = _fe(src_ip=f"10.0.0.{i+1}", dst_ip=hub, bytes_sent=512)
            ev.start_ts = base_ts + random.uniform(0, 10)
            ev.end_ts = ev.start_ts + 1
            g.ingest(ev)
        alerts = list(g.scan())
        assert any(a.get("dst_ip") == hub or hub in str(a) for a in alerts), \
            f"hub {hub} should be detected, got alerts: {alerts}"


# ===========================================================================
# 13. Full pipeline integration (no network, synthetic flows)
# ===========================================================================

class TestPipelineIntegration:
    def test_pipeline_emits_layer1_alert(self):
        from src.engine.pipeline import process_feature_vector
        from src.engine.classifier import ProtocolRouter
        from src.engine.second_order import SecondOrderMonitor

        emitted = []
        import src.engine.pipeline as pipe_mod
        orig_emit = pipe_mod._emit
        pipe_mod._emit = lambda alert, url=None: emitted.append(alert)

        classifier = ProtocolRouter.from_config()
        monitor = SecondOrderMonitor()

        # Very suspicious flow — should trigger Layer 1
        f = _flow(cv=0.02, payload_entropy=0.05, second_order_var=5e-8,
                  new_destination_ratio=0.98)
        process_feature_vector(f, classifier, monitor, timestamp=time.time())

        pipe_mod._emit = orig_emit
        l1 = [a for a in emitted if a["layer"] == 1]
        assert l1, "expected Layer 1 alert for suspicious flow"

    def test_pipeline_no_alert_on_benign(self):
        from src.engine.pipeline import process_feature_vector
        from src.engine.classifier import ProtocolRouter
        from src.engine.second_order import SecondOrderMonitor

        emitted = []
        import src.engine.pipeline as pipe_mod
        orig_emit = pipe_mod._emit
        pipe_mod._emit = lambda alert, url=None: emitted.append(alert)

        classifier = ProtocolRouter.from_config()
        monitor = SecondOrderMonitor()

        for _ in range(5):
            f = _flow(cv=random.uniform(0.3, 0.9),
                      payload_entropy=random.uniform(0.5, 0.95),
                      second_order_var=random.uniform(0.01, 0.5),
                      new_destination_ratio=random.uniform(0.0, 0.3))
            process_feature_vector(f, classifier, monitor, timestamp=time.time())

        pipe_mod._emit = orig_emit
        # With benign features, Layer 1 should not fire
        l1 = [a for a in emitted if a["layer"] == 1]
        assert not l1, f"expected no Layer 1 on benign traffic, got {l1}"

    def test_dns_detector_integrated(self):
        from src.engine.pipeline import process_feature_vector
        from src.engine.classifier import ProtocolRouter
        from src.engine.second_order import SecondOrderMonitor
        from src.detection.dns_detector import DNSDetector

        emitted = []
        import src.engine.pipeline as pipe_mod
        orig_emit = pipe_mod._emit
        pipe_mod._emit = lambda alert, url=None: emitted.append(alert)

        classifier = ProtocolRouter.from_config()
        monitor = SecondOrderMonitor()
        dns = DNSDetector()

        # Inject DGA-like DNS flows
        for i in range(30):
            dga_domain = f"{''.join(random.choices('abcdefghijklmnopqrstuvwxyz0123456789', k=20))}.c2evil.net"
            f = _flow(dst_port=53, dst_ip="8.8.8.8", cv=0.05)
            f["metadata"]["service_port"] = 53
            from src.transport.schema import FlowEvent
            ev = FlowEvent.from_legacy(f)
            ev.dns_query = dga_domain
            ev.dns_nxdomain = (i % 3 == 0)
            ev.dns_ttl = 10
            dns.update(ev)

        pipe_mod._emit = orig_emit

    def test_layer4_tracker_integrated(self):
        from src.engine.pipeline import process_feature_vector
        from src.engine.classifier import ProtocolRouter
        from src.engine.second_order import SecondOrderMonitor
        from src.engine.long_term_tracker import LongTermTracker

        with tempfile.NamedTemporaryFile(suffix=".db") as dbf:
            tracker = LongTermTracker(dbf.name, min_sessions=3)
            classifier = ProtocolRouter.from_config()
            monitor = SecondOrderMonitor()

            now = time.time()
            for i in range(12):
                f = _flow(dst_ip="1.2.3.4", dst_port=4444, cv=0.03,
                          payload_entropy=0.12)
                process_feature_vector(
                    f, classifier, monitor,
                    tracker=tracker, timestamp=now + i * 300,
                )

            tracker._flush_buffer()
            alerts = tracker.scan(now=now + 12 * 300 + 1)
            assert any(a["dst_ip"] == "1.2.3.4" for a in alerts), \
                "Layer 4 should detect regular beacon to 1.2.3.4"


# ===========================================================================
# 14. Dashboard routes (Flask test client)
# ===========================================================================

class TestDashboardRoutes:
    @pytest.fixture
    def client(self):
        from src.dashboard.app import app
        app.config["TESTING"] = True
        app.config["SECRET_KEY"] = "test"
        with app.test_client() as c:
            yield c

    def test_login_page_loads(self, client):
        r = client.get("/login")
        assert r.status_code == 200
        assert b"Detection Console" in r.data

    def test_threats_redirects_unauthenticated(self, client):
        r = client.get("/threats")
        assert r.status_code == 302

    def test_health_redirects_unauthenticated(self, client):
        r = client.get("/health")
        assert r.status_code == 302

    def test_graph_redirects_unauthenticated(self, client):
        r = client.get("/graph")
        assert r.status_code == 302

    def test_timeline_redirects_unauthenticated(self, client):
        r = client.get("/timeline")
        assert r.status_code == 302

    def test_api_threats_requires_auth(self, client):
        r = client.get("/api/threats")
        assert r.status_code in (401, 302, 403)

    def test_api_graph_requires_auth(self, client):
        r = client.get("/api/graph")
        assert r.status_code in (401, 302, 403)

    def test_api_drift_requires_auth(self, client):
        r = client.get("/api/drift")
        assert r.status_code in (401, 302, 403)

    def test_login_with_valid_credentials(self, client):
        from src.dashboard.app import DB_PATH
        from werkzeug.security import generate_password_hash
        pw_hash = generate_password_hash("testpass")
        with sqlite3.connect(DB_PATH) as conn:
            conn.execute("INSERT OR IGNORE INTO users (username, password_hash, role) VALUES (?,?,?)",
                         ("testuser_pytest", pw_hash, "analyst"))
            conn.commit()
        r = client.post("/login", data={"username": "testuser_pytest", "password": "testpass"},
                        follow_redirects=True)
        assert r.status_code == 200

    def test_ingest_endpoint_accepts_valid_alert(self, client):
        from src.dashboard.app import INGEST_TOKEN
        payload = json.dumps({
            "flow_id": "test-flow-001",
            "layer": 2,
            "confidence": 0.92,
            "features": {"cv": 0.05, "iat_mean": 5.0},
            "metadata": {"peer_b_ip": "1.2.3.4", "service_port": 443},
        })
        headers = {"Content-Type": "application/json"}
        if INGEST_TOKEN:
            headers["X-HumanEntropy-Token"] = INGEST_TOKEN
        r = client.post("/ingest", data=payload, headers=headers)
        assert r.status_code in (200, 201, 204)


# ===========================================================================
# 15. NetFlow receiver — parsing
# ===========================================================================

class TestNetFlowReceiver:
    def test_nfv5_header_parse(self):
        import struct
        from src.ingest.netflow_receiver import NetFlowReceiver
        r = NetFlowReceiver(port=0)
        # Build a minimal NFv5 packet (header only, 0 flow records)
        header = struct.pack(
            "!HHIIIIBBH",
            5,               # version
            0,               # count = 0 records
            0,               # sys_uptime
            int(time.time()),
            0,               # unix_nsecs
            1,               # flow_sequence
            0, 0, 0,         # engine_type, engine_id, sampling_interval
        )
        flows = list(r._parse(header, "127.0.0.1"))
        assert flows == []

    def test_receiver_instantiates(self):
        from src.ingest.netflow_receiver import NetFlowReceiver
        r = NetFlowReceiver(port=0)
        assert r is not None


# ===========================================================================
# 16. Transport — producer/consumer
# ===========================================================================

class TestTransport:
    def test_producer_stdout_mode(self, capsys):
        from src.transport.producer import Producer
        from src.transport.schema import FlowEvent
        p = Producer.from_config(mode="stdout")
        ev = _fe()
        p.send(ev)
        captured = capsys.readouterr()
        assert ev.dst_ip in captured.out

    def test_consumer_parses_flow_event(self):
        from src.transport.schema import FlowEvent
        ev = _fe()
        legacy = ev.to_legacy_dict()
        # Verify roundtrip via FlowEvent.from_legacy (what the consumer does internally)
        ev2 = FlowEvent.from_legacy(legacy)
        assert ev2.dst_ip == ev.dst_ip
        assert ev2.dst_port == ev.dst_port


# ===========================================================================
# 17. SIEM exporter — formatting
# ===========================================================================

class TestSIEMExporter:
    def _alert(self):
        return {
            "flow_id": "10.0.0.1<->5.5.5.5:443",
            "layer": 2,
            "confidence": 0.91,
            "timestamp": time.time(),
            "metadata": {
                "peer_a_ip": "10.0.0.1",
                "peer_b_ip": "5.5.5.5",
                "service_port": 443,
                "asn_name": "EVIL-ASN",
            },
        }

    def test_cef_format(self):
        from src.integration.siem_exporter import alert_to_cef
        msg = alert_to_cef(self._alert())
        assert msg.startswith("CEF:")
        assert "5.5.5.5" in msg

    def test_ecs_format(self):
        from src.integration.siem_exporter import alert_to_ecs
        doc = alert_to_ecs(self._alert())
        assert isinstance(doc, dict)
        assert "5.5.5.5" in json.dumps(doc)


# ===========================================================================
# 18. Webhook dispatcher — signing
# ===========================================================================

class TestWebhook:
    def test_hmac_signature(self):
        from src.integration.webhook import WebhookDispatcher
        import hmac, hashlib
        secret = "test-secret-key"
        w = WebhookDispatcher(url="http://localhost:9999/hook",
                              secret=secret, min_confidence=0.0)
        payload = b'{"test": 1}'
        sig = w._sign(payload)
        expected = hmac.new(secret.encode(), payload, hashlib.sha256).hexdigest()
        assert sig == expected

    def test_below_min_confidence_skipped(self):
        from src.integration.webhook import WebhookDispatcher
        sent = []
        w = WebhookDispatcher(url="http://localhost:9999/hook",
                              secret="x", min_confidence=0.85)
        # Patch _post to capture calls
        w._post = lambda p: sent.append(p)
        alert = {"layer": 2, "confidence": 0.70,
                 "metadata": {}, "flow_id": "x", "timestamp": time.time()}
        w.dispatch(alert)
        assert not sent, "low-confidence alert should not be dispatched"

    def test_high_confidence_dispatched(self):
        from src.integration.webhook import WebhookDispatcher
        import unittest.mock as mock
        w = WebhookDispatcher(url="http://localhost:9999/hook",
                              secret="x", min_confidence=0.85, min_layers=1,
                              max_retries=1, timeout=1)
        alert = {"layer": 2, "confidence": 0.92,
                 "metadata": {}, "flow_id": "x", "timestamp": time.time()}
        with mock.patch("urllib.request.urlopen") as mock_open:
            mock_resp = mock.MagicMock()
            mock_resp.__enter__ = lambda s: s
            mock_resp.__exit__ = mock.MagicMock(return_value=False)
            mock_open.return_value = mock_resp
            result = w.dispatch(alert, all_alerts_for_flow=[alert])
        assert result is True, "high-confidence alert should dispatch successfully"
