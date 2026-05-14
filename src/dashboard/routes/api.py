"""
API blueprint — SSE stream, /api/v1/*, /ingest, /api/feed.

The SSE endpoint replaces all polling.  When /ingest receives an alert,
it broadcasts immediately to all connected SSE clients via a shared queue.
"""

from __future__ import annotations

import json
import queue
import sqlite3
import threading
import time
from datetime import datetime, timezone
from functools import wraps
from pathlib import Path

from flask import Blueprint, Response, abort, g, jsonify, request, session

api = Blueprint("api", __name__)

# ---------------------------------------------------------------------------
# SSE client registry
# ---------------------------------------------------------------------------

_sse_clients: list[queue.Queue] = []
_sse_lock = threading.Lock()
_BROADCAST_MAX_LAG = 50   # drop client if >50 events behind


def _register_sse_client() -> queue.Queue:
    q: queue.Queue = queue.Queue(maxsize=_BROADCAST_MAX_LAG)
    with _sse_lock:
        _sse_clients.append(q)
    return q


def _unregister_sse_client(q: queue.Queue) -> None:
    with _sse_lock:
        try:
            _sse_clients.remove(q)
        except ValueError:
            pass


def broadcast(event_type: str, data: dict) -> None:
    """Push an SSE event to all connected clients. Non-blocking."""
    payload = {"type": event_type, **data}
    with _sse_lock:
        dead = []
        for q in _sse_clients:
            try:
                q.put_nowait(payload)
            except queue.Full:
                dead.append(q)
        for q in dead:
            _sse_clients.remove(q)


# ---------------------------------------------------------------------------
# Auth helpers (inline — avoids circular import from app.py)
# ---------------------------------------------------------------------------

def _get_db():
    from flask import g, current_app
    if "db" not in g:
        from src.dashboard.app import DB_PATH
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA journal_mode=WAL")
        g.db.execute("PRAGMA synchronous=NORMAL")
    return g.db


def _login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if session.get("user_id"):
            return f(*args, **kwargs)
        # Accept ingest token as API credential (allows siem-exporter / pipeline access)
        from src.dashboard.app import INGEST_TOKEN
        token = request.headers.get("X-HumanEntropy-Token", "").strip()
        if token and INGEST_TOKEN and token == INGEST_TOKEN:
            return f(*args, **kwargs)
        key = request.headers.get("X-HumanEntropy-ApiKey", "").strip()
        if key:
            row = _get_db().execute(
                "SELECT id FROM users WHERE username=? AND role='api'", (key,)
            ).fetchone()
            if row:
                return f(*args, **kwargs)
        return jsonify({"error": "authentication required"}), 401
    return decorated


def _admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        uid = session.get("user_id")
        if not uid:
            return jsonify({"error": "authentication required"}), 401
        row = _get_db().execute("SELECT role FROM users WHERE id=?", (uid,)).fetchone()
        if not row or row["role"] != "admin":
            abort(403)
        return f(*args, **kwargs)
    return decorated


# ---------------------------------------------------------------------------
# SSE stream
# ---------------------------------------------------------------------------

@api.get("/api/stream")
@_login_required
def sse_stream():
    """
    Server-sent events stream.  Clients connect once and receive push events:
      {"type": "alert",      ...alert fields...}
      {"type": "stats",      "total": N, "pending_review": N, "layer_counts": {...}}
      {"type": "detection_status", "status": "running"|"stopped"|"error", ...}
      {"type": "ping"}        — keepalive every 25s
    """
    q = _register_sse_client()

    def generate():
        # Send current stats immediately on connect
        try:
            from src.dashboard.app import DB_PATH
            with sqlite3.connect(DB_PATH) as conn:
                conn.row_factory = sqlite3.Row
                total = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
                pending = conn.execute(
                    "SELECT COUNT(*) FROM alerts WHERE review_label IS NULL"
                ).fetchone()[0]
                layer_rows = conn.execute(
                    "SELECT layer, COUNT(*) cnt FROM alerts GROUP BY layer"
                ).fetchall()
            layer_counts = {str(r["layer"]): r["cnt"] for r in layer_rows}
            init_event = {"type": "stats", "total": total,
                          "pending_review": pending, "layer_counts": layer_counts}
            yield f"data: {json.dumps(init_event)}\n\n"
        except Exception:
            pass

        while True:
            try:
                event = q.get(timeout=25)
                yield f"data: {json.dumps(event)}\n\n"
            except queue.Empty:
                yield "data: {\"type\":\"ping\"}\n\n"
            except GeneratorExit:
                break

    return Response(
        generate(),
        mimetype="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
            "Connection": "keep-alive",
        },
    )


# ---------------------------------------------------------------------------
# /ingest  (formerly in app.py — now lives here with SSE broadcast)
# ---------------------------------------------------------------------------

_rl_counters: dict = {}
_rl_lock = threading.Lock()


def _rate_limit(key: str, max_calls: int, window_s: float) -> bool:
    now    = time.time()
    bucket = int(now / window_s)
    rk     = (key, bucket)
    with _rl_lock:
        count = _rl_counters.get(rk, 0)
        if count >= max_calls:
            return False
        _rl_counters[rk] = count + 1
        old = [k for k in list(_rl_counters) if k[1] < bucket - 1]
        for k in old:
            del _rl_counters[k]
    return True


@api.post("/ingest")
def ingest():
    from src.dashboard.app import INGEST_TOKEN, DB_PATH, _DETECTION
    import socket as _socket

    if INGEST_TOKEN:
        token = request.headers.get("X-HumanEntropy-Token", "")
        if token != INGEST_TOKEN:
            abort(403, "Invalid or missing X-HumanEntropy-Token")

    remote = request.remote_addr or "unknown"
    if not _rate_limit(f"ingest:{remote}", 5000, 60.0):
        return jsonify({"error": "rate limit exceeded"}), 429

    data = request.get_json(silent=True)
    if not data:
        abort(400, "Request body must be JSON")

    flow_id = str(data.get("flow_id") or data.get("flow") or "")
    if not flow_id:
        abort(400, "Missing flow_id")
    if "layer" not in data:
        abort(400, "Missing layer")

    layer      = int(data["layer"])
    confidence = float(data.get("confidence") or 0.0)
    features_j = json.dumps(data.get("features", {}))
    metadata   = data.get("metadata", {})
    metadata_j = json.dumps(metadata)
    raw_ts = data.get("timestamp")
    if raw_ts is not None:
        try:
            timestamp = datetime.fromtimestamp(float(raw_ts), tz=timezone.utc).isoformat()
        except (TypeError, ValueError, OSError):
            timestamp = datetime.now(timezone.utc).isoformat()
    else:
        timestamp = datetime.now(timezone.utc).isoformat()

    with sqlite3.connect(DB_PATH) as conn:
        cur = conn.execute(
            "INSERT INTO alerts (flow_id, layer, confidence, features_json, "
            "metadata_json, timestamp) VALUES (?,?,?,?,?,?)",
            (flow_id, layer, confidence, features_j, metadata_j, timestamp),
        )
        alert_id = cur.lastrowid
        total = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        pending = conn.execute(
            "SELECT COUNT(*) FROM alerts WHERE review_label IS NULL"
        ).fetchone()[0]
        conn.commit()

    _DETECTION["last_ingest_at"] = timestamp

    # Determine severity for SSE
    severity = "low"
    if confidence >= 0.85:
        severity = "critical"
    elif confidence >= 0.70:
        severity = "high"
    elif confidence >= 0.50:
        severity = "medium"

    # Build alert SSE event
    alert_event = {
        "type":       "alert",
        "id":         alert_id,
        "flow_id":    flow_id,
        "layer":      layer,
        "confidence": confidence,
        "timestamp":  timestamp,
        "severity":   severity,
        "peer_a_ip":  metadata.get("peer_a_ip", ""),
        "peer_b_ip":  metadata.get("peer_b_ip", ""),
        "service_port": metadata.get("service_port"),
        "asn":        metadata.get("asn", ""),
        "asn_name":   metadata.get("asn_name", ""),
        "is_known_cdn": metadata.get("is_known_cdn", False),
        "ja3":        metadata.get("ja3", ""),
        "ja3_known_malicious": metadata.get("ja3_known_malicious", False),
        "segment_anomaly_score": metadata.get("segment_anomaly_score"),
        "score_adjustments": metadata.get("score_adjustments", []),
        "detector":   metadata.get("detector", ""),
        "reason":     metadata.get("reason", ""),
    }
    broadcast("alert", alert_event)
    broadcast("stats", {
        "total": total,
        "pending_review": pending,
    })

    # Async DNS resolution
    ip_a = str(metadata.get("peer_a_ip", "") or "")
    ip_b = str(metadata.get("peer_b_ip", "") or "")
    if ip_a or ip_b:
        def _resolve(aid, a, b):
            def _rdns(ip):
                if not ip:
                    return ip
                try:
                    return _socket.gethostbyaddr(ip)[0]
                except Exception:
                    return ip
            ha, hb = _rdns(a), _rdns(b)
            try:
                with sqlite3.connect(DB_PATH) as c:
                    c.execute(
                        "UPDATE alerts SET hostname_a=?, hostname_b=? WHERE id=?",
                        (ha, hb, aid),
                    )
                    c.commit()
                broadcast("dns_resolved", {"id": aid, "hostname_a": ha, "hostname_b": hb})
            except Exception:
                pass
        threading.Thread(target=_resolve, args=(alert_id, ip_a, ip_b), daemon=True).start()

    return jsonify({"status": "ok", "id": alert_id, "timestamp": timestamp}), 201


# ---------------------------------------------------------------------------
# Alert feed (legacy polling fallback — kept for backward compat)
# ---------------------------------------------------------------------------

@api.get("/api/feed")
@_login_required
def api_feed():
    from src.dashboard.app import DB_PATH
    db = _get_db()
    rows = db.execute(
        """SELECT id, flow_id, layer, confidence, timestamp,
                  review_label, hostname_a, hostname_b, metadata_json
           FROM alerts ORDER BY id DESC LIMIT 50"""
    ).fetchall()
    total   = db.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
    pending = db.execute(
        "SELECT COUNT(*) FROM alerts WHERE review_label IS NULL"
    ).fetchone()[0]
    layer_rows = db.execute(
        "SELECT layer, COUNT(*) cnt FROM alerts GROUP BY layer ORDER BY layer"
    ).fetchall()
    layer_counts = {str(r["layer"]): r["cnt"] for r in layer_rows}

    alerts = []
    for r in rows:
        try:
            meta = json.loads(r["metadata_json"]) if r["metadata_json"] else {}
        except Exception:
            meta = {}
        confidence = float(r["confidence"] or 0)
        severity = "low"
        if confidence >= 0.85:   severity = "critical"
        elif confidence >= 0.70: severity = "high"
        elif confidence >= 0.50: severity = "medium"
        alerts.append({
            "id":           r["id"],
            "flow_id":      r["flow_id"],
            "layer":        r["layer"],
            "confidence":   confidence,
            "timestamp":    r["timestamp"],
            "review_label": r["review_label"],
            "hostname_a":   r["hostname_a"],
            "hostname_b":   r["hostname_b"],
            "peer_a_ip":    meta.get("peer_a_ip", ""),
            "peer_b_ip":    meta.get("peer_b_ip", ""),
            "service_port": meta.get("service_port"),
            "asn_name":     meta.get("asn_name", ""),
            "is_known_cdn": meta.get("is_known_cdn", False),
            "ja3":          meta.get("ja3", ""),
            "ja3_known_malicious": meta.get("ja3_known_malicious", False),
            "segment_anomaly_score": meta.get("segment_anomaly_score"),
            "l2_score":     meta.get("l2_score"),
            "l2_support":   meta.get("l2_support"),
            "score_adjustments": meta.get("score_adjustments", []),
            "detector":     meta.get("detector", ""),
            "reason":       meta.get("reason", ""),
            "severity":     severity,
        })

    return jsonify({
        "alerts":       alerts,
        "total":        total,
        "pending_review": pending,
        "layer_counts": layer_counts,
    })


# ---------------------------------------------------------------------------
# REST API v1
# ---------------------------------------------------------------------------

@api.get("/api/v1/alerts")
@_login_required
def api_v1_alerts():
    limit  = min(int(request.args.get("limit", 50)), 1000)
    offset = int(request.args.get("offset", 0))
    layer  = request.args.get("layer", type=int)
    min_c  = float(request.args.get("min_confidence", 0.0))
    rev    = request.args.get("reviewed", "all")
    severity = request.args.get("severity")

    sql    = "SELECT * FROM alerts WHERE confidence >= ?"
    params: list = [min_c]
    if layer is not None:
        sql += " AND layer = ?"; params.append(layer)
    if rev == "0":
        sql += " AND review_label IS NULL"
    elif rev == "1":
        sql += " AND review_label IS NOT NULL"

    # Severity filter
    if severity == "critical":
        sql += " AND confidence >= 0.85"
    elif severity == "high":
        sql += " AND confidence >= 0.70 AND confidence < 0.85"
    elif severity == "medium":
        sql += " AND confidence >= 0.50 AND confidence < 0.70"

    count_sql = sql.replace("SELECT *", "SELECT COUNT(*)")
    total = _get_db().execute(count_sql, params).fetchone()[0]

    sql += " ORDER BY id DESC LIMIT ? OFFSET ?"
    params += [limit, offset]
    rows = _get_db().execute(sql, params).fetchall()

    alerts = []
    for r in rows:
        a = dict(r)
        for field in ("features_json", "metadata_json"):
            if a.get(field):
                try:
                    a[field.replace("_json", "")] = json.loads(a.pop(field))
                except Exception:
                    a.pop(field, None)
        alerts.append(a)

    return jsonify({"alerts": alerts, "total": total, "limit": limit, "offset": offset})


@api.get("/api/v1/destinations/<path:dst_ip>/score")
@_login_required
def api_v1_destination_score(dst_ip: str):
    rows = _get_db().execute(
        """SELECT layer, MAX(confidence) max_conf, COUNT(*) cnt
           FROM alerts WHERE metadata_json LIKE ? GROUP BY layer""",
        (f'%{dst_ip}%',),
    ).fetchall()
    per_layer = {r["layer"]: {"max_confidence": r["max_conf"], "count": r["cnt"]} for r in rows}
    overall   = max((r["max_conf"] for r in rows), default=0.0)
    return jsonify({
        "dst_ip":      dst_ip,
        "score":       round(overall, 3),
        "per_layer":   per_layer,
        "alert_count": sum(r["cnt"] for r in rows),
    })


@api.post("/api/v1/review")
@_login_required
def api_v1_batch_review():
    if not _rate_limit(
        f"review:{session.get('user_id', request.remote_addr)}", 100, 60.0
    ):
        return jsonify({"error": "rate limit exceeded"}), 429

    body    = request.get_json(silent=True) or {}
    reviews = body.get("reviews", [])
    if not isinstance(reviews, list):
        return jsonify({"error": "reviews must be a list"}), 400

    db      = _get_db()
    updated = 0
    errors  = []
    now_iso = datetime.now(timezone.utc).isoformat()

    for item in reviews[:500]:
        aid   = item.get("id")
        label = item.get("label")
        if not isinstance(aid, int) or label not in (0, 1):
            errors.append({"item": item, "error": "invalid id or label"}); continue
        if not db.execute("SELECT id FROM alerts WHERE id=?", (aid,)).fetchone():
            errors.append({"id": aid, "error": "not found"}); continue
        db.execute(
            "UPDATE alerts SET review_label=?, reviewed_at=? WHERE id=?",
            (label, now_iso, aid),
        )
        updated += 1
        broadcast("review_updated", {"id": aid, "review_label": label})

    db.commit()
    return jsonify({"updated": updated, "errors": errors})


# ---------------------------------------------------------------------------
# Detection status
# ---------------------------------------------------------------------------

@api.get("/api/detection/status")
@_admin_required
def api_detection_status():
    from src.dashboard.app import _DETECTION
    from datetime import datetime as _dt
    status     = _DETECTION["status"]
    interface  = _DETECTION["interface"]
    started_at = _DETECTION["started_at"]
    error      = _DETECTION["error"]
    last_ingest_at = _DETECTION.get("last_ingest_at")

    if status == "stopped" and last_ingest_at:
        try:
            last_seen = _dt.fromisoformat(last_ingest_at)
            if (_dt.now(timezone.utc) - last_seen).total_seconds() <= 20:
                status     = "running"
                interface  = interface or "external feed"
                started_at = started_at or last_ingest_at
                error      = None
        except Exception:
            pass

    return jsonify({
        "status":            status,
        "source_mode":       _DETECTION.get("source_mode"),
        "interface":         interface,
        "netflow_port":      _DETECTION.get("netflow_port"),
        "kafka_brokers":     _DETECTION.get("kafka_brokers"),
        "kafka_topic":       _DETECTION.get("kafka_topic"),
        "started_at":        started_at,
        "error":             error,
        "last_ingest_at":    last_ingest_at,
        "monitored_subnets": _DETECTION.get("monitored_subnets"),
    })


@api.get("/api/interfaces")
@_admin_required
def api_interfaces():
    from src.dashboard.app import list_interfaces
    return jsonify({"interfaces": list_interfaces()})


# ---------------------------------------------------------------------------
# Timeline data
# ---------------------------------------------------------------------------

@api.get("/api/timeline")
@_login_required
def api_timeline():
    """Return hourly alert counts for the last N hours."""
    hours = int(request.args.get("hours", 24))
    hours = min(hours, 168)   # max 7 days
    db = _get_db()
    # SQLite: strftime on ISO timestamp
    rows = db.execute(
        """
        SELECT strftime('%Y-%m-%dT%H:00:00', timestamp) AS hour,
               layer, COUNT(*) AS cnt, MAX(confidence) AS max_conf
        FROM alerts
        WHERE datetime(timestamp) >= datetime('now', ?)
        GROUP BY hour, layer
        ORDER BY hour
        """,
        (f"-{hours} hours",),
    ).fetchall()

    buckets: dict = {}
    for r in rows:
        h = r["hour"]
        if h not in buckets:
            buckets[h] = {"hour": h, "total": 0, "max_confidence": 0.0, "layers": {}}
        buckets[h]["total"]          += r["cnt"]
        buckets[h]["max_confidence"]  = max(buckets[h]["max_confidence"], r["max_conf"] or 0)
        buckets[h]["layers"][str(r["layer"])] = r["cnt"]

    return jsonify({"buckets": sorted(buckets.values(), key=lambda x: x["hour"])})


# ---------------------------------------------------------------------------
# Graph data (for D3 visualization)
# ---------------------------------------------------------------------------

@api.get("/api/graph")
@_login_required
def api_graph():
    """Return nodes and edges for the graph visualization."""
    hours = int(request.args.get("hours", 24))
    db = _get_db()
    rows = db.execute(
        """SELECT a.id, a.flow_id, a.layer, a.confidence, a.metadata_json,
                  a.hostname_a, a.hostname_b
           FROM alerts a
           WHERE datetime(a.timestamp) >= datetime('now', ?)
           ORDER BY a.id DESC""",
        (f"-{hours} hours",),
    ).fetchall()

    nodes: dict[str, dict] = {}
    edge_map: dict         = {}

    for r in rows:
        try:
            meta = json.loads(r["metadata_json"] or "{}")
        except Exception:
            meta = {}
        src = meta.get("peer_a_ip", "")
        dst = meta.get("peer_b_ip", "") or meta.get("dst_ip", "")
        if not src or not dst:
            continue

        layer      = int(r["layer"] or 0)
        svc_port   = meta.get("service_port")
        reason     = meta.get("reason", "")
        max_conf   = float(r["confidence"] or 0)
        hostname_a = r["hostname_a"] or ""
        hostname_b = r["hostname_b"] or ""
        l2_model   = meta.get("l2_model", "")
        detector   = meta.get("detector", "")

        for ip, kind, hn in [(src, "source", hostname_a), (dst, "destination", hostname_b)]:
            if ip not in nodes:
                nodes[ip] = {
                    "id":        ip,
                    "type":      kind,
                    "hostname":  hn,
                    "max_conf":  0.0,
                    "alert_cnt": 0,
                    "layers":    set(),
                    "asn_name":  "",
                    "is_cdn":    False,
                    "l2_model":  "",
                    "detector":  "",
                    "reason":    "",
                }
            n = nodes[ip]
            n["max_conf"]  = max(n["max_conf"], max_conf)
            n["alert_cnt"] += 1
            n["layers"].add(layer)
            if hn and not n["hostname"]:
                n["hostname"] = hn
            if kind == "destination":
                n["asn_name"] = meta.get("asn_name", "") or n["asn_name"]
                n["is_cdn"]   = bool(meta.get("is_known_cdn")) or n["is_cdn"]
            if l2_model and not n["l2_model"]:
                n["l2_model"] = l2_model
            if detector and not n["detector"]:
                n["detector"] = detector
            if reason and not n["reason"]:
                n["reason"] = reason

        edge_key = f"{src}->{dst}"
        if edge_key not in edge_map:
            edge_map[edge_key] = {
                "source":   src,
                "target":   dst,
                "ports":    [],
                "weight":   0,
                "max_conf": 0.0,
                "reason":   reason,
                "layers":   set(),
            }
        e = edge_map[edge_key]
        e["weight"]  += 1
        e["max_conf"] = max(e["max_conf"], max_conf)
        e["layers"].add(layer)
        if svc_port and svc_port not in e["ports"]:
            e["ports"].append(svc_port)
        if reason and not e["reason"]:
            e["reason"] = reason

    # Serialise sets → sorted lists
    node_list = []
    for n in nodes.values():
        n["layers"] = sorted(n["layers"])
        node_list.append(n)

    edges = []
    for e in edge_map.values():
        e["layers"] = sorted(e["layers"])
        e["ports"].sort()
        edges.append(e)
    edges.sort(key=lambda e: e["max_conf"], reverse=True)

    return jsonify({"nodes": node_list, "edges": edges})



@api.get("/api/drift")
@_login_required
def api_drift():
    """Return current drift monitor status and per-feature PSI scores."""
    import time as _time
    from src.dashboard.app import DB_PATH, _PROJECT_ROOT
    from pathlib import Path as _Path

    drift_ref_path = _Path(str(_PROJECT_ROOT)) / "models" / "drift_ref.json"
    threshold_path = _Path(str(_PROJECT_ROOT)) / "models" / "threshold.json"

    # Model info
    model_info: dict = {}
    if threshold_path.exists():
        try:
            td = json.loads(threshold_path.read_text())
            model_info = {
                "threshold":    td.get("threshold"),
                "trained_at":   td.get("trained_at"),
                "n_samples":    td.get("n_samples"),
                "model_version": td.get("version"),
            }
        except Exception:
            pass

    # Drift ref
    if not drift_ref_path.exists():
        return jsonify({
            "available":   False,
            "status":      "disabled",
            "reason":      "drift_ref.json not found — run training to enable",
            "model_info":  model_info,
        })

    try:
        ref = json.loads(drift_ref_path.read_text())
    except Exception as exc:
        return jsonify({"available": False, "status": "error", "reason": str(exc), "model_info": model_info})

    # Compute live PSI from recent alerts
    db = _get_db()
    rows = db.execute(
        """SELECT features_json FROM alerts
           WHERE datetime(timestamp) >= datetime('now', '-24 hours')
           AND features_json IS NOT NULL LIMIT 2000"""
    ).fetchall()

    import math as _math

    def _psi_one(vals, bins, freqs, n_buckets=10):
        if not vals or not bins:
            return 0.0
        counts = [0] * n_buckets
        for v in vals:
            idx = n_buckets - 1
            for i, edge in enumerate(bins):
                if v <= edge:
                    idx = i
                    break
            counts[idx] += 1
        n   = len(vals)
        psi = 0.0
        eps = 1e-4
        for i in range(n_buckets):
            of = max(counts[i] / n, eps)
            ef = max(freqs[i] if i < len(freqs) else eps, eps)
            psi += (of - ef) * _math.log(of / ef)
        return round(psi, 4)

    feat_vals: dict[str, list] = {k: [] for k in ref}
    for row in rows:
        try:
            feat = json.loads(row["features_json"] or "{}")
        except Exception:
            continue
        for k in ref:
            v = feat.get(k)
            if v is not None:
                try:
                    feat_vals[k].append(float(v))
                except (TypeError, ValueError):
                    pass

    psi_scores: dict[str, float] = {}
    for feat, info in ref.items():
        bins  = info.get("bin_edges", [])
        freqs = info.get("bucket_freqs", [])
        vals  = feat_vals.get(feat, [])
        psi_scores[feat] = _psi_one(vals, bins, freqs)

    overall = max(psi_scores.values(), default=0.0)
    if overall >= 0.2:
        status = "critical"
    elif overall >= 0.1:
        status = "warning"
    else:
        status = "stable"

    drifting = [f for f, p in psi_scores.items() if p >= 0.1]

    return jsonify({
        "available":       True,
        "status":          status,
        "overall_psi":     round(overall, 4),
        "psi_scores":      psi_scores,
        "drifting_features": drifting,
        "n_samples":       len(rows),
        "model_info":      model_info,
    })


@api.get("/api/stats")
@_login_required
def api_stats():
    db = _get_db()
    total   = db.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
    pending = db.execute("SELECT COUNT(*) FROM alerts WHERE review_label IS NULL").fetchone()[0]
    layer_rows = db.execute("SELECT layer, COUNT(*) cnt FROM alerts GROUP BY layer").fetchall()
    layer_counts = {str(r["layer"]): r["cnt"] for r in layer_rows}
    confirmed_covert = db.execute("SELECT COUNT(*) FROM alerts WHERE review_label=1").fetchone()[0]
    false_positives  = db.execute("SELECT COUNT(*) FROM alerts WHERE review_label=0").fetchone()[0]
    return jsonify({
        "total":            total,
        "pending_review":   pending,
        "layer_counts":     layer_counts,
        "confirmed_covert": confirmed_covert,
        "false_positives":  false_positives,
    })


# ---------------------------------------------------------------------------
# Threat queue (priority-scored, grouped by flow_id)
# ---------------------------------------------------------------------------

@api.get("/api/threats")
@_login_required
def api_threats():
    """Return priority-scored threats grouped by flow_id."""
    limit = min(int(request.args.get("limit", 200)), 1000)
    offset = int(request.args.get("offset", 0))
    hours = int(request.args.get("hours", 168))

    db  = _get_db()
    rows = db.execute(
        """SELECT id, flow_id, layer, confidence, timestamp,
                  review_label, hostname_a, hostname_b, metadata_json
           FROM alerts
           WHERE datetime(timestamp) >= datetime('now', ?)
           ORDER BY id DESC LIMIT 1000""",
        (f"-{hours} hours",),
    ).fetchall()

    grouped: dict[str, dict] = {}
    for row in rows:
        fid = row["flow_id"]
        try:
            meta = json.loads(row["metadata_json"] or "{}")
        except Exception:
            meta = {}

        if fid not in grouped:
            grouped[fid] = {
                "flow_id":              fid,
                "id":                   row["id"],
                "latest_ts":            row["timestamp"],
                "layers":               set(),
                "max_confidence":       0.0,
                "max_l2_score":         None,
                "alert_count":          0,
                "review_label":         None,
                "hostname_a":           row["hostname_a"] or meta.get("peer_a_ip", ""),
                "hostname_b":           row["hostname_b"] or meta.get("peer_b_ip", ""),
                "peer_a_ip":            meta.get("peer_a_ip", ""),
                "peer_b_ip":            meta.get("peer_b_ip", ""),
                "service_port":         meta.get("service_port"),
                "asn":                  meta.get("asn", ""),
                "asn_name":             meta.get("asn_name", ""),
                "is_known_cdn":         meta.get("is_known_cdn", False),
                "ja3":                  meta.get("ja3", ""),
                "ja3_known_malicious":  meta.get("ja3_known_malicious", False),
                "segment_anomaly_score": meta.get("segment_anomaly_score"),
                "score_adjustments":    meta.get("score_adjustments", []),
                "detector":             meta.get("detector", ""),
                "reason":               meta.get("reason", ""),
                "l2_model":             meta.get("l2_model", ""),
                "sni":                  meta.get("sni", ""),
            }

        t     = grouped[fid]
        layer = int(row["layer"])
        t["layers"].add(layer)
        t["alert_count"] += 1

        conf = float(row["confidence"] or 0)
        if conf > t["max_confidence"]:
            t["max_confidence"] = conf

        l2_score = meta.get("l2_score")
        if l2_score is not None:
            l2s = float(l2_score)
            if t["max_l2_score"] is None or l2s > t["max_l2_score"]:
                t["max_l2_score"] = l2s

        rl = row["review_label"]
        if rl == 1:
            t["review_label"] = 1
        elif rl == 0 and t["review_label"] is None:
            t["review_label"] = 0

    threats = []
    for t in grouped.values():
        layers = sorted(t["layers"])
        conf   = t["max_confidence"]

        has_l4 = 4 in t["layers"]
        has_l3 = 3 in t["layers"]
        has_l2 = 2 in t["layers"]
        is_multi = len(layers) >= 2

        if has_l4:
            layer_weight = 3.0
        elif is_multi and has_l2 and has_l3:
            layer_weight = 2.5
        elif is_multi and has_l2:
            layer_weight = 2.0
        elif has_l2:
            layer_weight = 1.0
        elif has_l3:
            layer_weight = 0.8
        else:
            layer_weight = 0.5

        try:
            ts    = datetime.fromisoformat(t["latest_ts"].replace("Z", "+00:00"))
            age_h = (datetime.now(timezone.utc) - ts).total_seconds() / 3600
        except Exception:
            age_h = 24
        recency = max(0.1, 1.0 - age_h / 168)

        threat_score = conf * layer_weight * recency

        if (is_multi and (has_l2 or has_l4)) and conf >= 0.85:
            severity = "critical"
        elif has_l4 or (has_l2 and conf >= 0.70) or has_l3:
            severity = "high"
        elif has_l2 or conf >= 0.50:
            severity = "medium"
        else:
            severity = "low"

        if t["is_known_cdn"] and threat_score < 0.20:
            severity = "low"

        t["layers"]       = layers
        t["threat_score"] = round(threat_score, 4)
        t["severity"]     = severity
        threats.append(t)

    threats.sort(key=lambda x: x["threat_score"], reverse=True)
    total_threats = len(threats)
    return jsonify({"threats": threats[offset:offset + limit], "total": total_threats, "offset": offset, "limit": limit})
