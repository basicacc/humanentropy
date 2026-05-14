"""
Main blueprint — analyst-facing views (new pages only).
Routes: /threats, /timeline, /graph, /health
"""

from __future__ import annotations

import sqlite3
from functools import wraps

from flask import Blueprint, g, redirect, render_template, session, url_for

main = Blueprint("main", __name__)


def _get_db():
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
        if not session.get("user_id"):
            return redirect(url_for("auth.login", next=f"/{f.__name__}"))
        return f(*args, **kwargs)
    return decorated


# ---------------------------------------------------------------------------
# Threat queue (main landing page)
# ---------------------------------------------------------------------------

@main.get("/threats")
@_login_required
def threats():
    db = _get_db()
    total_alerts   = db.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
    pending_review = db.execute(
        "SELECT COUNT(*) FROM alerts WHERE review_label IS NULL"
    ).fetchone()[0]
    layer_rows = db.execute(
        "SELECT layer, COUNT(*) AS cnt FROM alerts GROUP BY layer ORDER BY layer"
    ).fetchall()
    layer_counts = {int(r["layer"]): int(r["cnt"]) for r in layer_rows}

    return render_template(
        "threats.html",
        total_alerts=total_alerts,
        pending_review=pending_review,
        layer_counts=layer_counts,
        is_admin=(session.get("role") == "admin"),
    )


# ---------------------------------------------------------------------------
# Supporting views (stubs — full implementation in later steps)
# ---------------------------------------------------------------------------

@main.get("/timeline")
@_login_required
def timeline():
    return render_template("timeline.html")


@main.get("/graph")
@_login_required
def graph_view():
    return render_template("graph.html")


@main.get("/flows/<path:flow_id>")
@_login_required
def flow_detail(flow_id: str):
    import json as _json
    db = _get_db()
    rows = db.execute(
        """SELECT id, layer, confidence, features_json, metadata_json, timestamp,
                  review_label, reviewed_at, hostname_a, hostname_b
           FROM alerts WHERE flow_id=? ORDER BY id ASC""",
        (flow_id,),
    ).fetchall()
    if not rows:
        from flask import abort
        abort(404)

    alerts = []
    for row in rows:
        meta = {}
        try:
            meta = _json.loads(row["metadata_json"] or "{}")
        except Exception:
            pass
        try:
            features = _json.loads(row["features_json"] or "{}")
        except Exception:
            features = {}
        conf = float(row["confidence"] or 0)
        sev  = "low"
        if conf >= 0.85:   sev = "critical"
        elif conf >= 0.70: sev = "high"
        elif conf >= 0.50: sev = "medium"
        alerts.append({
            "id":           row["id"],
            "layer":        row["layer"],
            "confidence":   conf,
            "severity":     sev,
            "timestamp":    row["timestamp"],
            "features":     features,
            "metadata":     meta,
            "review_label": row["review_label"],
            "reviewed_at":  row["reviewed_at"],
            "hostname_a":   row["hostname_a"] or meta.get("peer_a_ip", ""),
            "hostname_b":   row["hostname_b"] or meta.get("peer_b_ip", ""),
        })

    layers      = sorted({a["layer"] for a in alerts})
    confidences = [a["confidence"] for a in alerts if a["layer"] == 2]
    latest_feat = alerts[-1]["features"]
    latest_meta = dict(alerts[-1]["metadata"])
    latest_meta["hostname_a"] = alerts[-1]["hostname_a"]
    latest_meta["hostname_b"] = alerts[-1]["hostname_b"]

    _FEATURE_KEYS = [
        "iat_mean", "iat_var", "cv", "second_order_var",
        "payload_entropy", "payload_var", "burst_coeff", "dir_ratio",
        "destination_entropy", "new_destination_ratio", "per_dst_cv",
    ]
    feature_summary = [
        {
            "key":   k,
            "value": latest_feat.get(k),
            "status": (
                "danger" if k == "payload_entropy"      and latest_feat.get(k, 999) < 0.2  else
                "danger" if k == "cv"                   and latest_feat.get(k, 999) < 0.08 else
                "danger" if k == "second_order_var"     and latest_feat.get(k, 999) < 1e-4 else
                "danger" if k == "destination_entropy"  and latest_feat.get(k, 999) < 0.5  else
                "danger" if k == "new_destination_ratio" and latest_feat.get(k, 0)   > 0.7 else
                "muted"
            ),
        }
        for k in _FEATURE_KEYS if k in latest_feat
    ]

    return render_template(
        "flow.html",
        flow_id=flow_id,
        alerts=alerts,
        layers=layers,
        avg_confidence=(sum(confidences) / len(confidences)) if confidences else None,
        max_confidence=max(confidences) if confidences else None,
        first_seen=alerts[0]["timestamp"],
        last_seen=alerts[-1]["timestamp"],
        feature_summary=feature_summary,
        latest_features=latest_feat,
        metadata=latest_meta,
        is_admin=(session.get("role") == "admin"),
    )


@main.get("/health")
@_login_required
def health_view():
    db = _get_db()
    total        = db.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
    pending      = db.execute("SELECT COUNT(*) FROM alerts WHERE review_label IS NULL").fetchone()[0]
    layer_rows   = db.execute("SELECT layer, COUNT(*) cnt FROM alerts GROUP BY layer").fetchall()
    layer_counts = {int(r["layer"]): int(r["cnt"]) for r in layer_rows}
    return render_template(
        "health.html",
        total=total,
        pending=pending,
        layer_counts=layer_counts,
    )
