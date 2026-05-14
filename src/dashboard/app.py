"""
HumanEntropy Flask dashboard.

Routes — public (login required)
---------------------------------
GET  /login            Login page
POST /login            Submit credentials
GET  /logout           Clear session
GET  /                 Live alert feed (last 50)
GET  /stats            JSON stats
GET  /flows/<flow_id>  Flow detail
GET  /api/feed         JSON feed (for live polling)
GET  /api/stats        JSON stats (richer)

Routes — admin only
--------------------
GET  /admin                      Admin dashboard
GET  /admin/upload               Pcap upload form
POST /admin/upload               Accept pcap, split if large, queue job
GET  /admin/inspect              Target inspection form
POST /admin/inspect              Queue target inspection job
GET  /admin/train                Training form
POST /admin/train                Queue training job
GET  /admin/evaluate             Evaluation form
POST /admin/evaluate             Queue evaluation job
GET  /admin/jobs                 Job list
GET  /admin/jobs/<id>            Job detail + live log poll
GET  /admin/jobs/<id>/log        Plain-text log (JSON, for polling)

Review actions (admin only)
----------------------------
POST /alerts/<id>/mark-benign    Mark as false positive, export hard negative
POST /alerts/<id>/confirm-covert Mark as confirmed covert, export to training CSV
GET  /api/alerts/<id>/review     Return review state JSON (for AJAX)

Internal (pipeline only)
-------------------------
POST /ingest           Accept alert JSON from pipeline, store in DB
"""

from __future__ import annotations

import json
import os
import shlex
import signal as _signal
import socket
import sqlite3
import subprocess
import sys
import threading
import time
import csv
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeout
from datetime import datetime, timezone
from functools import wraps
from pathlib import Path

from flask import (
    Flask, Blueprint, abort, flash, g, jsonify, redirect,
    render_template, request, session, url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------
_HERE = Path(__file__).resolve()
_PROJECT_ROOT = _HERE.parents[2]
DB_PATH = str(_PROJECT_ROOT / "humanentropy.db")
INGEST_TOKEN: str = os.environ.get("HUMANENTROPY_TOKEN", "")
TEMPLATE_DIR = str(_HERE.parent / "templates")
UPLOAD_DIR = _PROJECT_ROOT / "data" / "uploads"
HARD_NEGATIVE_CSV = _PROJECT_ROOT / "data" / "processed" / "train" / "hard_negatives.csv"
CONFIRMED_COVERT_CSV = _PROJECT_ROOT / "data" / "processed" / "train" / "confirmed_covert.csv"
HARD_NEGATIVE_SEQ_CSV = _PROJECT_ROOT / "data" / "processed" / "train" / "hard_negatives_sequences.csv"
CONFIRMED_COVERT_SEQ_CSV = _PROJECT_ROOT / "data" / "processed" / "train" / "confirmed_covert_sequences.csv"
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

PCAP_SPLIT_THRESHOLD_MB = 50          # auto-split if larger
PCAP_SPLIT_PACKETS = 100_000          # packets per chunk when splitting

# ---------------------------------------------------------------------------
# Detection process management (module-level, no DB)
# ---------------------------------------------------------------------------

_DETECTION: dict = {
    "stream_proc": None,
    "pipeline_proc": None,
    "source_mode": None,      # "live" | "netflow" | "kafka"
    "interface": None,        # live mode
    "netflow_port": None,     # netflow mode
    "kafka_brokers": None,    # kafka mode
    "kafka_topic": None,      # kafka mode
    "threshold": None,
    "monitored_subnets": None,
    "started_at": None,
    "status": "stopped",   # "stopped" | "running" | "error"
    "error": None,
    "last_ingest_at": None,
}
_SUDO_PASS: str | None = None  # set in memory when admin starts detection, never persisted


def list_interfaces() -> list[str]:
    """Return network interface names using ip -o link show."""
    try:
        result = subprocess.run(
            ["ip", "-o", "link", "show"],
            capture_output=True, text=True, timeout=5
        )
        ifaces = []
        for line in result.stdout.splitlines():
            # Format: "2: eth0: <BROADCAST,...>"
            parts = line.split(":")
            if len(parts) >= 2:
                name = parts[1].strip().split("@")[0].strip()
                if name:
                    ifaces.append(name)
        return ifaces
    except Exception:
        return []


def _run_sudo_kill(pattern: str, sudo_pass: str | None) -> None:
    """Best-effort kill for external detector workers without touching Flask."""
    if not sudo_pass:
        return
    try:
        subprocess.run(
            ["bash", "-c", f"echo {shlex.quote(sudo_pass)} | sudo -S pkill -f {shlex.quote(pattern)}"],
            timeout=5,
            capture_output=True,
        )
    except Exception:
        pass


def _cleanup_detector_workers(sudo_pass: str | None) -> None:
    """Stop detector workers from prior runs so interface switches are clean."""
    patterns = [
        "scripts/live_feature_stream.py",
        "src.engine.pipeline",
        "src/capture/collector",
        "src.ingest.netflow_receiver",
        "src.ingest.netflow_enricher",
    ]
    for pattern in patterns:
        _run_sudo_kill(pattern, sudo_pass)
    time.sleep(1)


def _external_run_detection_active() -> bool:
    """Return True if the whole stack is being controlled by run_detection.sh."""
    try:
        result = subprocess.run(
            ["ps", "-ef"],
            capture_output=True,
            text=True,
            timeout=3,
        )
    except Exception:
        return False

    me = os.getpid()
    for line in result.stdout.splitlines():
        if "scripts/run_detection.sh" not in line:
            continue
        if str(me) in line:
            continue
        return True
    return False


def start_detection(
    sudo_pass: str,
    threshold: float | None = None,
    filter_multicast: bool = True,
    filtered_ports: list | None = None,
    monitored_subnets: str | None = None,
    # source mode
    source_mode: str = "live",
    interface: str = "",
    netflow_port: int = 2055,
    kafka_brokers: str = "localhost:9092",
    kafka_topic: str = "raw-flows",
) -> None:
    """Start detection in the chosen source mode (live / netflow / kafka)."""
    global _SUDO_PASS
    _SUDO_PASS = sudo_pass
    _cleanup_detector_workers(sudo_pass)

    venv_python = str(_PROJECT_ROOT / "venv" / "bin" / "python")
    if not Path(venv_python).exists():
        venv_python = sys.executable

    model_path = str(_PROJECT_ROOT / "models" / "classifier.pt")
    scaler_path = str(_PROJECT_ROOT / "models" / "scaler.pkl")
    dashboard_url = "http://localhost:5000"

    if threshold is None:
        threshold_file = _PROJECT_ROOT / "models" / "threshold.json"
        if threshold_file.exists():
            import json as _json
            td = _json.loads(threshold_file.read_text())
            threshold = float(td.get("threshold", 0.5))
        else:
            threshold = 0.5

    # Build the shared pipeline command (source-agnostic)
    pipeline_cmd = [
        venv_python, "-m", "src.engine.pipeline",
        "--model", model_path,
        "--scaler", scaler_path,
        "--nn-threshold", str(threshold),
        "--dashboard-url", dashboard_url,
        "--layer4-interval", "30",
    ]
    if not filter_multicast:
        pipeline_cmd.append("--no-filter-multicast")
    if filtered_ports:
        pipeline_cmd.extend(["--filtered-ports", ",".join(str(p) for p in filtered_ports)])
    if monitored_subnets:
        pipeline_cmd.extend(["--monitored-subnets", monitored_subnets])

    try:
        if source_mode == "live":
            stream_script = str(_PROJECT_ROOT / "scripts" / "live_feature_stream.py")
            stream_cmd = ["sudo", "-S", venv_python, stream_script, interface]
            if interface.startswith("br-"):
                stream_cmd.append("--lab")
            stream_proc = subprocess.Popen(
                stream_cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=str(_PROJECT_ROOT),
                text=True,
            )
            if stream_proc.stdin is not None:
                stream_proc.stdin.write(f"{sudo_pass}\n")
                stream_proc.stdin.flush()
                stream_proc.stdin.close()
            pipeline_cmd.extend(["--transport", "stdin"])
            pipeline_proc = subprocess.Popen(
                pipeline_cmd,
                stdin=stream_proc.stdout,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                cwd=str(_PROJECT_ROOT),
                text=True,
            )
            stream_proc.stdout.close()

        elif source_mode == "netflow":
            # netflow_receiver | netflow_enricher → pipeline stdin
            bash_source = (
                f"{shlex.quote(venv_python)} -m src.ingest.netflow_receiver "
                f"--port {int(netflow_port)} --transport legacy "
                f"| {shlex.quote(venv_python)} -m src.ingest.netflow_enricher"
            )
            stream_proc = subprocess.Popen(
                ["bash", "-c", bash_source],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=str(_PROJECT_ROOT),
                text=True,
            )
            pipeline_cmd.extend(["--transport", "stdin"])
            pipeline_proc = subprocess.Popen(
                pipeline_cmd,
                stdin=stream_proc.stdout,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                cwd=str(_PROJECT_ROOT),
                text=True,
            )
            stream_proc.stdout.close()

        elif source_mode == "kafka":
            stream_proc = None
            pipeline_cmd.extend([
                "--transport", "kafka",
                "--kafka-brokers", kafka_brokers,
                "--kafka-topic", kafka_topic,
            ])
            pipeline_proc = subprocess.Popen(
                pipeline_cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                cwd=str(_PROJECT_ROOT),
                text=True,
            )

        else:
            raise ValueError(f"Unknown source_mode: {source_mode!r}")

        started_at = datetime.now(timezone.utc).isoformat()
        _DETECTION.update({
            "stream_proc": stream_proc,
            "pipeline_proc": pipeline_proc,
            "source_mode": source_mode,
            "interface": interface if source_mode == "live" else None,
            "netflow_port": netflow_port if source_mode == "netflow" else None,
            "kafka_brokers": kafka_brokers if source_mode == "kafka" else None,
            "kafka_topic": kafka_topic if source_mode == "kafka" else None,
            "threshold": threshold,
            "monitored_subnets": monitored_subnets,
            "started_at": started_at,
            "status": "running",
            "error": None,
        })

        def _monitor():
            while True:
                time.sleep(5)
                sp = _DETECTION.get("stream_proc")
                pp = _DETECTION.get("pipeline_proc")
                if pp is None:
                    break
                if _DETECTION["status"] != "running":
                    break
                sp_dead = sp is not None and sp.poll() is not None
                pp_dead = pp is not None and pp.poll() is not None
                if sp_dead or pp_dead:
                    details = []
                    if sp_dead and sp is not None:
                        sp_err = ""
                        if sp.stderr is not None:
                            try:
                                sp_err = sp.stderr.read().strip()
                            except Exception:
                                sp_err = ""
                        details.append(
                            f"source exited with code {sp.returncode}"
                            + (f": {sp_err}" if sp_err else "")
                        )
                    if pp_dead and pp is not None:
                        pp_err = ""
                        if pp.stderr is not None:
                            try:
                                pp_err = pp.stderr.read().strip()
                            except Exception:
                                pp_err = ""
                        details.append(
                            f"pipeline exited with code {pp.returncode}"
                            + (f": {pp_err}" if pp_err else "")
                        )
                    _DETECTION["status"] = "error"
                    _DETECTION["error"] = (
                        "One or more detection processes died unexpectedly."
                        + (f" {' | '.join(details)}" if details else "")
                    )
                    break

        threading.Thread(target=_monitor, daemon=True).start()

    except Exception as exc:
        _DETECTION.update({
            "stream_proc": None,
            "pipeline_proc": None,
            "source_mode": source_mode,
            "interface": interface,
            "started_at": None,
            "status": "error",
            "error": str(exc),
        })


def stop_detection() -> None:
    """Stop detection processes and reset state."""
    global _SUDO_PASS
    sp = _DETECTION.get("stream_proc")
    pp = _DETECTION.get("pipeline_proc")

    for proc in [sp, pp]:
        if proc is not None:
            try:
                proc.send_signal(_signal.SIGTERM)
            except Exception:
                pass

    _cleanup_detector_workers(_SUDO_PASS)

    _DETECTION.update({
        "stream_proc": None,
        "pipeline_proc": None,
        "interface": None,
        "started_at": None,
        "status": "stopped",
        "error": None,
        "last_ingest_at": None,
    })
    _SUDO_PASS = None


# ---------------------------------------------------------------------------
# DNS resolution (async, cached)
# ---------------------------------------------------------------------------
_dns_cache: dict[str, str] = {}
_dns_lock = threading.Lock()
_dns_executor = ThreadPoolExecutor(max_workers=4, thread_name_prefix="dns")


def _resolve_one(ip: str) -> str:
    """Reverse-DNS lookup for a single IP. Cached. Returns hostname or ip on failure."""
    if not ip or ip in ("n/a", "unknown", ""):
        return ip
    with _dns_lock:
        if ip in _dns_cache:
            return _dns_cache[ip]
    try:
        future = _dns_executor.submit(socket.gethostbyaddr, ip)
        hostname, _, _ = future.result(timeout=2.0)
        result = hostname
    except Exception:
        result = ip
    with _dns_lock:
        _dns_cache[ip] = result
    return result


def _resolve_and_store(alert_id: int, ip_a: str, ip_b: str) -> None:
    """Background thread: resolve both IPs and persist to DB."""
    ha = _resolve_one(ip_a)
    hb = _resolve_one(ip_b)
    try:
        with sqlite3.connect(DB_PATH) as conn:
            conn.execute(
                "UPDATE alerts SET hostname_a=?, hostname_b=? WHERE id=?",
                (ha, hb, alert_id),
            )
            conn.commit()
    except Exception:
        pass


# ---------------------------------------------------------------------------
# App
# ---------------------------------------------------------------------------
app = Flask(__name__, template_folder=TEMPLATE_DIR)
app.secret_key = os.environ.get("SECRET_KEY", "change-me-in-production-please")
START_TIME = time.time()


# ---------------------------------------------------------------------------
# Database
# ---------------------------------------------------------------------------

def get_db() -> sqlite3.Connection:
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA journal_mode=WAL")
        g.db.execute("PRAGMA synchronous=NORMAL")
    return g.db


@app.teardown_appcontext
def close_db(exc=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db() -> None:
    """Create all tables and seed default admin user."""
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS alerts (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                flow_id       TEXT    NOT NULL,
                layer         INTEGER NOT NULL,
                confidence    REAL    NOT NULL,
                features_json TEXT    NOT NULL,
                metadata_json TEXT    NOT NULL DEFAULT '{}',
                timestamp     TEXT    NOT NULL,
                review_label  INTEGER,
                reviewed_at   TEXT,
                hostname_a    TEXT,
                hostname_b    TEXT
            );

            CREATE TABLE IF NOT EXISTS users (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                username      TEXT    NOT NULL UNIQUE,
                password_hash TEXT    NOT NULL,
                role          TEXT    NOT NULL DEFAULT 'user'
            );

            CREATE TABLE IF NOT EXISTS jobs (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                type          TEXT    NOT NULL,
                status        TEXT    NOT NULL DEFAULT 'queued',
                params_json   TEXT    NOT NULL DEFAULT '{}',
                log_text      TEXT    NOT NULL DEFAULT '',
                created_at    TEXT    NOT NULL,
                finished_at   TEXT
            );

            CREATE TABLE IF NOT EXISTS hard_negative_reviews (
                alert_id       INTEGER PRIMARY KEY,
                exported_at    TEXT    NOT NULL
            );
            """
        )
        # Migrate older databases: add columns that may not exist
        existing_cols = {row[1] for row in conn.execute("PRAGMA table_info(alerts)").fetchall()}
        for col, definition in [
            ("metadata_json", "TEXT NOT NULL DEFAULT '{}'"),
            ("review_label",  "INTEGER"),
            ("reviewed_at",   "TEXT"),
            ("hostname_a",    "TEXT"),
            ("hostname_b",    "TEXT"),
            ("review_description", "TEXT"),
        ]:
            if col not in existing_cols:
                conn.execute(f"ALTER TABLE alerts ADD COLUMN {col} {definition}")
        conn.commit()

        # Any job still marked running from a prior process is now failed
        conn.execute(
            "UPDATE jobs SET status='failed', finished_at=? WHERE status='running'",
            (datetime.now(timezone.utc).isoformat(),),
        )
        conn.commit()

        # Create default admin if no users exist
        count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        if count == 0:
            admin_user = os.environ.get("ADMIN_USER", "admin")
            admin_pass = os.environ.get("ADMIN_PASS", "admin")
            conn.execute(
                "INSERT INTO users (username, password_hash, role) VALUES (?, ?, 'admin')",
                (admin_user, generate_password_hash(admin_pass)),
            )
            conn.commit()
            print(
                f"[init] Default admin created: {admin_user!r} "
                f"(set ADMIN_USER / ADMIN_PASS env vars to override).",
                file=sys.stderr,
            )


def _hard_negative_count() -> int:
    if not HARD_NEGATIVE_CSV.exists():
        return 0
    with HARD_NEGATIVE_CSV.open(newline="") as fh:
        return sum(1 for _ in csv.DictReader(fh))


def _confirmed_covert_count() -> int:
    if not CONFIRMED_COVERT_CSV.exists():
        return 0
    with CONFIRMED_COVERT_CSV.open(newline="") as fh:
        return sum(1 for _ in csv.DictReader(fh))


_FEATURE_FIELDNAMES = [
    "iat_mean", "iat_var", "cv", "payload_entropy", "payload_var",
    "second_order_var", "dir_ratio", "burst_coeff",
    "destination_entropy", "new_destination_ratio", "per_dst_cv",
    "label", "channel", "mode",
]


def _write_csv_row(csv_path: Path, label: int, channel: str, mode: str, features: dict) -> None:
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    file_exists = csv_path.exists() and csv_path.stat().st_size > 0
    row = {key: features.get(key, 0.0) for key in _FEATURE_FIELDNAMES[:-3]}
    row["label"] = label
    row["channel"] = channel
    row["mode"] = mode
    with csv_path.open("a", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=_FEATURE_FIELDNAMES)
        if not file_exists:
            writer.writeheader()
        writer.writerow(row)


def _write_sequence_row(seq_path: Path, label: int, channel: str, mode: str, features: dict) -> None:
    """Synthesize a 20-point [iat, payload_size] sequence from feature stats and append to seq_path."""
    import math as _math
    import json as _json
    import numpy as _np

    seq_path.parent.mkdir(parents=True, exist_ok=True)
    file_exists = seq_path.exists() and seq_path.stat().st_size > 0

    SEQ_LEN = 20
    rng = _np.random.default_rng()
    iat_mean = float(features.get("iat_mean", 1.0))
    iat_var  = float(features.get("iat_var", 0.1))
    pvar     = float(features.get("payload_var", 100.0))
    pmean    = 50.0 if label == 1 else float(features.get("iat_mean", 500.0))

    iat_std = _math.sqrt(max(0.0, iat_var))
    iats = _np.clip(rng.normal(loc=iat_mean, scale=max(iat_std, 1e-6), size=SEQ_LEN), 0.0, None)
    psizes = _np.clip(rng.normal(loc=pmean, scale=max(_math.sqrt(max(0.0, pvar)), 1.0), size=SEQ_LEN), 0.0, None)
    seq = [[float(iats[i]), float(psizes[i])] for i in range(SEQ_LEN)]

    with seq_path.open("a", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=["sequence", "label", "channel", "mode"])
        if not file_exists:
            writer.writeheader()
        writer.writerow({"sequence": _json.dumps(seq), "label": label, "channel": channel, "mode": mode})


# ---------------------------------------------------------------------------
# Auth helpers
# ---------------------------------------------------------------------------

def current_user() -> sqlite3.Row | None:
    uid = session.get("user_id")
    if uid is None:
        return None
    return get_db().execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()


def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if session.get("user_id") is None:
            return redirect(url_for("auth.login", next=request.path))
        return f(*args, **kwargs)
    return decorated


def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        uid = session.get("user_id")
        if uid is None:
            return redirect(url_for("auth.login", next=request.path))
        user = get_db().execute("SELECT role FROM users WHERE id=?", (uid,)).fetchone()
        if user is None or user["role"] != "admin":
            abort(403)
        return f(*args, **kwargs)
    return decorated


# Make current user available in all templates
@app.context_processor
def inject_user():
    return {"current_user": current_user()}


# Auth routes moved to src.dashboard.routes.auth blueprint


# /ingest route is handled by the api blueprint (routes/api.py) which also
# broadcasts SSE events.  The rate-limit before_request hook below still applies.


# ---------------------------------------------------------------------------
# User-facing alert routes
# ---------------------------------------------------------------------------

@app.get("/")
@login_required
def index():
    return redirect(url_for("main.threats"))


# /api/feed is handled by the api blueprint (routes/api.py)


def _build_detection_summaries(rows, limit: int = 25) -> dict[str, list[dict]]:
    grouped: dict[str, dict] = {}

    for row in rows:
        flow_id = row["flow_id"]
        meta = {}
        try:
            meta = json.loads(row["metadata_json"]) if row["metadata_json"] else {}
        except Exception:
            pass

        item = grouped.get(flow_id)
        if item is None:
            item = {
                "flow_id": flow_id,
                "latest_alert_id": row["id"],
                "latest_timestamp": row["timestamp"][:19],
                "layers": set(),
                "layer_hits": {"1": 0, "2": 0, "3": 0, "4": 0},
                "alert_count": 0,
                "max_confidence": None,
                "max_l2_score": None,
                "l2_threshold": meta.get("l2_threshold"),
                "review_label": row["review_label"],
                "hostname_a": row["hostname_a"] or meta.get("peer_a_ip", ""),
                "hostname_b": row["hostname_b"] or meta.get("peer_b_ip", ""),
                "peer_a_ip": meta.get("peer_a_ip", ""),
                "peer_b_ip": meta.get("peer_b_ip", ""),
                "service_port": meta.get("service_port", ""),
            }
            grouped[flow_id] = item

        layer_key = str(int(row["layer"]))
        item["layers"].add(int(row["layer"]))
        if layer_key in item["layer_hits"]:
            item["layer_hits"][layer_key] += 1
        item["alert_count"] += 1

        if int(row["layer"]) == 2:
            conf = float(row["confidence"] or 0.0)
            if item["max_confidence"] is None or conf > item["max_confidence"]:
                item["max_confidence"] = conf
        l2_score = meta.get("l2_score")
        if l2_score is not None:
            l2_score = float(l2_score)
            if item["max_l2_score"] is None or l2_score > item["max_l2_score"]:
                item["max_l2_score"] = l2_score
        if meta.get("l2_threshold") is not None:
            item["l2_threshold"] = float(meta["l2_threshold"])

        if row["review_label"] == 1:
            item["review_label"] = 1
        elif row["review_label"] == 0 and item["review_label"] is None:
            item["review_label"] = 0

    detections = []
    unsure = []
    for item in grouped.values():
        layers = sorted(item["layers"])
        l2_threshold = float(item["l2_threshold"] or 0.9)
        l2_score = item["max_l2_score"]
        l2_support = l2_score is not None and l2_score >= l2_threshold

        has_l2 = 2 in item["layers"]
        is_multilayer = len(layers) >= 2
        has_rule_support = any(layer in item["layers"] for layer in (1, 3))

        if l2_support and has_l2 and is_multilayer:
            verdict = "multi-layer"
            bucket = detections
        elif l2_support and has_l2:
            verdict = "l2"
            bucket = detections
        elif l2_support:
            verdict = "l2-backed"
            bucket = detections
        elif has_rule_support and is_multilayer:
            verdict = "not-sure"
            bucket = unsure
        elif has_rule_support:
            verdict = "rule-only"
            bucket = unsure
        else:
            continue

        item["layers"] = layers
        item["verdict"] = verdict
        item["l2_support"] = l2_support
        bucket.append(item)

    detections.sort(key=lambda d: (d["latest_alert_id"], d["alert_count"]), reverse=True)
    unsure.sort(key=lambda d: (d["latest_alert_id"], d["alert_count"]), reverse=True)
    return {"detections": detections[:limit], "unsure": unsure[:limit]}


@app.get("/api/detections")
@login_required
def api_detections():
    db = get_db()
    rows = db.execute(
        """SELECT id, flow_id, layer, confidence, timestamp,
                  review_label, hostname_a, hostname_b, metadata_json
           FROM alerts ORDER BY id DESC LIMIT 500"""
    ).fetchall()
    return jsonify(_build_detection_summaries(rows, limit=25))


@app.get("/stats")
@login_required
def stats():
    db = get_db()
    total = db.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
    layer_rows = db.execute(
        "SELECT layer, COUNT(*) as cnt FROM alerts GROUP BY layer ORDER BY layer"
    ).fetchall()
    per_layer = {str(r["layer"]): r["cnt"] for r in layer_rows}
    low_conf = db.execute(
        "SELECT COUNT(*) FROM alerts WHERE confidence < 0.6"
    ).fetchone()[0]
    fpr_estimate = round(low_conf / total, 4) if total > 0 else 0.0
    reviewed = db.execute("SELECT COUNT(*) FROM alerts WHERE review_label IS NOT NULL").fetchone()[0]
    confirmed_covert = db.execute("SELECT COUNT(*) FROM alerts WHERE review_label=1").fetchone()[0]
    confirmed_benign = db.execute("SELECT COUNT(*) FROM alerts WHERE review_label=0").fetchone()[0]
    return jsonify({
        "total_alerts": total,
        "per_layer": per_layer,
        "fpr_estimate": fpr_estimate,
        "uptime_seconds": int(time.time() - START_TIME),
        "reviewed": reviewed,
        "confirmed_covert": confirmed_covert,
        "confirmed_benign_fp": confirmed_benign,
    })


# flow_detail moved to routes/main.py blueprint


# ---------------------------------------------------------------------------
# Review actions (admin only)
# ---------------------------------------------------------------------------

@app.post("/alerts/<int:alert_id>/mark-benign")
@admin_required
def mark_alert_benign(alert_id: int):
    """Mark alert as false positive — exports features to hard_negatives.csv."""
    db = get_db()
    row = db.execute(
        "SELECT id, flow_id, features_json FROM alerts WHERE id=?",
        (alert_id,),
    ).fetchone()
    if not row:
        abort(404)

    want_json = request.headers.get("Accept", "").startswith("application/json") or \
                request.form.get("_ajax") == "1"

    existing = db.execute(
        "SELECT alert_id FROM hard_negative_reviews WHERE alert_id=?",
        (alert_id,),
    ).fetchone()
    if existing:
        reviewed_at = datetime.now(timezone.utc).isoformat()
        db.execute(
            "UPDATE alerts SET review_label=0, reviewed_at=? WHERE id=?",
            (reviewed_at, alert_id),
        )
        db.commit()
        msg = f"Alert #{alert_id} was already exported as a hard negative and is now marked false positive."
        if want_json:
            return jsonify({"ok": True, "msg": msg, "review_label": 0, "already_exported": True})
        flash(msg, "warning")
        return redirect(url_for("main.flow_detail", flow_id=row["flow_id"]))

    description = request.form.get("description", "").strip() or None
    features = json.loads(row["features_json"])
    _write_csv_row(HARD_NEGATIVE_CSV, 0, "benign", "hard_negative", features)
    _write_sequence_row(HARD_NEGATIVE_SEQ_CSV, 0, "benign", "hard_negative", features)
    exported_at = datetime.now(timezone.utc).isoformat()
    db.execute(
        "INSERT INTO hard_negative_reviews (alert_id, exported_at) VALUES (?, ?)",
        (alert_id, exported_at),
    )
    db.execute(
        "UPDATE alerts SET review_label=0, reviewed_at=?, review_description=? WHERE id=?",
        (exported_at, description, alert_id),
    )
    db.commit()
    from src.dashboard.routes.api import broadcast as _broadcast
    _broadcast("review_updated", {"id": alert_id, "review_label": 0})

    msg = f"Alert #{alert_id} marked as false positive and exported to hard negatives."
    if description:
        msg += f" Label: {description}"
    if want_json:
        return jsonify({"ok": True, "msg": msg, "review_label": 0})
    flash(msg, "success")
    return redirect(url_for("main.flow_detail", flow_id=row["flow_id"]))


@app.post("/alerts/<int:alert_id>/confirm-covert")
@admin_required
def confirm_alert_covert(alert_id: int):
    """Mark alert as confirmed covert — exports features to confirmed_covert.csv."""
    db = get_db()
    row = db.execute(
        "SELECT id, flow_id, features_json, review_label FROM alerts WHERE id=?",
        (alert_id,),
    ).fetchone()
    if not row:
        abort(404)

    want_json = request.headers.get("Accept", "").startswith("application/json") or \
                request.form.get("_ajax") == "1"

    if row["review_label"] == 1:
        msg = f"Alert #{alert_id} is already confirmed covert."
        if want_json:
            return jsonify({"ok": False, "msg": msg})
        flash(msg, "warning")
        return redirect(url_for("main.flow_detail", flow_id=row["flow_id"]))

    description = request.form.get("description", "").strip() or None
    features = json.loads(row["features_json"])
    _write_csv_row(CONFIRMED_COVERT_CSV, 1, "live", "confirmed", features)
    _write_sequence_row(CONFIRMED_COVERT_SEQ_CSV, 1, "live", "confirmed", features)
    reviewed_at = datetime.now(timezone.utc).isoformat()
    db.execute(
        "UPDATE alerts SET review_label=1, reviewed_at=?, review_description=? WHERE id=?",
        (reviewed_at, description, alert_id),
    )
    db.commit()
    from src.dashboard.routes.api import broadcast as _broadcast
    _broadcast("review_updated", {"id": alert_id, "review_label": 1})

    msg = f"Alert #{alert_id} confirmed as covert and exported to training data."
    if description:
        msg += f" Label: {description}"
    if want_json:
        return jsonify({"ok": True, "msg": msg, "review_label": 1})
    flash(msg, "success")
    return redirect(url_for("main.flow_detail", flow_id=row["flow_id"]))


@app.get("/api/alerts/<int:alert_id>/review")
@admin_required
def api_alert_review(alert_id: int):
    db = get_db()
    row = db.execute(
        "SELECT review_label, reviewed_at FROM alerts WHERE id=?", (alert_id,)
    ).fetchone()
    if not row:
        abort(404)
    return jsonify({"review_label": row["review_label"], "reviewed_at": row["reviewed_at"]})


@app.post("/alerts/<int:alert_id>/unreview")
@admin_required
def unreview_alert(alert_id: int):
    """Clear review label — un-marks the alert without touching CSV files."""
    db = get_db()
    row = db.execute("SELECT id, flow_id FROM alerts WHERE id=?", (alert_id,)).fetchone()
    if not row:
        abort(404)

    want_json = request.form.get("_ajax") == "1"

    db.execute(
        "UPDATE alerts SET review_label=NULL, reviewed_at=NULL WHERE id=?",
        (alert_id,),
    )
    db.commit()
    from src.dashboard.routes.api import broadcast as _broadcast
    _broadcast("review_updated", {"id": alert_id, "review_label": None})

    msg = f"Alert #{alert_id} review cleared."
    if want_json:
        return jsonify({"ok": True, "msg": msg})
    flash(msg, "success")
    return redirect(url_for("main.flow_detail", flow_id=row["flow_id"]))


# /api/detection/status, /api/interfaces, /api/v1/* moved to routes/api.py blueprint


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


_rl_counters: dict = {}
_rl_lock = threading.Lock()


# /api/v1/* routes are handled by the api blueprint (routes/api.py)


@app.before_request
def _check_ingest_rate_limit():
    if request.path == "/ingest" and request.method == "POST":
        remote = request.remote_addr or "unknown"
        if not _rate_limit(f"ingest:{remote}", max_calls=5000, window_s=60.0):
            return jsonify({"error": "ingest rate limit exceeded (5000/min per IP)"}), 429


# ---------------------------------------------------------------------------
# Background job runner
# ---------------------------------------------------------------------------

def _append_log(job_id: int, text: str) -> None:
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            "UPDATE jobs SET log_text = log_text || ? WHERE id=?",
            (text, job_id),
        )
        conn.commit()


def _set_job_status(job_id: int, status: str) -> None:
    finished = datetime.now(timezone.utc).isoformat() if status in ("done", "error") else None
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            "UPDATE jobs SET status=?, finished_at=? WHERE id=?",
            (status, finished, job_id),
        )
        conn.commit()


def _run_job(job_id: int, cmd: list[str], cwd: str | None = None) -> None:
    _set_job_status(job_id, "running")
    _append_log(job_id, f"$ {' '.join(cmd)}\n")
    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            cwd=cwd or str(_PROJECT_ROOT),
        )
        for line in proc.stdout:
            _append_log(job_id, line)
        proc.wait()
        if proc.returncode == 0:
            _set_job_status(job_id, "done")
            _append_log(job_id, "\n[done] Exit 0\n")
        else:
            _set_job_status(job_id, "error")
            _append_log(job_id, f"\n[error] Exit {proc.returncode}\n")
    except Exception as exc:
        _set_job_status(job_id, "error")
        _append_log(job_id, f"\n[error] {exc}\n")


def _run_job_sequence(job_id: int, commands: list[list[str]], cwd: str | None = None) -> None:
    _set_job_status(job_id, "running")
    try:
        for cmd in commands:
            _append_log(job_id, f"\n$ {' '.join(cmd)}\n")
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                cwd=cwd or str(_PROJECT_ROOT),
            )
            for line in proc.stdout:
                _append_log(job_id, line)
            proc.wait()
            if proc.returncode != 0:
                _set_job_status(job_id, "error")
                _append_log(job_id, f"\n[error] Exit {proc.returncode}\n")
                return
        _set_job_status(job_id, "done")
        _append_log(job_id, "\n[done] All steps completed successfully.\n")
    except Exception as exc:
        _set_job_status(job_id, "error")
        _append_log(job_id, f"\n[error] {exc}\n")


def _create_job(job_type: str, params: dict) -> int:
    with sqlite3.connect(DB_PATH) as conn:
        cur = conn.execute(
            "INSERT INTO jobs (type, status, params_json, created_at) VALUES (?,?,?,?)",
            (job_type, "queued", json.dumps(params), datetime.now(timezone.utc).isoformat()),
        )
        conn.commit()
        return cur.lastrowid


def _queue(job_id: int, fn, *args):
    t = threading.Thread(target=fn, args=(job_id, *args), daemon=True)
    t.start()


# ---------------------------------------------------------------------------
# Pcap splitting helper
# ---------------------------------------------------------------------------

def _split_pcap(src: Path, dest_dir: Path, packets_per_chunk: int = PCAP_SPLIT_PACKETS) -> list[Path]:
    dest_dir.mkdir(parents=True, exist_ok=True)
    stem = src.stem
    out_pattern = str(dest_dir / f"{stem}_chunk.pcap")
    result = subprocess.run(
        ["editcap", "-c", str(packets_per_chunk), str(src), out_pattern],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        raise RuntimeError(f"editcap failed: {result.stderr.strip()}")
    chunks = sorted(dest_dir.glob(f"{stem}_chunk*.pcap"))
    return chunks if chunks else [src]


# ---------------------------------------------------------------------------
# Admin blueprint
# ---------------------------------------------------------------------------

admin = Blueprint("admin", __name__, url_prefix="/admin")


@admin.before_request
def require_admin():
    uid = session.get("user_id")
    if uid is None:
        return redirect(url_for("auth.login", next=request.path))
    user = get_db().execute("SELECT role FROM users WHERE id=?", (uid,)).fetchone()
    if user is None or user["role"] != "admin":
        abort(403)


@admin.get("/")
def dashboard():
    db = get_db()
    total_alerts = db.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
    pending_review = db.execute(
        "SELECT COUNT(*) FROM alerts WHERE review_label IS NULL"
    ).fetchone()[0]
    total_hard_negatives = _hard_negative_count()
    total_confirmed_covert = _confirmed_covert_count()
    total_reviewed = db.execute(
        "SELECT COUNT(*) FROM alerts WHERE review_label IS NOT NULL"
    ).fetchone()[0]

    # Labels since last completed training — use the newer of job record or model file mtime
    import datetime as _dt
    last_train = db.execute(
        "SELECT finished_at FROM jobs WHERE type='train' AND status='done' ORDER BY id DESC LIMIT 1"
    ).fetchone()
    last_train_at = last_train["finished_at"] if last_train else None

    model_files = list(_PROJECT_ROOT.glob("models/*.pt")) + list(_PROJECT_ROOT.glob("models/*.pkl"))
    if model_files:
        newest_mtime = max(f.stat().st_mtime for f in model_files)
        mtime_iso = _dt.datetime.fromtimestamp(newest_mtime, tz=_dt.timezone.utc).isoformat()
        if not last_train_at or mtime_iso > last_train_at:
            last_train_at = mtime_iso

    labels_since_train = 0
    if last_train_at:
        labels_since_train = db.execute(
            "SELECT COUNT(*) FROM alerts WHERE review_label IS NOT NULL AND reviewed_at > ?",
            (last_train_at,),
        ).fetchone()[0]
    else:
        labels_since_train = total_reviewed  # never trained

    recent_jobs = db.execute(
        "SELECT id, type, status, created_at, finished_at FROM jobs ORDER BY id DESC LIMIT 10"
    ).fetchall()
    models = sorted(_PROJECT_ROOT.glob("models/*.pt")) + sorted(_PROJECT_ROOT.glob("models/*.pkl"))
    return render_template(
        "admin/dashboard.html",
        total_alerts=total_alerts,
        pending_review=pending_review,
        total_hard_negatives=total_hard_negatives,
        total_confirmed_covert=total_confirmed_covert,
        total_reviewed=total_reviewed,
        labels_since_train=labels_since_train,
        last_train_at=last_train_at,
        recent_jobs=recent_jobs,
        models=[m.name for m in models],
    )


# --- Upload ---

@admin.get("/upload")
def upload():
    return render_template("admin/upload.html")


@admin.post("/upload")
def upload_post():
    file = request.files.get("pcap")
    if not file or not file.filename:
        flash("No file selected.", "danger")
        return redirect(url_for("admin.upload"))

    label = request.form.get("label", "1")
    channel = request.form.get("channel", "unknown")
    mode = request.form.get("mode", "normal")
    auto_split = request.form.get("auto_split") == "1"

    filename = secure_filename(file.filename)
    save_path = UPLOAD_DIR / filename
    file.save(str(save_path))

    size_mb = save_path.stat().st_size / (1024 * 1024)
    params = {
        "filename": filename,
        "label": label,
        "channel": channel,
        "mode": mode,
        "size_mb": round(size_mb, 2),
        "split": False,
    }

    pcap_files: list[Path] = [save_path]

    if auto_split and size_mb > PCAP_SPLIT_THRESHOLD_MB:
        split_dir = UPLOAD_DIR / f"{save_path.stem}_chunks"
        try:
            pcap_files = _split_pcap(save_path, split_dir)
            params["split"] = True
            params["n_chunks"] = len(pcap_files)
        except RuntimeError as e:
            flash(f"Split failed: {e}. Processing as single file.", "warning")

    job_id = _create_job("pcap_extract", params)

    venv_python = str(_PROJECT_ROOT / "venv" / "bin" / "python")
    if not Path(venv_python).exists():
        venv_python = sys.executable

    script = str(_PROJECT_ROOT / "scripts" / "pcap_to_features.py")

    if label == "baseline":
        # Baseline destination registry extraction
        baseline_script = str(_PROJECT_ROOT / "scripts" / "extract_baseline.py")
        baseline_out = str(_PROJECT_ROOT / "data" / "baseline" / "destinations.json")
        cmd = [venv_python, baseline_script, "--pcap"] + [str(pf) for pf in pcap_files] + ["--out", baseline_out]
        _queue(job_id, _run_job_sequence, [cmd])
        flash(f"Baseline extraction queued as job #{job_id}.", "success")
        return redirect(url_for("admin.job_detail", job_id=job_id))
    elif label == "0":
        out_csv = str(_PROJECT_ROOT / "data" / "processed" / "train" / "real_benign.csv")
        commands = []
        for i, pf in enumerate(pcap_files):
            cmd = [
                venv_python, script,
                "--benign-pcap", str(pf),
                "--out", out_csv,
            ]
            if i > 0:
                cmd.append("--append")
            commands.append(cmd)
    else:
        out_csv = str(_PROJECT_ROOT / "data" / "processed" / "train" / "real_covert.csv")
        commands = []
        for i, pf in enumerate(pcap_files):
            cmd = [
                venv_python, script,
                "--pcap", str(pf),
                "--label", "1",
                "--channel", channel,
                "--mode", mode,
                "--out", out_csv,
            ]
            if i > 0:
                cmd.append("--append")
            commands.append(cmd)

    _queue(job_id, _run_job_sequence, commands)
    flash(f"Pcap queued as job #{job_id} ({len(pcap_files)} chunk(s)).", "success")
    return redirect(url_for("admin.job_detail", job_id=job_id))


# --- Inspect target ---

@admin.get("/inspect")
def inspect():
    return render_template("admin/inspect.html")


@admin.post("/inspect")
def inspect_post():
    target = request.form.get("target", "").strip()
    duration = request.form.get("duration", "30").strip()
    interface = request.form.get("interface", "").strip()
    if not target:
        flash("Target host or IP is required.", "danger")
        return redirect(url_for("admin.inspect"))

    if not interface:
        interface = subprocess.run(
            ["bash", "-lc", "ip route get 8.8.8.8 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i==\"dev\") print $(i+1); exit}'"],
            capture_output=True,
            text=True,
        ).stdout.strip()

    params = {
        "target": target,
        "duration": duration,
        "interface": interface,
    }
    job_id = _create_job("inspect_target", params)

    venv_python = str(_PROJECT_ROOT / "venv" / "bin" / "python")
    if not Path(venv_python).exists():
        venv_python = sys.executable

    inspect_script = str(_PROJECT_ROOT / "scripts" / "inspect_target.py")
    cmd = [
        venv_python, inspect_script,
        interface,
        target,
        "--duration", duration,
    ]
    _queue(job_id, _run_job, cmd)
    flash(f"Target inspection job #{job_id} queued for {target}.", "success")
    return redirect(url_for("admin.job_detail", job_id=job_id))


# --- Train ---

@admin.get("/train")
def train():
    db = get_db()
    hard_neg_count = _hard_negative_count()
    confirmed_cov_count = _confirmed_covert_count()
    real_benign_count = 0
    real_covert_count = 0
    overnight_covert_count = 0
    real_benign_csv = _PROJECT_ROOT / "data" / "processed" / "train" / "real_benign.csv"
    real_covert_csv = _PROJECT_ROOT / "data" / "processed" / "train" / "real_covert.csv"
    overnight_covert_csv = _PROJECT_ROOT / "data" / "processed" / "train" / "overnight_covert.csv"
    if real_benign_csv.exists():
        with real_benign_csv.open(newline="") as fh:
            real_benign_count = sum(1 for _ in csv.DictReader(fh))
    if real_covert_csv.exists():
        with real_covert_csv.open(newline="") as fh:
            real_covert_count = sum(1 for _ in csv.DictReader(fh))
    if overnight_covert_csv.exists():
        with overnight_covert_csv.open(newline="") as fh:
            overnight_covert_count = sum(1 for _ in csv.DictReader(fh))
    last_train = db.execute(
        "SELECT finished_at FROM jobs WHERE type='train' AND status='done' ORDER BY id DESC LIMIT 1"
    ).fetchone()
    last_train_at = last_train["finished_at"][:19] if last_train else None
    if not last_train_at:
        model_files = list(_PROJECT_ROOT.glob("models/*.pt")) + list(_PROJECT_ROOT.glob("models/*.pkl"))
        if model_files:
            import datetime as _dt
            newest_mtime = max(f.stat().st_mtime for f in model_files)
            last_train_at = _dt.datetime.fromtimestamp(newest_mtime, tz=_dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    return render_template(
        "admin/train.html",
        hard_neg_count=hard_neg_count,
        confirmed_cov_count=confirmed_cov_count,
        real_benign_count=real_benign_count,
        real_covert_count=real_covert_count,
        overnight_covert_count=overnight_covert_count,
        last_train_at=last_train_at,
    )


@admin.post("/train")
def train_post():
    synth_covert = request.form.get("synth_covert", "8000")
    synth_benign = request.form.get("synth_benign", "12000")
    synth_random = "1" if request.form.get("synth_random") else "0"
    include_real_benign = "1" if request.form.get("include_real_benign") else "0"
    epochs = request.form.get("epochs", "80")
    lr = request.form.get("lr", "1e-3")
    architecture = request.form.get("architecture", "feedforward")

    params = {
        "synth_covert": synth_covert,
        "synth_benign": synth_benign,
        "synth_random": synth_random,
        "include_real_benign": include_real_benign,
        "epochs": epochs,
        "lr": lr,
        "architecture": architecture,
    }
    job_id = _create_job("train", params)

    venv_python = str(_PROJECT_ROOT / "venv" / "bin" / "python")
    if not Path(venv_python).exists():
        venv_python = sys.executable

    build_script = str(_PROJECT_ROOT / "scripts" / "build_train_dataset.sh")
    train_script = str(_PROJECT_ROOT / "src" / "training" / "train.py")
    data_csv = str(_PROJECT_ROOT / "data" / "processed" / "train" / "train_full.csv")
    model_out = str(_PROJECT_ROOT / "models" / "classifier.pt")
    scaler_out = str(_PROJECT_ROOT / "models" / "scaler.pkl")

    env_prefix = (
        f"SYNTH_COVERT={synth_covert} "
        f"SYNTH_BENIGN={synth_benign} "
        f"SYNTH_RANDOM={synth_random} "
        f"INCLUDE_REAL_BENIGN={include_real_benign}"
    )

    commands = [
        ["bash", "-c", f"{env_prefix} bash {build_script}"],
        [
            venv_python, train_script,
            "--data", data_csv,
            "--model-out", model_out,
            "--scaler-out", scaler_out,
            "--epochs", epochs,
            "--lr", lr,
        ],
    ]
    _queue(job_id, _run_job_sequence, commands)
    flash(f"Training job #{job_id} ({architecture}) queued.", "success")
    return redirect(url_for("admin.job_detail", job_id=job_id))


# --- Evaluate ---

@admin.get("/evaluate")
def evaluate():
    data_files = sorted((_PROJECT_ROOT / "data" / "processed").rglob("*.csv"))
    model_files = sorted(_PROJECT_ROOT.glob("models/*.pt"))
    scaler_files = sorted(_PROJECT_ROOT.glob("models/*.pkl"))
    return render_template(
        "admin/evaluate.html",
        data_files=[str(f.relative_to(_PROJECT_ROOT)) for f in data_files],
        model_files=[str(f.relative_to(_PROJECT_ROOT)) for f in model_files],
        scaler_files=[str(f.relative_to(_PROJECT_ROOT)) for f in scaler_files],
    )


@admin.post("/evaluate")
def evaluate_post():
    data_path = request.form.get("data_path", "data/processed/train/train_full.csv")
    model_path = request.form.get("model_path", "models/classifier.pt")
    scaler_path = request.form.get("scaler_path", "models/scaler.pkl")
    use_split = request.form.get("use_split") == "1"
    threshold = request.form.get("threshold", "0.5")
    run_shap = request.form.get("run_shap") == "1"

    params = {
        "data": data_path,
        "model": model_path,
        "scaler": scaler_path,
        "split": use_split,
        "threshold": threshold,
        "shap": run_shap,
    }
    job_id = _create_job("evaluate", params)

    venv_python = str(_PROJECT_ROOT / "venv" / "bin" / "python")
    if not Path(venv_python).exists():
        venv_python = sys.executable

    eval_script = str(_PROJECT_ROOT / "src" / "training" / "evaluate.py")
    cmd = [
        venv_python, eval_script,
        "--data", str(_PROJECT_ROOT / data_path),
        "--model", str(_PROJECT_ROOT / model_path),
        "--scaler", str(_PROJECT_ROOT / scaler_path),
        "--threshold", threshold,
    ]
    if use_split:
        cmd.append("--split")
    if run_shap:
        cmd.append("--shap")

    _queue(job_id, _run_job, cmd)
    flash(f"Evaluation job #{job_id} queued.", "success")
    return redirect(url_for("admin.job_detail", job_id=job_id))


# --- Jobs ---

@admin.get("/jobs")
def jobs():
    db = get_db()
    rows = db.execute(
        "SELECT id, type, status, params_json, created_at, finished_at FROM jobs ORDER BY id DESC"
    ).fetchall()
    return render_template("admin/jobs.html", jobs=rows)


@admin.get("/jobs/<int:job_id>")
def job_detail(job_id: int):
    db = get_db()
    job = db.execute("SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone()
    if not job:
        abort(404)
    params = json.loads(job["params_json"])
    return render_template("admin/job_detail.html", job=job, params=params)


@admin.get("/jobs/<int:job_id>/log")
def job_log(job_id: int):
    db = get_db()
    job = db.execute("SELECT status, log_text FROM jobs WHERE id=?", (job_id,)).fetchone()
    if not job:
        abort(404)
    return jsonify({"status": job["status"], "log": job["log_text"]})


# --- Detection ---

@admin.get("/detection")
def detection():
    auto_threshold = None
    threshold_file = _PROJECT_ROOT / "models" / "threshold.json"
    if threshold_file.exists():
        import json as _json
        td = _json.loads(threshold_file.read_text())
        auto_threshold = round(float(td.get("threshold", 0.9)), 3)
    return render_template(
        "admin/detection.html",
        detection=_DETECTION,
        interfaces=list_interfaces(),
        auto_threshold=auto_threshold,
    )


@admin.post("/detection/start")
def detection_start():
    sudo_pass = request.form.get("sudo_pass", "")
    threshold_raw = request.form.get("threshold", "").strip()
    threshold = float(threshold_raw) if threshold_raw else None
    if _external_run_detection_active():
        flash(
            "Detection is being controlled by scripts/run_detection.sh. "
            "Stop that runner and start the dashboard directly if you want to manage interfaces from the web UI.",
            "danger",
        )
        return redirect(url_for("admin.detection"))
    if _DETECTION["status"] == "running":
        flash("Detection is already running.", "warning")
        return redirect(url_for("admin.detection"))
    source_mode = request.form.get("source_mode", "live")
    interface = request.form.get("interface", "").strip()
    netflow_port = int(request.form.get("netflow_port", "2055") or "2055")
    kafka_brokers = request.form.get("kafka_brokers", "localhost:9092").strip() or "localhost:9092"
    kafka_topic = request.form.get("kafka_topic", "raw-flows").strip() or "raw-flows"
    filter_multicast = bool(request.form.get("filter_multicast"))
    filtered_ports_raw = request.form.get("filtered_ports", "").strip()
    filtered_ports = [int(p.strip()) for p in filtered_ports_raw.split(",") if p.strip().isdigit()]
    monitored_subnets = request.form.get("monitored_subnets", "").strip() or None

    if source_mode == "live" and not interface:
        flash("Interface is required for live capture mode.", "danger")
        return redirect(url_for("admin.detection"))

    start_detection(
        sudo_pass, threshold,
        filter_multicast=filter_multicast,
        filtered_ports=filtered_ports,
        monitored_subnets=monitored_subnets,
        source_mode=source_mode,
        interface=interface,
        netflow_port=netflow_port,
        kafka_brokers=kafka_brokers,
        kafka_topic=kafka_topic,
    )
    if _DETECTION["status"] == "error":
        flash(f"Failed to start detection: {_DETECTION['error']}", "danger")
    else:
        used_threshold = _DETECTION.get("threshold", threshold)
        mode_label = {
            "live": f"interface {interface}",
            "netflow": f"NetFlow UDP/{netflow_port}",
            "kafka": f"Kafka {kafka_brokers} [{kafka_topic}]",
        }.get(source_mode, source_mode)
        flash(f"Detection started — {mode_label} (threshold={used_threshold:.3f}).", "success")
    return redirect(url_for("admin.detection"))


@admin.post("/detection/stop")
def detection_stop():
    stop_detection()
    flash("Detection stopped.", "success")
    return redirect(url_for("admin.detection"))


app.register_blueprint(admin)

from src.dashboard.routes.auth import auth
from src.dashboard.routes.main import main as main_bp
from src.dashboard.routes.api  import api
app.register_blueprint(auth)
app.register_blueprint(main_bp)
app.register_blueprint(api)


# ---------------------------------------------------------------------------
# Health endpoint (no auth — for load-balancer / container probes)
# ---------------------------------------------------------------------------

@app.get("/health")
def health():
    try:
        with sqlite3.connect(DB_PATH) as conn:
            conn.execute("SELECT 1")
        db_ok = True
    except Exception:
        db_ok = False
    status = "ok" if db_ok else "degraded"
    return jsonify({
        "status": status,
        "uptime_seconds": int(time.time() - START_TIME),
        "db": "ok" if db_ok else "error",
    }), 200 if db_ok else 503


# ---------------------------------------------------------------------------
# Background DB cleanup (keeps alerts + jobs tables from growing unbounded)
# ---------------------------------------------------------------------------

_DB_CLEANUP_ALERTS_MAX = int(os.environ.get("HE_MAX_ALERTS", "100000"))
_DB_CLEANUP_JOBS_MAX   = int(os.environ.get("HE_MAX_JOBS",   "5000"))
_DB_CLEANUP_INTERVAL   = 3600  # run once per hour


def _db_cleanup_loop() -> None:
    while True:
        time.sleep(_DB_CLEANUP_INTERVAL)
        try:
            with sqlite3.connect(DB_PATH) as conn:
                # Trim alerts: keep most recent HE_MAX_ALERTS rows
                total = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
                if total > _DB_CLEANUP_ALERTS_MAX:
                    delete_n = total - _DB_CLEANUP_ALERTS_MAX
                    conn.execute(
                        "DELETE FROM alerts WHERE id IN "
                        "(SELECT id FROM alerts ORDER BY id ASC LIMIT ?)",
                        (delete_n,),
                    )
                # Trim jobs: keep most recent HE_MAX_JOBS rows
                total_jobs = conn.execute("SELECT COUNT(*) FROM jobs").fetchone()[0]
                if total_jobs > _DB_CLEANUP_JOBS_MAX:
                    delete_n = total_jobs - _DB_CLEANUP_JOBS_MAX
                    conn.execute(
                        "DELETE FROM jobs WHERE id IN "
                        "(SELECT id FROM jobs ORDER BY id ASC LIMIT ?)",
                        (delete_n,),
                    )
                conn.commit()
        except Exception:
            pass


_cleanup_thread = threading.Thread(target=_db_cleanup_loop, daemon=True)
_cleanup_thread.start()


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    init_db()
    port = int(os.environ.get("PORT", 5000))
    print(f"[dashboard] Running on http://0.0.0.0:{port}", file=sys.stderr)
    app.run(host="0.0.0.0", port=port, debug=False)
