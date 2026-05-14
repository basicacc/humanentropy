"""
Victim server for the Docker lab.

It exposes multiple benign-looking services across several ports so the bridge
traffic is not dominated by one repetitive HTTP pattern:

- 8080: web app + DoH mock + static assets
- 8081: JSON API
- 8765: WebSocket service
- 9001: simple line-oriented TCP service
- 9090: metrics/health service
- 8125/udp: stats sink
- 5353/udp: DNS server (accepts TXT/A/AAAA queries for DNS-TXT exfil channel)
"""

import asyncio
import json
import logging
import random
import threading
import time

# Suppress Flask/werkzeug request logs before importing flask.
logging.getLogger("werkzeug").setLevel(logging.ERROR)

from flask import Flask, Response, jsonify, request
import websockets


# ---------------------------------------------------------------------------
# Shared payloads
# ---------------------------------------------------------------------------

_PNG_1X1 = (
    b"\x89PNG\r\n\x1a\n"
    b"\x00\x00\x00\rIHDR"
    b"\x00\x00\x00\x01"
    b"\x00\x00\x00\x01"
    b"\x08\x06"
    b"\x00\x00\x00"
    b"\x1f\x15\xc4\x89"
    b"\x00\x00\x00\nIDATx\x9c"
    b"c\x00\x01\x00\x00\x05\x00"
    b"\x01\r\n-\xb4"
    b"\x00\x00\x00\x00IEND"
    b"\xaeB`\x82"
)
_DNS_RESPONSE = b"\x00" * 12
_JS_BUNDLE = b"window.app={version:'1.0.0',features:['search','sync','charts']};"
_CSS_BUNDLE = b"body{font:14px sans-serif} .card{padding:8px;margin:4px;border:1px solid #ddd}"
_BLOB_SMALL = b"A" * 4096
_BLOB_MEDIUM = b"B" * 32768

_CATALOG = [
    {"id": 101, "name": "dashboard", "price": 14.0, "category": "ops"},
    {"id": 102, "name": "reports", "price": 22.5, "category": "analytics"},
    {"id": 103, "name": "alerts", "price": 7.0, "category": "security"},
    {"id": 104, "name": "inventory", "price": 18.0, "category": "ops"},
]


# ---------------------------------------------------------------------------
# Port 8080 - main web app
# ---------------------------------------------------------------------------

web_app = Flask("victim_web")


@web_app.route("/", methods=["GET"])
def index():
    body = {
        "service": "victim-web",
        "status": "ok",
        "news": ["status green", "jobs queued", "sync stable"],
        "ts": int(time.time()),
    }
    return jsonify(body)


@web_app.route("/health", methods=["GET"])
def health():
    return Response("ok", status=200, mimetype="text/plain")


@web_app.route("/news", methods=["GET"])
def news():
    return jsonify(
        {
            "items": [
                {"id": 1, "title": "bridge healthy"},
                {"id": 2, "title": "jobs drained"},
                {"id": 3, "title": "api latency nominal"},
            ]
        }
    )


@web_app.route("/favicon.ico", methods=["GET"])
def header_c2():
    token = request.headers.get("X-Session-Token", "<none>")
    logging.info("[header-c2] X-Session-Token: %s", token)
    return Response(_PNG_1X1, status=200, mimetype="image/png")


@web_app.route("/dns-query", methods=["POST"])
def doh_mock():
    _ = request.get_data()
    return Response(_DNS_RESPONSE, status=200, mimetype="application/dns-message")


@web_app.route("/assets/<kind>/<name>", methods=["GET"])
def asset(kind, name):
    if kind == "js":
        return Response(_JS_BUNDLE + name.encode("utf-8"), mimetype="application/javascript")
    if kind == "css":
        return Response(_CSS_BUNDLE + name.encode("utf-8"), mimetype="text/css")
    return Response(_PNG_1X1, mimetype="image/png")


@web_app.route("/download/<name>", methods=["GET"])
def download(name):
    blob = _BLOB_MEDIUM if name.endswith(".zip") else _BLOB_SMALL
    return Response(
        blob,
        status=200,
        mimetype="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{name}"'},
    )


# ---------------------------------------------------------------------------
# Port 8081 - JSON API
# ---------------------------------------------------------------------------

api_app = Flask("victim_api")


@api_app.route("/api/catalog", methods=["GET"])
def catalog():
    return jsonify({"items": _CATALOG, "count": len(_CATALOG)})


@api_app.route("/api/search", methods=["GET"])
def search():
    q = request.args.get("q", "").lower()
    matches = [item for item in _CATALOG if q in item["name"] or q in item["category"]]
    return jsonify({"query": q, "results": matches})


@api_app.route("/api/profile", methods=["GET"])
def profile():
    return jsonify(
        {
            "user": "analyst",
            "org": "humanentropy",
            "dashboards": ["overview", "inventory", "threats"],
            "preferences": {"theme": "light", "refresh": 15},
        }
    )


@api_app.route("/api/cart", methods=["POST"])
def cart():
    payload = request.get_json(silent=True) or {}
    return jsonify({"accepted": True, "items": payload.get("items", []), "ts": int(time.time())})


@api_app.route("/api/checkout", methods=["POST"])
def checkout():
    payload = request.get_json(silent=True) or {}
    return jsonify(
        {
            "status": "queued",
            "order_id": f"ord-{int(time.time())}",
            "total": payload.get("total", 0),
        }
    )


# ---------------------------------------------------------------------------
# Port 9090 - metrics and health
# ---------------------------------------------------------------------------

metrics_app = Flask("victim_metrics")


@metrics_app.route("/readyz", methods=["GET"])
def readyz():
    return Response("ready\n", status=200, mimetype="text/plain")


@metrics_app.route("/metrics", methods=["GET"])
def metrics():
    active = random.randint(4, 14)
    queued = random.randint(0, 20)
    body = (
        "# HELP victim_active_sessions active sessions\n"
        "# TYPE victim_active_sessions gauge\n"
        f"victim_active_sessions {active}\n"
        "# HELP victim_queue_depth queued jobs\n"
        "# TYPE victim_queue_depth gauge\n"
        f"victim_queue_depth {queued}\n"
    )
    return Response(body, status=200, mimetype="text/plain")


def run_flask(app, port):
    app.run(host="0.0.0.0", port=port, threaded=True)


# ---------------------------------------------------------------------------
# Async services - WebSocket, TCP, UDP
# ---------------------------------------------------------------------------

async def ws_handler(websocket):
    remote = websocket.remote_address
    logging.info("[websocket] connection from %s", remote)
    try:
        async for message in websocket:
            logging.debug("[websocket] received %d bytes from %s", len(message), remote)
    except websockets.exceptions.ConnectionClosed:
        pass
    finally:
        logging.info("[websocket] disconnected %s", remote)


async def tcp_handler(reader, writer):
    peer = writer.get_extra_info("peername")
    logging.info("[tcp] connection from %s", peer)
    try:
        while True:
            line = await reader.readline()
            if not line:
                break
            command = line.decode("utf-8", "ignore").strip().lower()
            if command.startswith("fetch"):
                response = {"status": "ok", "bytes": 4096, "path": command[6:] or "default"}
            elif command.startswith("tail"):
                response = {"status": "ok", "lines": random.randint(20, 120)}
            else:
                response = {"status": "ok", "pong": True, "ts": int(time.time())}
            writer.write((json.dumps(response) + "\n").encode("utf-8"))
            await writer.drain()
    finally:
        writer.close()
        await writer.wait_closed()
        logging.info("[tcp] disconnected %s", peer)


class StatsSink(asyncio.DatagramProtocol):
    def datagram_received(self, data, addr):
        logging.debug("[udp] %d bytes from %s", len(data), addr)


# ---------------------------------------------------------------------------
# Port 5353/udp - minimal DNS server (accepts TXT/A/AAAA queries for exfil channel)
# ---------------------------------------------------------------------------

class DNSSink(asyncio.DatagramProtocol):
    """Minimal DNS sink: accepts any query, logs the question, returns NXDOMAIN.

    Builds the response by echoing the entire query wire data back with the
    QR bit set and RCODE=3 (NXDOMAIN).  This way the question section is
    always present in the response and dnspython on the client side won't
    raise 'DNS message is malformed'.
    """

    def __init__(self):
        self.transport = None

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data: bytes, addr) -> None:
        try:
            if len(data) < 12:
                return
            # Parse qname for logging (offset 12)
            labels = []
            i = 12
            while i < len(data):
                length = data[i]
                if length == 0:
                    break
                labels.append(data[i + 1: i + 1 + length].decode("ascii", "ignore"))
                i += 1 + length
            qname = ".".join(labels)
            logging.info("[dns] query from %s for '%s'", addr, qname)
            # Echo query back as NXDOMAIN: flip QR=1, set RA=1, RCODE=3
            flags = (data[2] << 8) | data[3]
            flags |= 0x8080          # QR=1, RA=1
            flags = (flags & 0xFFF0) | 0x0003   # RCODE=3 (NXDOMAIN)
            response = data[:2] + bytes([(flags >> 8) & 0xFF, flags & 0xFF]) + data[4:]
            if self.transport:
                self.transport.sendto(response, addr)
        except Exception as exc:
            logging.debug("[dns] parse error: %s", exc)


async def main():
    async with websockets.serve(ws_handler, "0.0.0.0", 8765):
        tcp_server = await asyncio.start_server(tcp_handler, "0.0.0.0", 9001)
        loop = asyncio.get_running_loop()
        udp_transport, _ = await loop.create_datagram_endpoint(
            StatsSink, local_addr=("0.0.0.0", 8125)
        )
        dns_transport, _ = await loop.create_datagram_endpoint(
            DNSSink, local_addr=("0.0.0.0", 5353)
        )
        logging.info("[websocket] listening on 0.0.0.0:8765")
        logging.info("[tcp] listening on 0.0.0.0:9001")
        logging.info("[udp/stats] listening on 0.0.0.0:8125")
        logging.info("[dns] listening on 0.0.0.0:5353")
        try:
            await asyncio.Future()
        finally:
            udp_transport.close()
            dns_transport.close()
            tcp_server.close()
            await tcp_server.wait_closed()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

    for app, port, label in (
        (web_app, 8080, "web"),
        (api_app, 8081, "api"),
        (metrics_app, 9090, "metrics"),
    ):
        thread = threading.Thread(target=run_flask, args=(app, port), daemon=True)
        thread.start()
        logging.info("[%s] listening on 0.0.0.0:%d", label, port)

    asyncio.run(main())
