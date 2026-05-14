import argparse
import json
import random
import socket
import threading
import time

import requests
import websockets.sync.client


def _sleep_pair(low, high, deadline):
    remaining = deadline - time.time()
    if remaining <= 0:
        return False
    time.sleep(min(random.uniform(low, high), remaining))
    return True


def browser_worker(base_url, deadline, stats, verbose):
    session = requests.Session()
    targets = [
        ("GET", "/"),
        ("GET", "/health"),
        ("GET", "/news"),
        ("GET", "/assets/js/app.js"),
        ("GET", "/assets/css/site.css"),
        ("GET", "/favicon.ico"),
        ("GET", "/download/report.bin"),
        ("GET", "/download/bundle.zip"),
    ]
    while time.time() < deadline:
        method, path = random.choice(targets)
        try:
            session.request(method, f"{base_url}{path}", timeout=3)
            stats["http"] += 1
            if verbose:
                print(f"[browser] {method} {path}")
        except Exception:
            stats["errors"] += 1
        _sleep_pair(0.2, 1.4, deadline)


def api_worker(api_url, deadline, stats, verbose):
    session = requests.Session()
    queries = ["ops", "alerts", "reports", "inventory", "dash"]
    while time.time() < deadline:
        choice = random.choice(["catalog", "search", "profile", "cart", "checkout"])
        try:
            if choice == "catalog":
                session.get(f"{api_url}/api/catalog", timeout=3)
            elif choice == "search":
                q = random.choice(queries)
                session.get(f"{api_url}/api/search", params={"q": q}, timeout=3)
            elif choice == "profile":
                session.get(f"{api_url}/api/profile", timeout=3)
            elif choice == "cart":
                session.post(
                    f"{api_url}/api/cart",
                    json={"items": [{"id": 101, "qty": random.randint(1, 3)}]},
                    timeout=3,
                )
            else:
                session.post(
                    f"{api_url}/api/checkout",
                    json={"total": round(random.uniform(9.0, 80.0), 2)},
                    timeout=3,
                )
            stats["api"] += 1
            if verbose:
                print(f"[api] {choice}")
        except Exception:
            stats["errors"] += 1
        _sleep_pair(0.4, 2.2, deadline)


def metrics_worker(metrics_url, deadline, stats, verbose):
    session = requests.Session()
    paths = ["/metrics", "/readyz"]
    while time.time() < deadline:
        try:
            session.get(f"{metrics_url}{random.choice(paths)}", timeout=2)
            stats["metrics"] += 1
            if verbose:
                print("[metrics] scrape")
        except Exception:
            stats["errors"] += 1
        _sleep_pair(1.0, 3.5, deadline)


def tcp_worker(host, port, deadline, stats, verbose):
    commands = ["PING\n", "FETCH dashboard\n", "FETCH inventory\n", "TAIL jobs\n"]
    while time.time() < deadline:
        try:
            with socket.create_connection((host, port), timeout=3) as sock:
                for _ in range(random.randint(1, 4)):
                    sock.sendall(random.choice(commands).encode("utf-8"))
                    _ = sock.recv(4096)
                    stats["tcp"] += 1
                    if verbose:
                        print("[tcp] exchange")
                    if not _sleep_pair(0.1, 0.8, deadline):
                        break
        except Exception:
            stats["errors"] += 1
        _sleep_pair(0.8, 2.5, deadline)


def udp_worker(host, port, deadline, stats, verbose):
    templates = [
        "ops.queue:{value}|g|#env:lab,svc:victim",
        "ops.latency:{value}|ms|#env:lab,svc:victim",
        "web.requests:{value}|c|#env:lab,svc:victim",
    ]
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        while time.time() < deadline:
            try:
                payload = random.choice(templates).format(value=random.randint(1, 500))
                sock.sendto(payload.encode("utf-8"), (host, port))
                stats["udp"] += 1
                if verbose:
                    print("[udp] metric")
            except Exception:
                stats["errors"] += 1
            _sleep_pair(0.3, 1.2, deadline)


def websocket_worker(ws_url, deadline, stats, verbose):
    while time.time() < deadline:
        try:
            with websockets.sync.client.connect(ws_url, open_timeout=3, close_timeout=1) as ws:
                loops = random.randint(2, 6)
                for _ in range(loops):
                    if time.time() >= deadline:
                        break
                    message = json.dumps(
                        {
                            "kind": random.choice(["presence", "cursor", "chat"]),
                            "room": random.choice(["ops", "inventory", "alerts"]),
                            "ts": int(time.time()),
                        }
                    )
                    ws.send(message)
                    stats["websocket"] += 1
                    if verbose:
                        print("[ws] message")
                    if not _sleep_pair(0.5, 2.5, deadline):
                        break
        except Exception:
            stats["errors"] += 1
        _sleep_pair(1.0, 4.0, deadline)


def main():
    parser = argparse.ArgumentParser(description="Docker benign workload generator")
    parser.add_argument("--duration", type=int, default=int(__import__("os").environ.get("DURATION", "300")))
    parser.add_argument("--victim-host", default=__import__("os").environ.get("VICTIM_HOST", "victim"))
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()

    deadline = time.time() + args.duration
    stats = {key: 0 for key in ["http", "api", "metrics", "tcp", "udp", "websocket", "errors"]}

    workers = [
        threading.Thread(
            target=browser_worker,
            args=(f"http://{args.victim_host}:8080", deadline, stats, args.verbose),
            daemon=True,
        )
        for _ in range(2)
    ]
    workers.extend(
        [
            threading.Thread(
                target=api_worker,
                args=(f"http://{args.victim_host}:8081", deadline, stats, args.verbose),
                daemon=True,
            ),
            threading.Thread(
                target=metrics_worker,
                args=(f"http://{args.victim_host}:9090", deadline, stats, args.verbose),
                daemon=True,
            ),
            threading.Thread(
                target=tcp_worker,
                args=(args.victim_host, 9001, deadline, stats, args.verbose),
                daemon=True,
            ),
            threading.Thread(
                target=udp_worker,
                args=(args.victim_host, 8125, deadline, stats, args.verbose),
                daemon=True,
            ),
            threading.Thread(
                target=websocket_worker,
                args=(f"ws://{args.victim_host}:8765", deadline, stats, args.verbose),
                daemon=True,
            ),
        ]
    )

    print(f"[benign] Starting mixed benign load for {args.duration}s against {args.victim_host}")
    for worker in workers:
        worker.start()
        time.sleep(0.2)
    for worker in workers:
        worker.join()

    print(
        "[benign] DONE "
        + " ".join(f"{key}={value}" for key, value in stats.items())
    )


if __name__ == "__main__":
    main()
