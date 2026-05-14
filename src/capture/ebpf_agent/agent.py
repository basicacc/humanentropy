"""
HumanEntropy eBPF TC capture agent — userspace half.

Loads agent.bpf.o into the kernel TC hook, reads the perf ring buffer,
aggregates raw packet events into flow records, and publishes to Kafka
(or stdout in legacy mode).

Requirements
------------
- Linux 5.8+
- bpf-python (pip install bpf-python) or bcc (pip install bcc)
- iproute2 (tc command) — only needed if loading BPF object manually
- CAP_NET_ADMIN capability (no full root needed in most setups)

Usage
-----
    # Direct (loads and attaches BPF program):
    python -m src.capture.ebpf_agent.agent --iface eth0 --transport kafka

    # If the BPF program is already loaded externally:
    python -m src.capture.ebpf_agent.agent --iface eth0 --no-load

Performance
-----------
The eBPF TC hook runs in kernel context with zero packet copies.  The
userspace agent needs only to drain the ring buffer and aggregate.
Expected throughput: 10+ Gbps on commodity hardware.  The ring buffer
is 64 MB; at 10 Gbps line rate with 1500-byte packets, the ring lasts
~50 ms.  The drain loop must run faster than this.

Flow aggregation
----------------
Flows are keyed by (src_ip, dst_ip, src_port, dst_port, proto).
A flow is considered complete when:
  - No new packets arrive for flow_timeout_s (default 60 s), OR
  - The active flow count exceeds max_active_flows (default 500k)
    and this is one of the oldest flows.

On completion the flow record is converted to a FlowEvent and published.
"""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Iterator, Optional

_HERE = Path(__file__).resolve().parent
_BPF_OBJ = _HERE / "agent.bpf.o"

# ---------------------------------------------------------------------------
# Packet event layout — must match struct packet_event in agent.bpf.c
# ---------------------------------------------------------------------------

_ADDR_LEN    = 16
_PAYLOAD_LEN = 64


class _PacketEvent(ctypes.Structure):
    _fields_ = [
        ("ts_ns",       ctypes.c_uint64),
        ("src_addr",    ctypes.c_uint8 * _ADDR_LEN),
        ("dst_addr",    ctypes.c_uint8 * _ADDR_LEN),
        ("src_port",    ctypes.c_uint16),
        ("dst_port",    ctypes.c_uint16),
        ("proto",       ctypes.c_uint8),
        ("is_ipv6",     ctypes.c_uint8),
        ("direction",   ctypes.c_uint8),
        ("_pad",        ctypes.c_uint8),
        ("pkt_len",     ctypes.c_uint32),
        ("payload",     ctypes.c_uint8 * _PAYLOAD_LEN),
        ("payload_len", ctypes.c_uint8),
    ]


# ---------------------------------------------------------------------------
# Flow aggregation
# ---------------------------------------------------------------------------

class _FlowState:
    __slots__ = (
        "src_ip", "dst_ip", "src_port", "dst_port", "proto", "is_ipv6",
        "first_ts", "last_ts", "bytes_sent", "packets",
        "first_payload",
    )

    def __init__(
        self,
        src_ip: str, dst_ip: str,
        src_port: int, dst_port: int,
        proto: int, is_ipv6: bool,
        ts: float, pkt_len: int,
        payload: bytes,
    ):
        self.src_ip    = src_ip
        self.dst_ip    = dst_ip
        self.src_port  = src_port
        self.dst_port  = dst_port
        self.proto     = proto
        self.is_ipv6   = is_ipv6
        self.first_ts  = ts
        self.last_ts   = ts
        self.bytes_sent = pkt_len
        self.packets   = 1
        self.first_payload = payload   # saved for TLS fingerprinting


class FlowAggregator:
    """
    Aggregates raw packet events into flow records.

    Thread-safe; designed for a single producer thread (ring buffer reader)
    and a single consumer thread (publisher), but can handle multiple producers.
    """

    def __init__(
        self,
        flow_timeout_s: float = 60.0,
        max_active_flows: int = 500_000,
    ) -> None:
        self._timeout       = flow_timeout_s
        self._max_flows     = max_active_flows
        self._flows: dict[tuple, _FlowState] = {}
        self._lock          = threading.Lock()
        self._completed:    list[_FlowState] = []

    def update(self, ev: _PacketEvent) -> None:
        """Process one packet event."""
        import ipaddress
        if ev.is_ipv6:
            src_ip = str(ipaddress.IPv6Address(bytes(ev.src_addr)))
            dst_ip = str(ipaddress.IPv6Address(bytes(ev.dst_addr)))
        else:
            src_ip = str(ipaddress.IPv4Address(bytes(ev.src_addr[:4])))
            dst_ip = str(ipaddress.IPv4Address(bytes(ev.dst_addr[:4])))

        key = (src_ip, dst_ip, ev.src_port, ev.dst_port, ev.proto)
        ts  = ev.ts_ns / 1e9
        payload = bytes(ev.payload[:ev.payload_len])

        with self._lock:
            flow = self._flows.get(key)
            if flow is None:
                flow = _FlowState(
                    src_ip, dst_ip, ev.src_port, ev.dst_port,
                    ev.proto, bool(ev.is_ipv6), ts, ev.pkt_len, payload,
                )
                self._flows[key] = flow
            else:
                flow.last_ts    = ts
                flow.bytes_sent += ev.pkt_len
                flow.packets    += 1

    def expire(self, now: Optional[float] = None) -> list[_FlowState]:
        """
        Return and remove flows that have been idle for longer than flow_timeout_s.
        Call periodically (e.g., every 5 seconds).
        """
        if now is None:
            now = time.time()
        cutoff = now - self._timeout
        expired = []

        with self._lock:
            to_remove = [
                k for k, f in self._flows.items()
                if f.last_ts < cutoff
            ]
            # If over capacity, also expire the oldest flows
            if len(self._flows) > self._max_flows:
                overflow = sorted(
                    self._flows.keys(),
                    key=lambda k: self._flows[k].last_ts,
                )
                to_remove.extend(overflow[: len(self._flows) - self._max_flows])

            for k in set(to_remove):
                expired.append(self._flows.pop(k))

        return expired

    def flush_all(self) -> list[_FlowState]:
        """Return all active flows (called on shutdown)."""
        with self._lock:
            result = list(self._flows.values())
            self._flows.clear()
        return result


# ---------------------------------------------------------------------------
# BPF loader (requires bpf-python or bcc)
# ---------------------------------------------------------------------------

def _build_bpf_obj() -> Path:
    """Compile agent.bpf.c → agent.bpf.o if the object is missing or stale."""
    src = _HERE / "agent.bpf.c"
    obj = _BPF_OBJ
    if obj.exists() and obj.stat().st_mtime >= src.stat().st_mtime:
        return obj
    cmd = [
        "clang", "-O2", "-g", "-target", "bpf",
        "-D__TARGET_ARCH_x86",
        "-I/usr/include/bpf", "-I/usr/include/linux",
        "-c", str(src), "-o", str(obj),
    ]
    try:
        subprocess.run(cmd, check=True, capture_output=True)
        print(json.dumps({"info": "ebpf_compiled", "obj": str(obj)}),
              file=sys.stderr, flush=True)
    except subprocess.CalledProcessError as exc:
        raise RuntimeError(
            f"Failed to compile {src}: {exc.stderr.decode()[:500]}"
        )
    return obj


def _attach_tc(iface: str, obj_path: str) -> None:
    """Attach BPF TC program to both ingress and egress hooks."""
    cmds = [
        ["tc", "qdisc", "add", "dev", iface, "clsact"],
        ["tc", "filter", "add", "dev", iface, "egress",
         "bpf", "da", "obj", obj_path, "sec", "tc/egress"],
        ["tc", "filter", "add", "dev", iface, "ingress",
         "bpf", "da", "obj", obj_path, "sec", "tc/ingress"],
    ]
    for cmd in cmds:
        try:
            subprocess.run(cmd, check=True, capture_output=True)
        except subprocess.CalledProcessError as exc:
            # qdisc add may fail if already exists — ignore that specific error
            stderr = exc.stderr.decode()
            if "already exists" in stderr or "RTNETLINK answers: File exists" in stderr:
                continue
            raise RuntimeError(f"tc command failed: {' '.join(cmd)}\n{stderr[:300]}")


def _detach_tc(iface: str) -> None:
    try:
        subprocess.run(
            ["tc", "qdisc", "del", "dev", iface, "clsact"],
            capture_output=True,
        )
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Ring buffer reader  (uses bpf-python if available, falls back to bcc)
# ---------------------------------------------------------------------------

def _iter_ring_buffer(iface: str, load: bool) -> Iterator[_PacketEvent]:
    """
    Attach to the ring buffer for `iface` and yield _PacketEvent objects.

    Tries bpf-python first, then bcc.  If neither is available, raises
    ImportError with installation instructions.
    """
    obj_path = str(_build_bpf_obj()) if load else str(_BPF_OBJ)
    if load:
        _attach_tc(iface, obj_path)
        print(json.dumps({"info": "ebpf_attached", "iface": iface, "obj": obj_path}),
              file=sys.stderr, flush=True)

    try:
        # Attempt bpf-python (libbpf-based, preferred)
        import bpf  # type: ignore
        prog = bpf.BPF(obj=obj_path)
        rb   = prog.ring_buffer_open("events", _make_rb_callback())
        while True:
            rb.poll(timeout_ms=100)

    except ImportError:
        pass

    # Fallback: bcc
    try:
        from bcc import BPF as BCC  # type: ignore
        src = (_HERE / "agent.bpf.c").read_text()
        b   = BCC(text=src)
        b["events"].open_ring_buffer(_make_rb_callback_bcc())
        while True:
            b.ring_buffer_poll(timeout=100)
    except ImportError:
        raise ImportError(
            "eBPF agent requires either bpf-python or bcc.\n"
            "Install: pip install bpf-python   (preferred)\n"
            "     or: pip install bcc          (alternative)\n"
            "You can also use the Scapy / C collector capture path instead."
        )


def _make_rb_callback():
    def cb(ctx, data, size):
        ev = ctypes.cast(data, ctypes.POINTER(_PacketEvent)).contents
        _PACKET_QUEUE.append(ev)
    return cb


def _make_rb_callback_bcc():
    def cb(ctx, data, size):
        ev = ctypes.cast(data, ctypes.POINTER(_PacketEvent)).contents
        _PACKET_QUEUE.append(ev)
    return cb


_PACKET_QUEUE: list[_PacketEvent] = []


# ---------------------------------------------------------------------------
# Main agent
# ---------------------------------------------------------------------------

class EBPFAgent:
    """
    Full eBPF capture agent.  Attach → read → aggregate → publish.

    Parameters
    ----------
    iface : str
        Network interface to capture on.
    producer : Producer
        Transport producer (Kafka / stdout / legacy).
    load_bpf : bool
        If True, compile and attach the BPF program.  Set False if you
        manage the BPF lifecycle externally.
    flow_timeout_s : float
        Idle timeout before a flow is flushed.
    tls_fingerprinter : optional
        TLSFingerprinter instance.  If provided, TLS ClientHello bytes
        in the first packet payload are fingerprinted and the ja3/ja4
        fields are added to the FlowEvent.
    """

    def __init__(
        self,
        iface: str,
        producer,
        load_bpf: bool = True,
        flow_timeout_s: float = 60.0,
        tls_fingerprinter=None,
    ) -> None:
        self.iface   = iface
        self._prod   = producer
        self._load   = load_bpf
        self._agg    = FlowAggregator(flow_timeout_s=flow_timeout_s)
        self._tls    = tls_fingerprinter
        self._stop   = threading.Event()
        self._stats  = {"packets": 0, "flows_published": 0, "start_ts": time.time()}

    def run(self) -> None:
        expire_thread = threading.Thread(target=self._expire_loop, daemon=True)
        expire_thread.start()

        try:
            self._read_loop()
        finally:
            self._stop.set()
            # Flush remaining flows
            for flow in self._agg.flush_all():
                self._publish(flow)
            self._prod.flush()
            if self._load:
                _detach_tc(self.iface)
            print(json.dumps({
                "info":   "ebpf_agent_stopped",
                "iface":  self.iface,
                "stats":  self._stats,
            }), file=sys.stderr, flush=True)

    def _read_loop(self) -> None:
        obj_path = str(_build_bpf_obj()) if self._load else str(_BPF_OBJ)
        if self._load:
            _attach_tc(self.iface, obj_path)
            print(json.dumps({"info": "ebpf_attached", "iface": self.iface}),
                  file=sys.stderr, flush=True)

        # Try bpf-python, then bcc
        read_fn = self._try_bpf_python(obj_path) or self._try_bcc()
        if read_fn is None:
            raise ImportError(
                "eBPF agent requires bpf-python or bcc. "
                "pip install bpf-python"
            )
        read_fn()

    def _try_bpf_python(self, obj_path):
        try:
            import bpf as _bpf  # type: ignore
            prog = _bpf.BPF(obj=obj_path)

            def _read():
                def cb(ctx, data, size):
                    ev = ctypes.cast(data, ctypes.POINTER(_PacketEvent)).contents
                    self._handle(ev)
                rb = prog.ring_buffer_open("events", cb)
                while not self._stop.is_set():
                    rb.poll(timeout_ms=50)

            return _read
        except ImportError:
            return None

    def _try_bcc(self):
        try:
            from bcc import BPF as _BCC  # type: ignore
            src = (_HERE / "agent.bpf.c").read_text()
            b = _BCC(text=src)

            def _read():
                def cb(ctx, data, size):
                    ev = ctypes.cast(data, ctypes.POINTER(_PacketEvent)).contents
                    self._handle(ev)
                b["events"].open_ring_buffer(cb)
                while not self._stop.is_set():
                    b.ring_buffer_poll(timeout=50)

            return _read
        except ImportError:
            return None

    def _handle(self, ev: _PacketEvent) -> None:
        self._agg.update(ev)
        self._stats["packets"] += 1

    def _expire_loop(self) -> None:
        while not self._stop.is_set():
            time.sleep(5)
            for flow in self._agg.expire():
                self._publish(flow)

    def _publish(self, flow: _FlowState) -> None:
        from ..schema import FlowEvent  # relative import from capture package

        import ipaddress

        # Determine service port (lower non-ephemeral port)
        lo, hi = sorted([flow.src_port, flow.dst_port])
        svc_port = lo if lo < 32768 else hi

        ev = FlowEvent(
            src_ip     = flow.src_ip,
            dst_ip     = flow.dst_ip,
            src_port   = flow.src_port,
            dst_port   = flow.dst_port,
            proto      = flow.proto,
            bytes_sent = flow.bytes_sent,
            packets    = flow.packets,
            start_ts   = flow.first_ts,
            end_ts     = flow.last_ts,
            collector  = "ebpf",
        )

        # Infer /24 segment for IPv4
        try:
            if not flow.is_ipv6:
                net = ipaddress.IPv4Network(flow.src_ip + "/24", strict=False)
                ev.segment = str(net)
        except Exception:
            pass

        # TLS fingerprinting from first packet payload
        if self._tls and flow.first_payload:
            self._tls.enrich(ev, flow.first_payload)

        self._prod.send(ev)
        self._stats["flows_published"] += 1

        if self._stats["flows_published"] % 10000 == 0:
            self._prod.flush()
            elapsed = time.time() - self._stats["start_ts"]
            print(json.dumps({
                "info":    "ebpf_stats",
                "packets": self._stats["packets"],
                "flows":   self._stats["flows_published"],
                "pps":     round(self._stats["packets"] / max(elapsed, 1)),
            }), file=sys.stderr, flush=True)

    def stop(self) -> None:
        self._stop.set()


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

def main() -> None:
    p = argparse.ArgumentParser(description="HumanEntropy eBPF capture agent")
    p.add_argument("--iface",         required=True,
                   help="Network interface to capture on.")
    p.add_argument("--transport",     choices=["kafka", "stdout", "legacy"],
                   default="stdout")
    p.add_argument("--brokers",       default="localhost:9092")
    p.add_argument("--topic",         default="raw-flows")
    p.add_argument("--no-load",       action="store_true",
                   help="Do not compile/attach BPF; program already loaded.")
    p.add_argument("--flow-timeout",  type=float, default=60.0,
                   help="Flow idle timeout in seconds (default: 60).")
    p.add_argument("--tls-list",      default=None,
                   help="Path to known-malicious JA3 list.")
    args = p.parse_args()

    # Producer
    sys.path.insert(0, str(Path(__file__).parents[3]))
    from src.transport.producer import Producer
    producer = Producer.from_config(
        mode          = args.transport,
        brokers       = args.brokers.split(","),
        topic         = args.topic,
        legacy_format = (args.transport == "legacy"),
    )

    # TLS fingerprinter (optional)
    tls_fp = None
    try:
        from src.enrichment.tls import TLSFingerprinter
        tls_fp = TLSFingerprinter.load(args.tls_list)
    except Exception as exc:
        print(json.dumps({"warning": "tls_fingerprinter_unavailable",
                          "detail": str(exc)}),
              file=sys.stderr, flush=True)

    print(json.dumps({
        "info":      "ebpf_agent_starting",
        "iface":     args.iface,
        "transport": args.transport,
        "tls":       tls_fp is not None,
    }), file=sys.stderr, flush=True)

    agent = EBPFAgent(
        iface             = args.iface,
        producer          = producer,
        load_bpf          = not args.no_load,
        flow_timeout_s    = args.flow_timeout,
        tls_fingerprinter = tls_fp,
    )

    try:
        agent.run()
    except KeyboardInterrupt:
        agent.stop()


if __name__ == "__main__":
    main()
