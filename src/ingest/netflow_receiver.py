"""
NetFlow v5 / v9 and IPFIX receiver.

Listens on a UDP port for flow export packets from switches and routers.
Normalizes all formats to FlowEvent and publishes to the transport layer.

Enterprises already have NetFlow exporters configured on their infrastructure.
Pointing them at this receiver gives full-network visibility without deploying
any new capture agents.

Usage:
    python -m src.ingest.netflow_receiver --port 2055 --transport kafka \
        --brokers localhost:9092

Supported formats:
    - NetFlow v5  (Cisco, most switches)
    - NetFlow v9  (Cisco, template-based)
    - IPFIX       (RFC 7011, modern standard — same wire format as NFv9 conceptually)

For production deployments, consider using GoFlow2 (Go) or pmacct as the
UDP receiver and publishing to Kafka directly — they have better template
handling and can sustain millions of flows/second. This receiver is suitable
for moderate traffic (< 50k flows/sec) and environments where Python is preferred.
"""

from __future__ import annotations

import ipaddress
import json
import socket
import struct
import sys
import threading
import time
from typing import Iterator

from ..transport.producer import Producer
from ..transport.schema import FlowEvent


# ---------------------------------------------------------------------------
# NetFlow v5 parser
# ---------------------------------------------------------------------------

_NFV5_HEADER = struct.Struct("!HHIIIIBBH")   # 24 bytes
_NFV5_RECORD = struct.Struct("!IIIHHIIIIHHBBBBHHBBH")  # 48 bytes

def _parse_nfv5(data: bytes) -> list[FlowEvent]:
    if len(data) < 24:
        return []
    hdr = _NFV5_HEADER.unpack_from(data, 0)
    version, count, uptime_ms, unix_secs, unix_nsecs = hdr[0], hdr[1], hdr[2], hdr[3], hdr[4]
    if version != 5:
        return []

    events = []
    offset = 24
    for _ in range(count):
        if offset + 48 > len(data):
            break
        r = _NFV5_RECORD.unpack_from(data, offset)
        offset += 48

        src_ip = str(ipaddress.IPv4Address(r[0]))
        dst_ip = str(ipaddress.IPv4Address(r[1]))
        # r[2] = next hop, r[3] = input iface, r[4] = output iface
        packets  = r[5]
        octets   = r[6]
        # r[7] = first (uptime ms), r[8] = last (uptime ms)
        first_ms = r[7]
        last_ms  = r[8]
        src_port = r[9]
        dst_port = r[10]
        proto    = r[13]
        tos      = r[14]  # noqa: F841

        # Convert uptime-relative timestamps to absolute
        now = float(unix_secs) + float(unix_nsecs) / 1e9
        span_s = (last_ms - first_ms) / 1000.0
        end_ts = now
        start_ts = max(0.0, now - span_s)

        events.append(FlowEvent(
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            proto=proto,
            bytes_sent=octets,
            packets=packets,
            start_ts=start_ts,
            end_ts=end_ts,
            collector="netflow_v5",
        ))

    return events


# ---------------------------------------------------------------------------
# NetFlow v9 / IPFIX template cache and parser
# ---------------------------------------------------------------------------

# Field type → (name, length_override or None)
_NFV9_FIELD_TYPES: dict[int, str] = {
    1:   "bytes",
    2:   "packets",
    4:   "proto",
    7:   "src_port",
    8:   "src_ip",
    11:  "dst_port",
    12:  "dst_ip",
    21:  "last_ts",
    22:  "first_ts",
    59:  "direction",   # 0=ingress, 1=egress
    61:  "direction",
    148: "flow_id_64",
    152: "first_ts_ms",
    153: "last_ts_ms",
}

# Source-address-keyed template cache: src_addr → {template_id → [(field_type, length), ...]}
_TEMPLATES: dict[str, dict[int, list[tuple[int, int]]]] = {}
_TEMPLATES_LOCK = threading.Lock()


def _parse_nfv9_ipfix(data: bytes, src_addr: str) -> list[FlowEvent]:
    if len(data) < 20:
        return []
    version = struct.unpack_from("!H", data, 0)[0]
    if version not in (9, 10):
        return []

    events = []
    if version == 9:
        # Header: version(2) count(2) uptime(4) unix_secs(4) seq(4) source_id(4)
        if len(data) < 20:
            return []
        _, count, _, unix_secs, _, source_id = struct.unpack_from("!HHIIII", data, 0)
        offset = 20
        # NFv9 has flowsets after header
        while offset + 4 <= len(data):
            fs_id, fs_len = struct.unpack_from("!HH", data, offset)
            if fs_len < 4 or offset + fs_len > len(data):
                break
            fs_data = data[offset + 4: offset + fs_len]

            if fs_id == 0:   # template flowset
                _parse_template_flowset(fs_data, src_addr, version=9)
            elif fs_id == 1: # options template flowset — ignore
                pass
            elif fs_id >= 256:  # data flowset
                evs = _parse_data_flowset(fs_data, fs_id, src_addr, unix_secs)
                events.extend(evs)

            offset += fs_len

    else:  # IPFIX (version 10)
        # Header: version(2) length(2) export_time(4) seq(4) obs_domain(4)
        if len(data) < 16:
            return []
        _, total_len, export_time, _, obs_domain = struct.unpack_from("!HHIII", data, 0)
        offset = 16
        while offset + 4 <= len(data) and offset + 4 <= total_len:
            set_id, set_len = struct.unpack_from("!HH", data, offset)
            if set_len < 4 or offset + set_len > len(data):
                break
            set_data = data[offset + 4: offset + set_len]

            if set_id == 2:    # template set
                _parse_template_flowset(set_data, src_addr, version=10)
            elif set_id == 3:  # options template set — ignore
                pass
            elif set_id >= 256:
                evs = _parse_data_flowset(set_data, set_id, src_addr, export_time)
                events.extend(evs)

            offset += set_len

    return events


def _parse_template_flowset(data: bytes, src_addr: str, version: int) -> None:
    offset = 0
    with _TEMPLATES_LOCK:
        while offset + 4 <= len(data):
            tmpl_id, field_count = struct.unpack_from("!HH", data, offset)
            offset += 4
            if tmpl_id < 256:
                break
            fields = []
            for _ in range(field_count):
                if offset + 4 > len(data):
                    break
                ftype, flen = struct.unpack_from("!HH", data, offset)
                # For IPFIX, enterprise bit may be set in ftype
                ftype &= 0x7FFF
                offset += 4
                if version == 10 and ftype & 0x8000:
                    offset += 4  # skip enterprise number
                fields.append((ftype, flen))
            if fields:
                _TEMPLATES.setdefault(src_addr, {})[tmpl_id] = fields


def _parse_data_flowset(
    data: bytes, template_id: int, src_addr: str, unix_secs: int
) -> list[FlowEvent]:
    with _TEMPLATES_LOCK:
        template = _TEMPLATES.get(src_addr, {}).get(template_id)
    if not template:
        return []  # Template not yet received — normal during startup

    record_len = sum(flen for _, flen in template)
    if record_len == 0:
        return []

    events = []
    offset = 0
    while offset + record_len <= len(data):
        rec_data = data[offset: offset + record_len]
        offset += record_len

        fields: dict[str, int | str] = {}
        foffset = 0
        for ftype, flen in template:
            raw = rec_data[foffset: foffset + flen]
            foffset += flen
            name = _NFV9_FIELD_TYPES.get(ftype)
            if name is None:
                continue
            if flen == 4 and name in ("src_ip", "dst_ip"):
                fields[name] = str(ipaddress.IPv4Address(raw))
            elif flen == 16 and name in ("src_ip", "dst_ip"):
                fields[name] = str(ipaddress.IPv6Address(raw))
            else:
                val = int.from_bytes(raw, "big")
                fields[name] = val

        if "src_ip" not in fields or "dst_ip" not in fields:
            continue

        start_ts = float(unix_secs)
        end_ts = float(unix_secs)
        if "first_ts_ms" in fields and "last_ts_ms" in fields:
            span_s = (int(fields["last_ts_ms"]) - int(fields["first_ts_ms"])) / 1000.0
            end_ts = float(unix_secs)
            start_ts = max(0.0, end_ts - span_s)

        events.append(FlowEvent(
            src_ip=str(fields.get("src_ip", "")),
            dst_ip=str(fields.get("dst_ip", "")),
            src_port=int(fields.get("src_port", 0)),
            dst_port=int(fields.get("dst_port", 0)),
            proto=int(fields.get("proto", 0)),
            bytes_sent=int(fields.get("bytes", 0)),
            packets=int(fields.get("packets", 0)),
            start_ts=start_ts,
            end_ts=end_ts,
            collector="netflow_v9" if "last_ts_ms" in fields else "ipfix",
        ))

    return events


# ---------------------------------------------------------------------------
# Main receiver
# ---------------------------------------------------------------------------

class NetFlowReceiver:
    """UDP listener for NetFlow v5/v9 and IPFIX packets."""

    def __init__(
        self,
        host: str = "0.0.0.0",
        port: int = 2055,
        buffer_size: int = 65535,
    ) -> None:
        self.host = host
        self.port = port
        self.buffer_size = buffer_size
        self._sock: socket.socket | None = None

    def _parse(self, data: bytes, src_addr: str) -> list[FlowEvent]:
        if len(data) < 2:
            return []
        version = struct.unpack_from("!H", data, 0)[0]
        if version == 5:
            return _parse_nfv5(data)
        elif version in (9, 10):
            return _parse_nfv9_ipfix(data, src_addr)
        return []

    def __iter__(self) -> Iterator[FlowEvent]:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
        self._sock.bind((self.host, self.port))
        print(
            json.dumps({"info": "netflow_receiver_listening",
                        "host": self.host, "port": self.port}),
            file=sys.stderr, flush=True,
        )
        try:
            while True:
                try:
                    data, (src_ip, _) = self._sock.recvfrom(self.buffer_size)
                except OSError:
                    break
                try:
                    events = self._parse(data, src_ip)
                    for ev in events:
                        if not ev.segment:
                            try:
                                net = ipaddress.IPv4Network(ev.src_ip + "/24",
                                                            strict=False)
                                ev.segment = str(net)
                            except Exception:
                                pass
                        yield ev
                except Exception as exc:
                    print(
                        json.dumps({"warning": "netflow_parse_error",
                                    "src": src_ip, "detail": str(exc)}),
                        file=sys.stderr, flush=True,
                    )
        finally:
            self._sock.close()

    def close(self) -> None:
        if self._sock:
            self._sock.close()


def main() -> None:
    import argparse
    p = argparse.ArgumentParser(description="NetFlow/IPFIX receiver")
    p.add_argument("--host", default="0.0.0.0")
    p.add_argument("--port", type=int, default=2055)
    p.add_argument("--transport", choices=["kafka", "stdout", "legacy"],
                   default="legacy")
    p.add_argument("--brokers", default="localhost:9092")
    p.add_argument("--topic", default="raw-flows")
    args = p.parse_args()

    producer = Producer.from_config(
        mode=args.transport,
        brokers=args.brokers.split(",") if args.brokers else None,
        topic=args.topic,
        legacy_format=(args.transport == "legacy"),
    )

    receiver = NetFlowReceiver(host=args.host, port=args.port)
    received = 0
    try:
        for event in receiver:
            producer.send(event)
            received += 1
            if received % 10000 == 0:
                producer.flush()
                print(
                    json.dumps({"info": "netflow_stats", "flows_received": received}),
                    file=sys.stderr, flush=True,
                )
    except KeyboardInterrupt:
        pass
    finally:
        producer.flush()
        print(
            json.dumps({"info": "netflow_receiver_stopped",
                        "flows_total": received}),
            file=sys.stderr, flush=True,
        )


if __name__ == "__main__":
    main()
