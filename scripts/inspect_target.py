#!/usr/bin/env python3
"""
Capture visible request metadata for a target host/IP over a short interval.
"""

from __future__ import annotations

import argparse
import ipaddress
import socket
import sys
import time
from pathlib import Path

from scapy.all import DNS, DNSQR, IP, Raw, TCP, UDP, sniff  # type: ignore


HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"OPTIONS ", b"PATCH ")


def _resolve_target(target: str) -> set[str]:
    ips = set()
    try:
        ipaddress.ip_address(target)
        ips.add(target)
        return ips
    except ValueError:
        pass

    try:
        for res in socket.getaddrinfo(target, None, socket.AF_UNSPEC, socket.SOCK_STREAM):
            addr = res[4][0]
            try:
                ipaddress.ip_address(addr)
                ips.add(addr)
            except ValueError:
                continue
    except socket.gaierror:
        pass
    return ips


def _extract_http(raw_bytes: bytes):
    if not any(raw_bytes.startswith(m) for m in HTTP_METHODS):
        return None
    try:
        text = raw_bytes.decode("utf-8", errors="replace")
    except Exception:
        return None
    lines = text.split("\r\n")
    request_line = lines[0] if lines else ""
    host = None
    headers = {}
    for line in lines[1:20]:
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        key = k.strip()
        value = v.strip()
        headers[key] = value
        if key.lower() == "host":
            host = value
    return {"request_line": request_line, "host": host, "headers": headers}


def _extract_tls_sni(data: bytes):
    try:
        if len(data) < 5 or data[0] != 0x16:
            return None
        rec_len = int.from_bytes(data[3:5], "big")
        if len(data) < 5 + rec_len or data[5] != 0x01:
            return None
        hs_len = int.from_bytes(data[6:9], "big")
        end = min(len(data), 9 + hs_len)
        i = 9
        i += 2 + 32
        if i >= end:
            return None
        sid_len = data[i]
        i += 1 + sid_len
        if i + 2 > end:
            return None
        cs_len = int.from_bytes(data[i:i+2], "big")
        i += 2 + cs_len
        if i >= end:
            return None
        comp_len = data[i]
        i += 1 + comp_len
        if i + 2 > end:
            return None
        ext_len = int.from_bytes(data[i:i+2], "big")
        i += 2
        ext_end = min(end, i + ext_len)
        while i + 4 <= ext_end:
            ext_type = int.from_bytes(data[i:i+2], "big")
            ext_size = int.from_bytes(data[i+2:i+4], "big")
            i += 4
            ext_data = data[i:i+ext_size]
            if ext_type == 0x0000 and len(ext_data) >= 5:
                list_len = int.from_bytes(ext_data[0:2], "big")
                j = 2
                while j + 3 <= min(len(ext_data), 2 + list_len):
                    name_type = ext_data[j]
                    name_len = int.from_bytes(ext_data[j+1:j+3], "big")
                    j += 3
                    name = ext_data[j:j+name_len]
                    j += name_len
                    if name_type == 0:
                        return name.decode("utf-8", errors="replace")
            i += ext_size
    except Exception:
        return None
    return None


def build_parser():
    p = argparse.ArgumentParser(description="Inspect visible request metadata for a target.")
    p.add_argument("interface")
    p.add_argument("target", help="Hostname or IP to inspect")
    p.add_argument("--duration", type=int, default=30)
    return p


def main() -> None:
    args = build_parser().parse_args()
    target = args.target.strip()
    target_lower = target.lower()
    resolved_ips = _resolve_target(target)

    print(f"[inspect] target={target}", flush=True)
    if resolved_ips:
        print(f"[inspect] resolved_ips={', '.join(sorted(resolved_ips))}", flush=True)
    else:
        print("[inspect] resolved_ips=(none)", flush=True)
    print(f"[inspect] capturing on {args.interface} for {args.duration}s", flush=True)

    start = time.time()
    seen = 0

    def packet_matches(pkt) -> tuple[bool, str | None]:
        src_ip = pkt[IP].src if pkt.haslayer(IP) else None
        dst_ip = pkt[IP].dst if pkt.haslayer(IP) else None
        if src_ip in resolved_ips or dst_ip in resolved_ips:
            return True, f"ip={src_ip}->{dst_ip}"

        if pkt.haslayer(DNS) and pkt.haslayer(DNSQR):
            qname = pkt[DNSQR].qname.decode("utf-8", errors="replace").rstrip(".")
            if target_lower in qname.lower():
                return True, f"dns={qname}"

        if pkt.haslayer(Raw):
            raw = bytes(pkt[Raw].load)
            http = _extract_http(raw)
            if http and http.get("host") and target_lower in http["host"].lower():
                return True, f"http_host={http['host']}"
            sni = _extract_tls_sni(raw)
            if sni and target_lower in sni.lower():
                return True, f"tls_sni={sni}"

        return False, None

    def handle(pkt):
        nonlocal seen
        if not pkt.haslayer(IP):
            return
        matched, reason = packet_matches(pkt)
        if not matched:
            return

        ip = pkt[IP]
        proto = ip.proto
        sport = pkt[TCP].sport if pkt.haslayer(TCP) else (pkt[UDP].sport if pkt.haslayer(UDP) else 0)
        dport = pkt[TCP].dport if pkt.haslayer(TCP) else (pkt[UDP].dport if pkt.haslayer(UDP) else 0)
        prefix = f"[{time.strftime('%H:%M:%S')}] {ip.src}:{sport} -> {ip.dst}:{dport} proto={proto}"

        detail = reason or ""
        if pkt.haslayer(DNS) and pkt.haslayer(DNSQR):
            qname = pkt[DNSQR].qname.decode("utf-8", errors="replace").rstrip(".")
            detail += f" dns_qname={qname}"
        if pkt.haslayer(Raw):
            raw = bytes(pkt[Raw].load)
            http = _extract_http(raw)
            if http:
                detail += f" http=\"{http['request_line']}\""
                if http.get("host"):
                    detail += f" host={http['host']}"
                token = http.get("headers", {}).get("X-Session-Token")
                if token:
                    detail += f" x_session_token={token}"
                user_agent = http.get("headers", {}).get("User-Agent")
                if user_agent:
                    detail += f" user_agent=\"{user_agent}\""
            sni = _extract_tls_sni(raw)
            if sni:
                detail += f" tls_sni={sni}"

        print(f"{prefix} {detail}".strip(), flush=True)
        seen += 1

    sniff(
        iface=args.interface,
        filter="ip",
        store=False,
        timeout=args.duration,
        prn=handle,
    )

    print(f"[inspect] done; matched_packets={seen}; elapsed={int(time.time() - start)}s", flush=True)


if __name__ == "__main__":
    main()
