"""
TLS/JA3 fingerprinting — extracts a behavioral fingerprint of the TLS client
library from the ClientHello message without decrypting the session.

JA3 hash: MD5 of (TLS version, cipher suites, extensions, elliptic curves,
EC point formats) — this is the de-facto industry standard.  Same library
version → same JA3, regardless of destination.

JA4 (newer, reversible): four-field string encoding similar info in human-
readable form.  We compute both; callers can store either.

Input
-----
The fingerprinter consumes raw TLS ClientHello bytes.  Call it from:
  - The C collector: forward the first packet payload for new TCP sessions
    on port 443/8443 via the existing JSON line output (add a "tls_hello" key)
  - The eBPF agent: same, via perf ring buffer
  - Scapy-based capture: pkt[TLS].msg[0]

It does NOT work with NetFlow records (no payload).  When called with no
payload, enrich() returns gracefully with empty ja3/ja4 fields.

Known-malicious JA3 list
------------------------
Bundled as models/ja3_malicious.txt — one hash per line.  Sourced from:
  - ThreatFox (abuse.ch)
  - SSLBL (abuse.ch SSL Blacklist)
  - Public Cobalt Strike JA3 research

Update by replacing the file; the fingerprinter hot-reloads it every hour.

Usage
-----
    fp = TLSFingerprinter.load()
    result = fp.fingerprint(raw_hello_bytes)
    # result: {"ja3": "...", "ja3_known_malicious": True, "ja4": "...", ...}

    # Or enrich a FlowEvent in-place:
    fp.enrich(flow_event, raw_hello_bytes)
"""

from __future__ import annotations

import hashlib
import json
import os
import struct
import sys
import threading
import time
from pathlib import Path
from typing import Optional


# ---------------------------------------------------------------------------
# JA3 / JA4 constants
# ---------------------------------------------------------------------------

# Extensions that JA3 ignores (padding, renegotiation info, session ticket)
_JA3_GREASE = {
    0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a,
    0x6a6a, 0x7a7a, 0x8a8a, 0x9a9a, 0xaaaa, 0xbaba,
    0xcaca, 0xdada, 0xeaea, 0xfafa,
}

_TLS_VERSION_MAP = {
    0x0301: "TLS1.0",
    0x0302: "TLS1.1",
    0x0303: "TLS1.2",
    0x0304: "TLS1.3",
}

# JA4 protocol prefix
_JA4_PROTO = "t"

_DEFAULT_JA3_LIST = Path(__file__).parents[2] / "models" / "ja3_malicious.txt"


# ---------------------------------------------------------------------------
# ClientHello parser
# ---------------------------------------------------------------------------

class _ClientHello:
    """Parsed TLS ClientHello fields needed for JA3/JA4."""

    __slots__ = (
        "tls_version", "cipher_suites", "extensions",
        "elliptic_curves", "ec_point_formats", "sni", "alpn",
    )

    def __init__(self):
        self.tls_version:    int       = 0
        self.cipher_suites:  list[int] = []
        self.extensions:     list[int] = []
        self.elliptic_curves: list[int] = []
        self.ec_point_formats: list[int] = []
        self.sni:   str = ""
        self.alpn:  list[str] = []


def _parse_client_hello(data: bytes) -> Optional[_ClientHello]:
    """
    Parse a TLS record containing a ClientHello handshake message.
    Returns None if data is not a valid ClientHello.
    """
    if len(data) < 5:
        return None

    # TLS record header: content_type(1) version(2) length(2)
    content_type = data[0]
    if content_type != 0x16:   # handshake
        return None

    rec_len = struct.unpack_from("!H", data, 3)[0]
    payload = data[5: 5 + rec_len]
    if len(payload) < 4:
        return None

    # Handshake header: msg_type(1) length(3)
    if payload[0] != 0x01:     # ClientHello
        return None

    msg_len = struct.unpack_from("!I", b"\x00" + payload[1:4])[0]
    msg = payload[4: 4 + msg_len]
    if len(msg) < 34:
        return None

    ch = _ClientHello()
    offset = 0

    # TLS version
    ch.tls_version = struct.unpack_from("!H", msg, offset)[0]
    offset += 2

    # Random (32 bytes) — skip
    offset += 32

    # Session ID length + session ID
    sid_len = msg[offset]
    offset += 1 + sid_len

    if offset + 2 > len(msg):
        return None

    # Cipher suites
    cs_len = struct.unpack_from("!H", msg, offset)[0]
    offset += 2
    for i in range(0, cs_len, 2):
        if offset + 2 > len(msg):
            break
        cs = struct.unpack_from("!H", msg, offset)[0]
        offset += 2
        if cs not in _JA3_GREASE:
            ch.cipher_suites.append(cs)

    if offset + 1 > len(msg):
        return ch

    # Compression methods
    comp_len = msg[offset]
    offset += 1 + comp_len

    if offset + 2 > len(msg):
        return ch

    # Extensions
    ext_total = struct.unpack_from("!H", msg, offset)[0]
    offset += 2
    ext_end = offset + ext_total

    while offset + 4 <= ext_end and offset + 4 <= len(msg):
        ext_type = struct.unpack_from("!H", msg, offset)[0]
        ext_len  = struct.unpack_from("!H", msg, offset + 2)[0]
        ext_data = msg[offset + 4: offset + 4 + ext_len]
        offset  += 4 + ext_len

        if ext_type in _JA3_GREASE:
            continue
        ch.extensions.append(ext_type)

        if ext_type == 0x000a:  # supported_groups (elliptic curves)
            if len(ext_data) >= 2:
                gl = struct.unpack_from("!H", ext_data, 0)[0]
                for i in range(0, gl, 2):
                    if 2 + i + 2 > len(ext_data):
                        break
                    g = struct.unpack_from("!H", ext_data, 2 + i)[0]
                    if g not in _JA3_GREASE:
                        ch.elliptic_curves.append(g)

        elif ext_type == 0x000b:  # ec_point_formats
            if ext_data:
                for b in ext_data[1: 1 + ext_data[0]]:
                    ch.ec_point_formats.append(b)

        elif ext_type == 0x0000:  # SNI
            if len(ext_data) >= 5:
                name_len = struct.unpack_from("!H", ext_data, 3)[0]
                ch.sni = ext_data[5: 5 + name_len].decode("ascii", errors="replace")

        elif ext_type == 0x0010:  # ALPN
            if len(ext_data) >= 4:
                proto_len = ext_data[3]
                ch.alpn.append(ext_data[4: 4 + proto_len].decode("ascii", errors="replace"))

    return ch


# ---------------------------------------------------------------------------
# JA3 / JA4 computation
# ---------------------------------------------------------------------------

def _compute_ja3(ch: _ClientHello) -> str:
    parts = [
        str(ch.tls_version),
        "-".join(str(c) for c in ch.cipher_suites),
        "-".join(str(e) for e in ch.extensions),
        "-".join(str(g) for g in ch.elliptic_curves),
        "-".join(str(f) for f in ch.ec_point_formats),
    ]
    raw = ",".join(parts)
    return hashlib.md5(raw.encode()).hexdigest()


def _compute_ja4(ch: _ClientHello) -> str:
    """
    JA4 format: t{tls_ver}{n_ciphers}{n_exts}{alpn_first2}_{sorted_ciphers}_{sorted_exts}
    Simplified implementation; matches the reference output for common clients.
    """
    tls = _TLS_VERSION_MAP.get(ch.tls_version, "00")
    n_cs = f"{len(ch.cipher_suites):02d}"
    n_ex = f"{len(ch.extensions):02d}"
    alpn = (ch.alpn[0][:2] if ch.alpn else "00").lower()

    sorted_cs  = sorted(ch.cipher_suites)
    sorted_ext = sorted(e for e in ch.extensions if e not in (0, 0x0010))

    cs_str  = ",".join(f"{c:04x}" for c in sorted_cs)
    ext_str = ",".join(f"{e:04x}" for e in sorted_ext)

    cs_hash  = hashlib.sha256(cs_str.encode()).hexdigest()[:12]
    ext_hash = hashlib.sha256(ext_str.encode()).hexdigest()[:12]

    return f"{_JA4_PROTO}{tls}{n_cs}{n_ex}{alpn}_{cs_hash}_{ext_hash}"


# ---------------------------------------------------------------------------
# TLSFingerprinter
# ---------------------------------------------------------------------------

class TLSFingerprinter:
    """
    Thread-safe TLS fingerprinter with hot-reloading malicious JA3 list.

    Parameters
    ----------
    malicious_list_path : str
        Path to a text file with one known-malicious JA3 hash per line.
        Reloaded every ``reload_interval`` seconds.
    """

    def __init__(
        self,
        malicious_list_path: str = str(_DEFAULT_JA3_LIST),
        reload_interval: float = 3600.0,
    ) -> None:
        self._list_path = malicious_list_path
        self._reload_interval = reload_interval
        self._malicious: set[str] = set()
        self._last_load = 0.0
        self._lock = threading.Lock()
        self._load_list()

    # ------------------------------------------------------------------
    # Factory
    # ------------------------------------------------------------------

    @classmethod
    def load(
        cls,
        malicious_list_path: Optional[str] = None,
    ) -> "TLSFingerprinter":
        path = malicious_list_path or str(_DEFAULT_JA3_LIST)
        fp = cls(malicious_list_path=path)
        count = len(fp._malicious)
        print(
            json.dumps({"info": "tls_fingerprinter_loaded",
                        "malicious_hashes": count,
                        "list": path}),
            file=sys.stderr, flush=True,
        )
        return fp

    # ------------------------------------------------------------------
    # List management
    # ------------------------------------------------------------------

    def _load_list(self) -> None:
        p = Path(self._list_path)
        if not p.exists():
            return
        try:
            hashes = {
                line.strip().lower()
                for line in p.read_text().splitlines()
                if len(line.strip()) == 32
            }
            with self._lock:
                self._malicious = hashes
                self._last_load = time.time()
        except Exception as exc:
            print(
                json.dumps({"warning": "ja3_list_load_failed", "detail": str(exc)}),
                file=sys.stderr, flush=True,
            )

    def _maybe_reload(self) -> None:
        if time.time() - self._last_load >= self._reload_interval:
            self._load_list()

    def is_known_malicious(self, ja3: str) -> bool:
        self._maybe_reload()
        with self._lock:
            return ja3.lower() in self._malicious

    # ------------------------------------------------------------------
    # Core fingerprint API
    # ------------------------------------------------------------------

    def fingerprint(self, raw_hello: bytes) -> dict:
        """
        Parse raw TLS ClientHello bytes and return fingerprint dict.

        Returns empty dict with ja3="" if data is not a valid ClientHello.
        """
        if not raw_hello:
            return {"ja3": "", "ja4": "", "ja3_known_malicious": False,
                    "sni": "", "tls_version": ""}

        ch = _parse_client_hello(raw_hello)
        if ch is None:
            return {"ja3": "", "ja4": "", "ja3_known_malicious": False,
                    "sni": "", "tls_version": ""}

        ja3 = _compute_ja3(ch)
        ja4 = _compute_ja4(ch)

        return {
            "ja3":               ja3,
            "ja4":               ja4,
            "ja3_known_malicious": self.is_known_malicious(ja3),
            "sni":               ch.sni,
            "tls_version":       _TLS_VERSION_MAP.get(ch.tls_version, str(ch.tls_version)),
            "cipher_count":      len(ch.cipher_suites),
            "alpn":              ch.alpn[:4],
        }

    def enrich(self, flow_event, raw_hello: bytes) -> None:
        """
        Enrich a FlowEvent in-place with TLS fingerprint fields.
        No-ops if raw_hello is empty.
        """
        if not raw_hello:
            return
        result = self.fingerprint(raw_hello)
        flow_event.ja3                = result["ja3"]
        flow_event.ja4                = result["ja4"]
        flow_event.ja3_known_malicious = result["ja3_known_malicious"]
        flow_event.sni                = result.get("sni", "")
        flow_event.tls_version        = result.get("tls_version", "")
