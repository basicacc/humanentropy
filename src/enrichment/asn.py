"""
ASN / GeoIP enrichment and destination peer-count tracking.

Tags each FlowEvent with:
  - asn, asn_name           — autonomous system number and name
  - is_known_cdn            — True if destination is a major CDN
  - is_cloud_provider       — True if destination is a major cloud provider
  - peer_count              — how many distinct internal IPs talked to this dst in 24h

The peer_count is the single most important FP-reduction signal: a destination
with 50+ internal clients is almost certainly a legitimate service.

Data files (optional — falls back gracefully if absent):
  data/asn/pyasn.dat        — pyasn offline routing table (pyasn package)
  data/geoip/GeoLite2-ASN.mmdb — MaxMind GeoLite2 free database

Without data files, ASN enrichment is skipped but peer_count still works.
"""

from __future__ import annotations

import ipaddress
import json
import threading
import time
from collections import defaultdict
from pathlib import Path
from typing import Optional

from ..transport.schema import FlowEvent

_ROOT = Path(__file__).resolve().parents[3]

# ASNs known to be CDN or cloud providers.
# Source: public ASN lists + manual curation.
# Lookup: https://ipinfo.io/asn or https://bgp.he.net/
_CDN_ASNS: frozenset[int] = frozenset({
    # Cloudflare
    13335, 209242,
    # Akamai
    20940, 16625, 17204, 18717, 23454,
    # Fastly
    54113,
    # Amazon CloudFront / AWS
    16509, 14618,
    # Google (GCP, Google CDN, YouTube)
    15169, 36492, 36385,
    # Microsoft (Azure CDN, Teams, O365)
    8075, 8068, 8069, 8070, 8071, 8072,
    # Facebook / Meta
    32934,
    # Edgio (formerly Limelight)
    22822,
    # Zscaler
    62044,
    # Imperva / Incapsula
    19551,
})

_CLOUD_ASNS: frozenset[int] = frozenset({
    16509,  # Amazon AWS
    14618,  # Amazon AWS (additional)
    15169,  # Google Cloud
    8075,   # Microsoft Azure
    36351,  # Softlayer / IBM Cloud
    63949,  # Linode / Akamai Cloud
    20473,  # Vultr
    62567,  # DigitalOcean
    14061,  # DigitalOcean (additional)
    22612,  # Namecheap
    13238,  # Yandex Cloud
    36236,  # Networkfleet / Verizon
})

# Private/RFC1918 ranges — never enrich, always skip suspicion scoring
_PRIVATE_NETWORKS = [
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("169.254.0.0/16"),
    ipaddress.IPv4Network("100.64.0.0/10"),  # CGNAT
]


def _is_private(ip: str) -> bool:
    try:
        addr = ipaddress.IPv4Address(ip)
        return any(addr in net for net in _PRIVATE_NETWORKS)
    except ValueError:
        return False


class ASNEnricher:
    """
    Enrich FlowEvents with ASN data and destination peer counts.

    Peer count is tracked in memory (Redis optional). Falls back gracefully
    when ASN databases are not present.
    """

    def __init__(
        self,
        pyasn_db: Optional[str] = None,
        geoip_mmdb: Optional[str] = None,
        peer_window_hours: float = 24.0,
        cdn_threshold: int = 50,       # peer count above this → is_known_cdn escalation
    ) -> None:
        self.peer_window_hours = peer_window_hours
        self.cdn_threshold = cdn_threshold

        self._pyasn = None
        self._geoip = None
        self._asn_cache: dict[str, tuple[int, str]] = {}
        self._cache_lock = threading.Lock()

        # peer_count tracking: dst_ip → {src_ip: last_seen_ts}
        self._peer_map: dict[str, dict[str, float]] = defaultdict(dict)
        self._peer_lock = threading.Lock()

        # Load pyasn if available
        db = pyasn_db or str(_ROOT / "data" / "asn" / "pyasn.dat")
        if Path(db).exists():
            try:
                import pyasn  # type: ignore
                self._pyasn = pyasn.pyasn(db)
            except ImportError:
                pass
            except Exception as exc:
                print(json.dumps({"warning": "pyasn_load_failed",
                                  "detail": str(exc)}))

        # Load MaxMind GeoLite2 ASN if available
        mmdb = geoip_mmdb or str(_ROOT / "data" / "geoip" / "GeoLite2-ASN.mmdb")
        if Path(mmdb).exists():
            try:
                import maxminddb  # type: ignore
                self._geoip = maxminddb.open_database(mmdb)
            except ImportError:
                pass
            except Exception as exc:
                print(json.dumps({"warning": "geoip_load_failed",
                                  "detail": str(exc)}))

    def _lookup_asn(self, ip: str) -> tuple[int, str]:
        """Return (asn_number, asn_name). Cached."""
        with self._cache_lock:
            if ip in self._asn_cache:
                return self._asn_cache[ip]

        asn_num, asn_name = 0, ""

        if self._pyasn:
            try:
                result = self._pyasn.lookup(ip)
                if result and result[0]:
                    asn_num = int(result[0])
            except Exception:
                pass

        if self._geoip and not asn_num:
            try:
                record = self._geoip.get(ip)
                if record:
                    asn_num = int(record.get("autonomous_system_number", 0))
                    asn_name = record.get("autonomous_system_organization", "")
            except Exception:
                pass

        with self._cache_lock:
            self._asn_cache[ip] = (asn_num, asn_name)
        return asn_num, asn_name

    def _update_peer_count(self, src_ip: str, dst_ip: str) -> int:
        """Record src→dst contact and return current peer count for dst."""
        now = time.time()
        cutoff = now - self.peer_window_hours * 3600

        with self._peer_lock:
            peers = self._peer_map[dst_ip]
            peers[src_ip] = now

            # Expire old entries (only when the map for this dst grows large)
            if len(peers) > 200:
                self._peer_map[dst_ip] = {
                    ip: ts for ip, ts in peers.items() if ts > cutoff
                }
            return len(self._peer_map[dst_ip])

    def enrich(self, event: FlowEvent) -> FlowEvent:
        """Mutate event in-place with ASN + peer count data. Returns event."""
        dst = event.dst_ip
        src = event.src_ip

        if not dst or _is_private(dst):
            return event

        asn_num, asn_name = self._lookup_asn(dst)
        event.asn = asn_num
        event.asn_name = asn_name
        event.is_known_cdn = asn_num in _CDN_ASNS
        event.is_cloud_provider = asn_num in _CLOUD_ASNS

        if src and not _is_private(src):
            event.peer_count = self._update_peer_count(src, dst)
        elif src:
            event.peer_count = self._update_peer_count(src, dst)

        return event

    def cleanup_peers(self) -> None:
        """Remove stale peer records. Call periodically (e.g., once per hour)."""
        cutoff = time.time() - self.peer_window_hours * 3600
        with self._peer_lock:
            for dst_ip in list(self._peer_map):
                self._peer_map[dst_ip] = {
                    ip: ts for ip, ts in self._peer_map[dst_ip].items()
                    if ts > cutoff
                }
                if not self._peer_map[dst_ip]:
                    del self._peer_map[dst_ip]
