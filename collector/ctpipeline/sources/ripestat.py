"""EXTRACT — RIPEstat Data API (https://stat.ripe.net/docs/data_api).

Used to enrich sub-domains discovered in CT logs with network context:
  * dns-chain        hostname -> CNAME chain -> IPv4/IPv6 addresses
  * prefix-overview  IP       -> announced prefix + origin ASN + holder (hosting provider)
  * maxmind-geo-lite IP       -> country

Fair use: RIPEstat asks clients to send a `sourceapp` identifier and to keep
traffic moderate; we cap hostnames per run and sleep between calls, and cache
ASN lookups per run.
"""
from __future__ import annotations

import ipaddress
import logging

from ..config import settings
from ..http import get_json

log = logging.getLogger(__name__)


def _call(endpoint: str, resource: str):
    url = f"{settings.ripestat_base_url}{endpoint}/data.json"
    data, status = get_json(url, params={"resource": resource,
                                         "sourceapp": settings.ripestat_sourceapp},
                            timeout=30, retries=2, backoff=3)
    return data, status


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def resolve_hostname(hostname: str):
    """Return (ips:list[str], raw_payload). Flattens the nested forward_nodes dict."""
    payload, _ = _call("dns-chain", hostname)
    nodes = (payload or {}).get("data", {}).get("forward_nodes", {}) or {}
    ips = sorted({v for values in nodes.values() for v in (values or []) if _is_ip(v)})
    return ips, payload


def prefix_overview(ip: str):
    """Return (prefix, [ {asn, holder} ], raw_payload)."""
    payload, _ = _call("prefix-overview", ip)
    data = (payload or {}).get("data", {}) or {}
    return data.get("resource"), data.get("asns") or [], payload


def ip_country(ip: str):
    payload, _ = _call("maxmind-geo-lite", ip)
    try:
        locs = payload["data"]["located_resources"][0]["locations"]
        return (locs[0].get("country") or None), payload
    except (KeyError, IndexError, TypeError):
        return None, payload
