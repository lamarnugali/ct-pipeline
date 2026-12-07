"""SYNTHETIC test data shaped exactly like crt.sh / RIPEstat / Google CT responses.

Used ONLY by the automated tests (no network needed). It deliberately injects the
real-world defects we observed in crt.sh so every cleaning rule is exercised:
precert/leaf duplicates, e-mail identities, out-of-scope SANs, upper-case and
trailing-dot names, wildcards, missing CN, missing entry_timestamp, invalid
dates, malformed serials and not_after < not_before.
"""
from __future__ import annotations

import random
import zlib
from datetime import datetime, timedelta, timezone

ISSUERS = [
    (183267, "C=US, O=Let's Encrypt, CN=R3", 90),
    (295810, "C=US, O=Let's Encrypt, CN=R11", 90),
    (185756, 'C=US, O="DigiCert, Inc.", CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1', 397),
    (1191, "C=GB, ST=Greater Manchester, L=Salford, O=Sectigo Limited, "
           "CN=Sectigo RSA Domain Validation Secure Server CA", 365),
    (157939, "C=BE, O=GlobalSign nv-sa, CN=GlobalSign GCC R3 DV TLS CA 2020", 397),
    (12922, "C=US, O=Google Trust Services LLC, CN=GTS CA 1D4", 90),
]
SUBS = ["www", "mail", "portal", "lms", "vpn", "api", "sso", "library", "eservices", "jobs",
        "admission", "cdn", "dev", "staging", "m", "careers", "news", "remote", "owa", "autodiscover"]


def crtsh_records(domain: str, n: int = 120, seed: int = 1, start_id: int = 1_000_000):
    rnd = random.Random(seed + zlib.crc32(domain.encode()) % 1000)
    now = datetime(2026, 11, 25, tzinfo=timezone.utc)
    recs, cid = [], start_id + (zlib.crc32(domain.encode()) % 10_000) * 1000
    for k in range(n):
        ca_id, ca_name, life = rnd.choice(ISSUERS)
        nb = now - timedelta(days=rnd.randint(0, 3 * 365), hours=rnd.randint(0, 23))
        na = nb + timedelta(days=life)
        subs = rnd.sample(SUBS, rnd.randint(1, 4))
        names = [f"{s}.{domain}" for s in subs]
        if rnd.random() < 0.15:
            names.append(f"*.{domain}")
        if rnd.random() < 0.3:
            names.append(domain)
        serial = f"{rnd.getrandbits(128):032x}"
        cn = names[0]
        base = {"issuer_ca_id": ca_id, "issuer_name": ca_name, "common_name": cn,
                "name_value": "\n".join(names), "serial_number": serial,
                "not_before": nb.strftime("%Y-%m-%dT%H:%M:%S"),
                "not_after": na.strftime("%Y-%m-%dT%H:%M:%S"),
                "entry_timestamp": (nb + timedelta(minutes=rnd.randint(1, 600)))
                .strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3],
                "result_count": len(names)}
        cid += rnd.randint(1, 50)
        recs.append({**base, "id": cid})
        if rnd.random() < 0.6:                                  # leaf after precert
            cid += 1
            recs.append({**base, "id": cid,
                         "entry_timestamp": base["entry_timestamp"].split(".")[0]})
    # ---- injected defects -------------------------------------------------
    d = recs
    d[0]["name_value"] += f"\nWWW.{domain.upper()}.\nhostmaster@{domain}"   # case, dot, email
    d[1]["name_value"] += "\nwww.partner-example.com"                      # out of scope SAN
    d[2]["common_name"] = None                                              # missing CN
    d[3]["entry_timestamp"] = None                                          # never logged ts
    d[4]["not_before"] = "not-a-date"                                       # bad date -> reject
    d[5]["serial_number"] = "ZZ-NOT-HEX"                                    # bad serial -> reject
    d[6]["not_after"], d[6]["not_before"] = d[6]["not_before"], d[6]["not_after"]  # reversed
    d.append(dict(d[7]))                                                    # exact duplicate
    d[8]["name_value"] += f"\nbad_host..{domain}"                           # invalid hostname
    return d


def ripestat_dns(hostname: str):
    rnd = random.Random(hostname)
    if rnd.random() < 0.15:
        return [], {"data": {"forward_nodes": {}}}
    ip = f"185.{rnd.randint(1, 250)}.{rnd.randint(1, 250)}.{rnd.randint(1, 250)}"
    return [ip], {"data": {"forward_nodes": {hostname: [ip]}}}


PROVIDERS = [(16509, "AMAZON-02"), (13335, "CLOUDFLARENET"), (8075, "MICROSOFT-CORP-MSN-AS-BLOCK"),
             (25019, "SAUDINETSTC-AS"), (5384, "EMIRATES-INTERNET"), (8781, "QA-ISP"),
             (20940, "Akamai International B.V.")]


def ripestat_prefix(ip: str):
    rnd = random.Random(ip)
    asn, holder = rnd.choice(PROVIDERS)
    prefix = ".".join(ip.split(".")[:3]) + ".0/24"
    return prefix, [{"asn": asn, "holder": holder}], {"data": {"resource": prefix}}


def log_list():
    return {"version": "synthetic", "operators": [
        {"name": "Google", "logs": [
            {"description": "Google 'Argon2026h2' log", "log_id": "A" * 44,
             "url": "https://ct.googleapis.com/logs/us1/argon2026h2/", "mmd": 86400,
             "state": {"usable": {"timestamp": "2025-01-01T00:00:00Z"}},
             "temporal_interval": {"start_inclusive": "2026-07-01T00:00:00Z",
                                   "end_exclusive": "2027-01-01T00:00:00Z"}},
            {"description": "Google 'Xenon2026h2' log", "log_id": "B" * 44,
             "url": "https://ct.googleapis.com/logs/eu1/xenon2026h2/", "mmd": 86400,
             "state": {"usable": {"timestamp": "2025-01-01T00:00:00Z"}}}]},
        {"name": "Cloudflare", "logs": [
            {"description": "Cloudflare 'Nimbus2026'", "log_id": "C" * 44,
             "url": "https://ct.cloudflare.com/logs/nimbus2026/", "mmd": 86400,
             "state": {"retired": {"timestamp": "2026-01-01T00:00:00Z"}}}]},
        {"name": "Some Other Operator", "logs": []}]}


_sth_state = {}


def sth(url: str):
    base = _sth_state.get(url, 1_200_000_000 + zlib.crc32(url.encode()) % 50_000_000)
    _sth_state[url] = base + random.randint(150_000, 260_000)
    ts = int(datetime.now(timezone.utc).timestamp() * 1000)
    return {"tree_size": _sth_state[url], "timestamp": ts,
            "sha256_root_hash": "x" * 44, "tree_head_signature": "sig"}
