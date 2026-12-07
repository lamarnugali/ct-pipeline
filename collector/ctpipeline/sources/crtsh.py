"""EXTRACT — crt.sh Certificate Transparency search.

Primary path : crt.sh JSON API   https://crt.sh/?q=<domain>&output=json[&exclude=expired]
Fallback path: crt.sh public read-only PostgreSQL (guest@crt.sh:5432/certwatch)
               — same data, used when the HTTP API returns 502/504 (frequent
               for domains with thousands of certificates).
Safety net   : if both fail, the pipeline replays the last raw payload stored
               in ct.raw_payloads (see pipeline.run_crtsh) — never synthetic data.

Data generation mechanics: CAs must submit every publicly-trusted TLS
certificate (or its pre-certificate) to >=2 CT logs before browsers trust it.
crt.sh (Sectigo) monitors all known logs and indexes each entry, so new
certificates normally appear within minutes–hours of issuance.
"""
from __future__ import annotations

import logging
import time

import psycopg2
import psycopg2.extras

from ..config import settings
from ..http import FetchError, get_json

log = logging.getLogger(__name__)

# Same query crt.sh itself runs for ?output=json (identity search + CT entry time)
CRTSH_PG_SQL = """
WITH ci AS (
    SELECT min(sub.certificate_id)                         AS id,
           min(sub.issuer_ca_id)                           AS issuer_ca_id,
           array_agg(DISTINCT sub.name_value)              AS name_values,
           x509_commonName(sub.certificate)                AS common_name,
           x509_notBefore(sub.certificate)                 AS not_before,
           x509_notAfter(sub.certificate)                  AS not_after,
           encode(x509_serialNumber(sub.certificate), 'hex') AS serial_number
    FROM (SELECT *
            FROM certificate_and_identities cai
           WHERE plainto_tsquery('certwatch', %(q)s) @@ identities(cai.certificate)
             AND cai.name_value ILIKE ('%%' || %(q)s)
           ORDER BY cai.certificate_id DESC      -- newest first: a capped result keeps recent certs
           LIMIT %(lim)s) sub
    GROUP BY sub.certificate
)
SELECT ci.issuer_ca_id, ca.name AS issuer_name, ci.common_name,
       array_to_string(ci.name_values, chr(10)) AS name_value,
       ci.id, le.entry_timestamp, ci.not_before, ci.not_after, ci.serial_number
FROM ci
LEFT JOIN LATERAL (SELECT min(ctle.entry_timestamp) AS entry_timestamp
                     FROM ct_log_entry ctle WHERE ctle.certificate_id = ci.id) le ON TRUE,
     ca
WHERE ci.issuer_ca_id = ca.id
"""


def _from_api(domain: str):
    """Two identity searches merged by crt.sh id:
    1. q=<domain>&exclude=expired  -> complete set of currently valid certificates
    2. q=<domain>                   -> history (crt.sh may cap large result sets and
                                       return mostly old entries, so 1 guarantees
                                       that active certificates are never missed)
    """
    base = {"q": domain, "output": "json"}
    active, status = get_json(settings.crtsh_base_url, params={**base, "exclude": "expired"},
                              timeout=settings.crtsh_timeout_sec, retries=2, backoff=10)
    if not isinstance(active, list):
        raise FetchError(f"Unexpected crt.sh payload type {type(active).__name__}", status)
    try:
        time.sleep(settings.crtsh_delay_sec)
        history, _ = get_json(settings.crtsh_base_url, params=base,
                              timeout=settings.crtsh_timeout_sec, retries=2, backoff=10)
        if not isinstance(history, list):
            history = []
    except FetchError as exc:
        log.warning("crt.sh history query failed for %s (%s) – keeping active set only",
                    domain, exc)
        history = []
    merged = {r.get("id"): r for r in history}
    merged.update({r.get("id"): r for r in active})
    return list(merged.values()), status, "crtsh-api"


def _from_postgres(domain: str):
    conn = psycopg2.connect(host="crt.sh", port=5432, dbname="certwatch", user="guest",
                            connect_timeout=30, application_name="ct-pipeline")
    conn.set_session(readonly=True, autocommit=True)
    try:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute("SET statement_timeout = %s", (f"{settings.crtsh_pg_timeout_sec}s",))
            cur.execute(CRTSH_PG_SQL, {"q": domain, "lim": settings.crtsh_max_rows_per_domain})
            rows = [dict(r) for r in cur.fetchall()]
    finally:
        conn.close()
    # make it identical to the JSON API format (ISO strings)
    for r in rows:
        for k in ("entry_timestamp", "not_before", "not_after"):
            if r.get(k) is not None:
                r[k] = r[k].isoformat()
    return rows, 200, "crtsh-postgres"


# Circuit breaker: after the JSON API fails, skip it for a cool-down period and
# go straight to the Postgres mirror (avoids ~4 min of retries per domain).
API_COOLDOWN_SEC = 30 * 60
_api_down_until = 0.0


def fetch_certificates(domain: str):
    """Return (records:list[dict], http_status, origin)."""
    global _api_down_until
    errors = []
    if time.time() >= _api_down_until:
        try:
            return _from_api(domain)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"api: {exc}")
            _api_down_until = time.time() + API_COOLDOWN_SEC
            log.warning("crt.sh API failed for %s (%s) – circuit open for %d min",
                        domain, exc, API_COOLDOWN_SEC // 60)
    else:
        errors.append("api: circuit open")

    if settings.crtsh_use_pg_fallback:
        try:
            return _from_postgres(domain)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"postgres: {exc}")
            log.warning("crt.sh Postgres fallback failed for %s: %s", domain, exc)

    raise FetchError(" | ".join(errors))
