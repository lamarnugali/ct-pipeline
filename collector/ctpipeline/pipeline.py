"""Orchestrates Extract -> Validate/Transform -> Load for each source.

Each job:
  * opens an ingestion_runs row (status=running) so the dashboard shows it live
  * stores the raw payload (bronze) before any transformation (provenance)
  * validates + transforms, quarantining bad rows into data_quality_issues
  * upserts idempotently, then refreshes the historical daily snapshot
"""
from __future__ import annotations

import ipaddress
import logging
import time

import pandas as pd

from . import db, load, transform
from .config import settings
from .sources import crtsh, google_ct, ripestat
from .validation import DnsRecordSchema, validate_and_split

log = logging.getLogger(__name__)


def _log_dq_events(conn, run_id, source, events, domain=None):
    for ev in events:
        name = f"{ev.check} [{domain}]" if domain else ev.check
        db.log_dq(conn, run_id, source, name, ev.severity, ev.rows, ev.sample or None)


def _last_raw_payload(conn, domain: str):
    with conn.cursor() as cur:
        cur.execute("""SELECT payload FROM raw_payloads
                       WHERE source = 'crtsh' AND request_key LIKE %s AND payload IS NOT NULL
                         AND request_key NOT LIKE '%%replay%%'
                       ORDER BY fetched_at DESC LIMIT 1""", (domain + " (%",))
        row = cur.fetchone()
    return row[0] if row else None


def _post_run_kpis(conn) -> None:
    """Analytics refreshed automatically after every ingestion (printed to logs)."""
    k = db.fetch_df(conn, """
        SELECT count(*) AS certs,
               count(*) FILTER (WHERE status <> 'Expired') AS active,
               count(*) FILTER (WHERE status = 'Expiring ≤30d') AS expiring_30d,
               (SELECT count(*) FROM hostnames) AS hostnames,
               (SELECT count(DISTINCT ca_family) FROM issuers) AS ca_families
        FROM v_certificates""").iloc[0]
    log.info("KPIs → certificates=%s active=%s expiring≤30d=%s hostnames=%s CA families=%s",
             k.certs, k.active, k.expiring_30d, k.hostnames, k.ca_families)


# ---------------------------------------------------------------------------
# crt.sh
# ---------------------------------------------------------------------------
def run_crtsh(domains: list[str] | None = None) -> dict:
    totals = {"fetched": 0, "valid": 0, "rejected": 0, "inserted": 0, "updated": 0}
    failures, replays = [], 0
    with db.connect() as conn:
        run_id = db.start_run(conn, "crtsh")
        doms = db.fetch_df(conn, "SELECT domain_id, domain_name FROM domains WHERE is_active "
                                 "ORDER BY last_ingested_at NULLS FIRST, domain_id")
        if domains:
            doms = doms[doms["domain_name"].isin(domains)]
        log.info("[run %s] crt.sh: %d domains", run_id, len(doms))

        for i, row in enumerate(doms.itertuples(index=False)):
            if i:
                time.sleep(settings.crtsh_delay_sec)          # fair use between requests
            t0 = time.time()
            try:
                try:
                    records, status, origin = crtsh.fetch_certificates(row.domain_name)
                    db.save_raw(conn, run_id, "crtsh", f"{row.domain_name} ({origin})",
                                records, status, len(records))
                except Exception as fetch_exc:  # noqa: BLE001
                    replay = _last_raw_payload(conn, row.domain_name) \
                        if settings.crtsh_replay_on_failure else None
                    if replay is None:
                        raise
                    records, status, origin = replay, None, "replay-last-raw"
                    replays += 1
                    db.log_dq(conn, run_id, "crtsh", f"source_unavailable_replayed [{row.domain_name}]",
                              "warning", 1, [{"error": str(fetch_exc)[:300]}])
                batch = transform.transform_crtsh(records, row.domain_name)
                _log_dq_events(conn, run_id, "crtsh", batch.dq, row.domain_name)
                stats = load.load_crtsh(conn, batch, row.domain_id, run_id)
                conn.commit()                                  # one transaction per domain
                totals["fetched"] += batch.fetched
                totals["valid"] += len(batch.certificates)
                totals["rejected"] += batch.rejected
                totals["inserted"] += stats["inserted"]
                totals["updated"] += stats["updated"]
                log.info("  %-22s %5d fetched (%s) → %4d new certs, %4d re-seen, "
                         "%3d new sub-domains, %d rejected  [%.1fs]",
                         row.domain_name, batch.fetched, origin, stats["inserted"],
                         stats["updated"], stats["new_hostnames"], batch.rejected,
                         time.time() - t0)
            except Exception as exc:  # noqa: BLE001 — one domain must not kill the run
                conn.rollback()
                failures.append(f"{row.domain_name}: {exc}")
                db.log_dq(conn, run_id, "crtsh", f"fetch_failed [{row.domain_name}]",
                          "error", 1, [{"error": str(exc)[:500]}])
                conn.commit()
                log.error("  %-22s FAILED: %s", row.domain_name, exc)

        with conn.cursor() as cur:
            cur.execute("SELECT refresh_domain_daily_stats()")
            cur.execute("SELECT purge_raw_payloads(%s::interval)",
                        (f"{settings.raw_retention_days} days",))
        if not failures:
            status = "partial" if replays else "success"
        else:
            status = "partial" if len(failures) < len(doms) else "failed"
        db.finish_run(conn, run_id, status, totals, "\n".join(failures) or None)
        _post_run_kpis(conn)
    log.info("[run %s] crt.sh %s: %s", run_id, status, totals)
    return totals


# ---------------------------------------------------------------------------
# RIPEstat
# ---------------------------------------------------------------------------
def run_ripestat() -> dict:
    totals = {"fetched": 0, "valid": 0, "rejected": 0, "inserted": 0, "updated": 0}
    with db.connect() as conn:
        run_id = db.start_run(conn, "ripestat")
        # active, non-wildcard hostnames not resolved in the last N hours (oldest first)
        hosts = db.fetch_df(conn, """
            SELECT h.hostname_id, h.hostname
            FROM   hostnames h
            WHERE  NOT h.is_wildcard
              AND  (h.last_resolved_at IS NULL
                    OR h.last_resolved_at < now() - make_interval(hours => %s))
              AND  EXISTS (SELECT 1 FROM certificate_hostnames ch
                           JOIN certificates c USING (cert_id)
                           WHERE ch.hostname_id = h.hostname_id AND c.not_after > now())
            ORDER  BY h.last_resolved_at NULLS FIRST, h.hostname_id
            LIMIT  %s""", (settings.ripestat_refresh_hours, settings.ripestat_max_hosts_per_run))
        log.info("[run %s] RIPEstat: resolving %d hostnames", run_id, len(hosts))

        rows, asn_rows, prefix_cache, unresolved = [], [], {}, []
        for h in hosts.itertuples(index=False):
            try:
                ips, payload = ripestat.resolve_hostname(h.hostname)
                db.save_raw(conn, run_id, "ripestat", f"dns-chain:{h.hostname}", payload, 200,
                            len(ips))
                totals["fetched"] += 1
                if not ips:
                    unresolved.append(h.hostname)
                for ip in ips:
                    if ip not in prefix_cache:
                        prefix, asns, p_payload = ripestat.prefix_overview(ip)
                        country, _ = ripestat.ip_country(ip)
                        db.save_raw(conn, run_id, "ripestat", f"prefix-overview:{ip}",
                                    p_payload, 200, len(asns))
                        asn = asns[0]["asn"] if asns else None
                        if asns:
                            asn_rows.append({"asn": asn, "holder": asns[0].get("holder")})
                        prefix_cache[ip] = (prefix, asn, country)
                        time.sleep(settings.ripestat_delay_sec)
                    prefix, asn, country = prefix_cache[ip]
                    rows.append({"hostname_id": h.hostname_id, "ip_address": ip,
                                 "ip_version": ipaddress.ip_address(ip).version,
                                 "prefix": prefix, "asn": asn,
                                 "ip_country": (country or None)})
            except Exception as exc:  # noqa: BLE001
                db.log_dq(conn, run_id, "ripestat", "lookup_failed", "warning", 1,
                          [{"hostname": h.hostname, "error": str(exc)[:300]}])
            time.sleep(settings.ripestat_delay_sec)

        if unresolved:
            db.log_dq(conn, run_id, "ripestat", "hostname_no_dns_record (stale sub-domain)",
                      "info", len(unresolved), unresolved[:5])

        df = pd.DataFrame(rows, columns=["hostname_id", "ip_address", "ip_version", "prefix",
                                         "asn", "ip_country"]).drop_duplicates(
            ["hostname_id", "ip_address"])
        for c in ("hostname_id", "ip_version", "asn"):
            df[c] = df[c].astype("Int64")
        df["prefix"] = df["prefix"].astype(object)
        df["ip_country"] = df["ip_country"].astype(object)
        valid, failed = validate_and_split(df, DnsRecordSchema)
        if not failed.empty:
            db.log_dq(conn, run_id, "ripestat", "pandera:dns_records", "error",
                      failed["index"].nunique(), failed.head(3).astype(str).to_dict("records"))
        asn_df = pd.DataFrame(asn_rows, columns=["asn", "holder"]).dropna(subset=["asn"])
        asn_df["asn"] = asn_df["asn"].astype("Int64")
        stats = load.load_dns(conn, valid, asn_df.drop_duplicates("asn"))
        load.mark_resolved(conn, hosts["hostname_id"].astype(int).tolist())
        totals.update(valid=len(valid), rejected=len(df) - len(valid), **stats)
        db.finish_run(conn, run_id, "success", totals)
    log.info("[run %s] RIPEstat done: %s", run_id, totals)
    return totals


# ---------------------------------------------------------------------------
# Google Certificate Transparency
# ---------------------------------------------------------------------------
def run_google_ct() -> dict:
    totals = {"fetched": 0, "valid": 0, "rejected": 0, "inserted": 0, "updated": 0}
    with db.connect() as conn:
        run_id = db.start_run(conn, "google_ct")
        try:
            payload, status = google_ct.fetch_log_list()
            logs = transform.flatten_log_list(payload, settings.ct_operators)
            db.save_raw(conn, run_id, "google_ct", "log_list.json",
                        {"version": payload.get("version"),
                         "log_list_timestamp": payload.get("log_list_timestamp"),
                         "operators": [o.get("name") for o in payload.get("operators", [])]},
                        status, len(logs))
            load.load_ct_logs(conn, logs)
            usable = logs[logs["state"].isin(["usable", "qualified"])]
            sths = []
            for lg in usable.itertuples(index=False):
                try:
                    sth, _ = google_ct.fetch_sth(lg.url)
                    sths.append({"log_id": lg.log_id, **sth})
                except Exception as exc:  # noqa: BLE001
                    db.log_dq(conn, run_id, "google_ct", "get_sth_failed", "warning", 1,
                              [{"log": lg.description, "error": str(exc)[:300]}])
            totals["fetched"] = len(sths)
            valid, failed = transform.transform_sths(sths)
            if not failed.empty:
                db.log_dq(conn, run_id, "google_ct", "pandera:sth", "error",
                          failed["index"].nunique(), failed.head(3).astype(str).to_dict("records"))
            stats = load.load_sths(conn, valid, run_id)
            totals.update(valid=len(valid), rejected=len(sths) - len(valid), **stats)
            db.finish_run(conn, run_id, "success", totals)
        except Exception as exc:  # noqa: BLE001
            conn.rollback()
            db.finish_run(conn, run_id, "failed", totals, str(exc))
            log.exception("Google CT run failed")
    log.info("[run %s] Google CT done: %s", run_id, totals)
    return totals
