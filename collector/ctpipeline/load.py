"""LOAD — idempotent upserts from staged DataFrames into the warehouse.

Pattern for every table:
  1. COPY the validated DataFrame into a TEMP staging table
  2. INSERT ... SELECT ... ON CONFLICT (<natural key>) DO UPDATE
     -> re-running the same batch never creates duplicates (idempotent)
     -> existing history is merged, not overwritten (LEAST/GREATEST/OR)
  3. RETURNING (xmax = 0) tells us whether each row was inserted or updated
"""
from __future__ import annotations

import pandas as pd

from .db import copy_to_temp
from .transform import CrtshBatch


def _count(rows) -> tuple[int, int]:
    ins = sum(1 for (flag,) in rows if flag)
    return ins, len(rows) - ins


def load_crtsh(conn, batch: CrtshBatch, domain_id: int, run_id: int) -> dict:
    stats = {"inserted": 0, "updated": 0, "new_hostnames": 0, "new_issuers": 0}
    cur = conn.cursor()

    # ---- issuers ---------------------------------------------------------
    copy_to_temp(conn, batch.issuers, "stg_issuers",
                 "crtsh_ca_id int, issuer_dn text, issuer_org text, issuer_cn text, ca_family text")
    cur.execute("""
        INSERT INTO issuers AS t (crtsh_ca_id, issuer_dn, issuer_org, issuer_cn, ca_family)
        SELECT crtsh_ca_id, issuer_dn, issuer_org, issuer_cn, ca_family FROM stg_issuers
        ON CONFLICT (crtsh_ca_id) DO UPDATE
           SET issuer_dn = EXCLUDED.issuer_dn, issuer_org = EXCLUDED.issuer_org,
               issuer_cn = EXCLUDED.issuer_cn, ca_family = EXCLUDED.ca_family,
               last_seen_at = now()
        RETURNING (xmax = 0)""")
    stats["new_issuers"], _ = _count(cur.fetchall())

    # ---- certificates ----------------------------------------------------
    copy_to_temp(conn, batch.certificates, "stg_certs",
                 "cert_id bigint, crtsh_ca_id int, serial_number text, common_name text, "
                 "not_before timestamptz, not_after timestamptz, entry_timestamp timestamptz, "
                 "san_count int, has_wildcard boolean")
    cur.execute("""
        INSERT INTO certificates AS t
              (cert_id, domain_id, issuer_id, serial_number, common_name, not_before,
               not_after, entry_timestamp, san_count, has_wildcard, first_seen_run, last_seen_run)
        SELECT s.cert_id, %(dom)s, i.issuer_id, s.serial_number, s.common_name, s.not_before,
               s.not_after, s.entry_timestamp, s.san_count, s.has_wildcard, %(run)s, %(run)s
        FROM   stg_certs s
        JOIN   issuers i ON i.crtsh_ca_id = s.crtsh_ca_id
        WHERE  NOT EXISTS (SELECT 1 FROM certificates c
                           WHERE c.cert_id = s.cert_id
                             AND (c.issuer_id, c.serial_number) <> (i.issuer_id, s.serial_number))
        ON CONFLICT (issuer_id, serial_number) DO UPDATE
           SET entry_timestamp = LEAST(t.entry_timestamp, EXCLUDED.entry_timestamp),
               san_count       = GREATEST(t.san_count, EXCLUDED.san_count),
               has_wildcard    = t.has_wildcard OR EXCLUDED.has_wildcard,
               common_name     = COALESCE(t.common_name, EXCLUDED.common_name),
               last_seen_run   = EXCLUDED.last_seen_run,
               updated_at      = now()
        RETURNING (xmax = 0)""", {"dom": domain_id, "run": run_id})
    stats["inserted"], stats["updated"] = _count(cur.fetchall())

    # ---- hostnames -------------------------------------------------------
    copy_to_temp(conn, batch.hostnames, "stg_hosts",
                 "hostname text, is_wildcard boolean, label_depth smallint")
    cur.execute("""
        INSERT INTO hostnames AS t (domain_id, hostname, is_wildcard, label_depth)
        SELECT %(dom)s, hostname, is_wildcard, label_depth FROM stg_hosts
        ON CONFLICT (hostname) DO UPDATE SET last_seen_at = now()
        RETURNING (xmax = 0)""", {"dom": domain_id})
    stats["new_hostnames"], _ = _count(cur.fetchall())

    # ---- certificate <-> hostname bridge ---------------------------------
    # resolve through (issuer, serial) so a merged precert/leaf maps to the stored cert_id
    copy_to_temp(conn, batch.cert_hostnames, "stg_bridge", "cert_id bigint, hostname text")
    cur.execute("""
        INSERT INTO certificate_hostnames (cert_id, hostname_id)
        SELECT DISTINCT c.cert_id, h.hostname_id
        FROM   stg_bridge b
        JOIN   stg_certs  s ON s.cert_id = b.cert_id
        JOIN   issuers    i ON i.crtsh_ca_id = s.crtsh_ca_id
        JOIN   certificates c ON c.issuer_id = i.issuer_id AND c.serial_number = s.serial_number
        JOIN   hostnames  h ON h.hostname = b.hostname
        ON CONFLICT DO NOTHING""")

    cur.execute("UPDATE domains SET last_ingested_at = now() WHERE domain_id = %s", (domain_id,))
    cur.close()
    return stats


def load_dns(conn, df: pd.DataFrame, asns: pd.DataFrame) -> dict:
    cur = conn.cursor()
    copy_to_temp(conn, asns, "stg_asns", "asn int, holder text")
    cur.execute("""
        INSERT INTO asns (asn, holder) SELECT DISTINCT ON (asn) asn, holder FROM stg_asns
        ON CONFLICT (asn) DO UPDATE SET holder = EXCLUDED.holder, updated_at = now()""")
    copy_to_temp(conn, df, "stg_dns",
                 "hostname_id int, ip_address text, ip_version smallint, prefix text, "
                 "asn int, ip_country text")
    cur.execute("""
        INSERT INTO dns_records AS t (hostname_id, ip_address, ip_version, prefix, asn, ip_country)
        SELECT hostname_id, ip_address::inet, ip_version, prefix::cidr, asn, ip_country FROM stg_dns
        ON CONFLICT (hostname_id, ip_address) DO UPDATE
           SET prefix = COALESCE(EXCLUDED.prefix, t.prefix),
               asn = COALESCE(EXCLUDED.asn, t.asn),
               ip_country = COALESCE(EXCLUDED.ip_country, t.ip_country),
               last_resolved_at = now()
        RETURNING (xmax = 0)""")
    ins, upd = _count(cur.fetchall())
    cur.close()
    return {"inserted": ins, "updated": upd}


def mark_resolved(conn, hostname_ids: list[int]) -> None:
    if hostname_ids:
        with conn.cursor() as cur:
            cur.execute("UPDATE hostnames SET last_resolved_at = now() WHERE hostname_id = ANY(%s)",
                        (hostname_ids,))


def load_ct_logs(conn, logs: pd.DataFrame) -> None:
    copy_to_temp(conn, logs, "stg_logs",
                 "log_id text, operator text, description text, url text, state text, "
                 "mmd_seconds int, interval_start timestamptz, interval_end timestamptz")
    with conn.cursor() as cur:
        cur.execute("""
            INSERT INTO ct_logs (log_id, operator, description, url, state, mmd_seconds,
                                 interval_start, interval_end)
            SELECT * FROM stg_logs
            ON CONFLICT (log_id) DO UPDATE
               SET state = EXCLUDED.state, url = EXCLUDED.url, updated_at = now()""")


def load_sths(conn, df: pd.DataFrame, run_id: int) -> dict:
    copy_to_temp(conn, df, "stg_sth",
                 "log_id text, tree_size bigint, sth_timestamp timestamptz, root_hash text")
    with conn.cursor() as cur:
        cur.execute("""
            INSERT INTO ct_log_snapshots (log_id, run_id, tree_size, sth_timestamp, root_hash)
            SELECT log_id, %s, tree_size, sth_timestamp, root_hash FROM stg_sth
            ON CONFLICT (log_id, sth_timestamp) DO NOTHING
            RETURNING 1""", (run_id,))
        ins = len(cur.fetchall())
    return {"inserted": ins, "updated": 0}
