-- =====================================================================
-- 03_views_functions.sql — serving views + historical-state functions
-- =====================================================================
SET search_path TO ct, public;

-- ---------------------------------------------------------------------
-- Analytical view: one enriched row per certificate
-- ---------------------------------------------------------------------
CREATE OR REPLACE VIEW v_certificates AS
SELECT  c.cert_id,
        d.domain_id, d.domain_name, d.organization, d.country_code,
        d.country_name, d.sector,
        i.issuer_id, i.ca_family, i.issuer_org, i.issuer_cn,
        c.common_name, c.serial_number,
        c.not_before, c.not_after, c.entry_timestamp,
        c.validity_days,
        CASE
            WHEN c.validity_days <= 100 THEN '≤ 90 days'
            WHEN c.validity_days <= 200 THEN '91–200 days'
            WHEN c.validity_days <= 400 THEN '201–398 days (1 year)'
            ELSE '> 398 days'
        END                                            AS validity_bucket,
        c.san_count, c.has_wildcard,
        CASE WHEN c.not_after < now()                       THEN 'Expired'
             WHEN c.not_after < now() + INTERVAL '30 days'  THEN 'Expiring ≤30d'
             ELSE 'Active' END                          AS status,
        (c.not_after::date - CURRENT_DATE)              AS days_to_expiry,
        EXTRACT(EPOCH FROM (c.entry_timestamp - c.not_before)) / 3600.0
                                                        AS log_delay_hours
FROM    certificates c
JOIN    domains d ON d.domain_id = c.domain_id
JOIN    issuers i ON i.issuer_id = c.issuer_id;

-- ---------------------------------------------------------------------
-- Hostname view with hosting (ASN) enrichment
-- ---------------------------------------------------------------------
CREATE OR REPLACE VIEW v_hostnames AS
SELECT  h.hostname_id, h.hostname, h.is_wildcard, h.label_depth,
        h.first_seen_at, h.last_seen_at, h.last_resolved_at,
        d.domain_id, d.domain_name, d.country_code, d.sector,
        (SELECT count(*) FROM certificate_hostnames ch WHERE ch.hostname_id = h.hostname_id)
                                                        AS cert_count,
        r.ip_address, r.ip_version, r.prefix, r.ip_country,
        a.asn, COALESCE(a.holder, 'Unresolved')         AS hosting_provider
FROM    hostnames h
JOIN    domains d ON d.domain_id = h.domain_id
LEFT JOIN dns_records r ON r.hostname_id = h.hostname_id
LEFT JOIN asns a        ON a.asn = r.asn;

-- ---------------------------------------------------------------------
-- CT-log growth view: certificates appended between two STH snapshots
-- ---------------------------------------------------------------------
CREATE OR REPLACE VIEW v_ct_log_growth AS
SELECT  s.log_id, l.operator, l.description,
        s.sth_timestamp, s.tree_size,
        s.tree_size - LAG(s.tree_size) OVER w                   AS entries_added,
        EXTRACT(EPOCH FROM (s.sth_timestamp - LAG(s.sth_timestamp) OVER w)) / 3600.0
                                                                AS hours_between,
        (s.tree_size - LAG(s.tree_size) OVER w)
          / NULLIF(EXTRACT(EPOCH FROM (s.sth_timestamp - LAG(s.sth_timestamp) OVER w)), 0)
                                                                AS entries_per_second
FROM    ct_log_snapshots s
JOIN    ct_logs l ON l.log_id = s.log_id
WINDOW  w AS (PARTITION BY s.log_id ORDER BY s.sth_timestamp);

-- ---------------------------------------------------------------------
-- Historical state: rolling daily snapshot (idempotent upsert)
-- Re-running on the same day overwrites today's row only;
-- previous days are preserved => trend of the estate over time.
-- ---------------------------------------------------------------------
CREATE OR REPLACE FUNCTION refresh_domain_daily_stats(p_date DATE DEFAULT CURRENT_DATE)
RETURNS INTEGER LANGUAGE plpgsql AS $$
DECLARE n INTEGER;
BEGIN
    INSERT INTO domain_daily_stats AS t (
        domain_id, stat_date, total_certs, active_certs, expired_certs,
        new_certs_last_7d, expiring_next_30d, distinct_hostnames,
        wildcard_certs, distinct_issuers, top_ca_family, avg_validity_days, updated_at)
    SELECT  d.domain_id,
            p_date,
            count(c.cert_id),
            count(c.cert_id) FILTER (WHERE c.not_after >= now()),
            count(c.cert_id) FILTER (WHERE c.not_after <  now()),
            count(c.cert_id) FILTER (WHERE c.not_before >= now() - INTERVAL '7 days'),
            count(c.cert_id) FILTER (WHERE c.not_after BETWEEN now() AND now() + INTERVAL '30 days'),
            (SELECT count(*) FROM hostnames h WHERE h.domain_id = d.domain_id),
            count(c.cert_id) FILTER (WHERE c.has_wildcard),
            count(DISTINCT c.issuer_id),
            (SELECT i.ca_family FROM certificates c2 JOIN issuers i USING (issuer_id)
              WHERE c2.domain_id = d.domain_id
              GROUP BY i.ca_family ORDER BY count(*) DESC, i.ca_family LIMIT 1),
            round(avg(c.validity_days)::numeric, 1),
            now()
    FROM    domains d
    LEFT JOIN certificates c ON c.domain_id = d.domain_id
    WHERE   d.is_active
    GROUP BY d.domain_id
    ON CONFLICT (domain_id, stat_date) DO UPDATE SET
        total_certs        = EXCLUDED.total_certs,
        active_certs       = EXCLUDED.active_certs,
        expired_certs      = EXCLUDED.expired_certs,
        new_certs_last_7d  = EXCLUDED.new_certs_last_7d,
        expiring_next_30d  = EXCLUDED.expiring_next_30d,
        distinct_hostnames = EXCLUDED.distinct_hostnames,
        wildcard_certs     = EXCLUDED.wildcard_certs,
        distinct_issuers   = EXCLUDED.distinct_issuers,
        top_ca_family      = EXCLUDED.top_ca_family,
        avg_validity_days  = EXCLUDED.avg_validity_days,
        updated_at         = now();
    GET DIAGNOSTICS n = ROW_COUNT;
    RETURN n;
END $$;

-- Rolling retention of the bronze layer (raw JSON) – keeps DB small
CREATE OR REPLACE FUNCTION purge_raw_payloads(p_keep INTERVAL DEFAULT INTERVAL '7 days')
RETURNS INTEGER LANGUAGE plpgsql AS $$
DECLARE n INTEGER;
BEGIN
    DELETE FROM raw_payloads WHERE fetched_at < now() - p_keep;
    GET DIAGNOSTICS n = ROW_COUNT;
    RETURN n;
END $$;

-- Read-only role used by Grafana (least privilege)
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'grafana_reader') THEN
        CREATE ROLE grafana_reader LOGIN PASSWORD 'grafana_reader';
    END IF;
END $$;
GRANT USAGE ON SCHEMA ct TO grafana_reader;
GRANT SELECT ON ALL TABLES IN SCHEMA ct TO grafana_reader;
ALTER DEFAULT PRIVILEGES IN SCHEMA ct GRANT SELECT ON TABLES TO grafana_reader;
