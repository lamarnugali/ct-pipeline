-- =====================================================================
-- SSL/TLS Certificate Transparency Data Pipeline
-- 01_schema.sql  —  Relational schema (PostgreSQL 16)
-- =====================================================================
-- Layers:
--   * Control   : ingestion_runs, data_quality_issues
--   * Raw/Bronze: raw_payloads (untouched JSON from every API call)
--   * Core/Silver: domains, issuers, certificates, hostnames,
--                 certificate_hostnames, asns, dns_records,
--                 ct_logs, ct_log_snapshots
--   * Mart/Gold : domain_daily_stats (rolling historical state)
-- =====================================================================

CREATE SCHEMA IF NOT EXISTS ct;
SET search_path TO ct, public;

-- ---------------------------------------------------------------------
-- Control tables
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS ingestion_runs (
    run_id            BIGSERIAL PRIMARY KEY,
    source            TEXT        NOT NULL CHECK (source IN ('crtsh','ripestat','google_ct')),
    started_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at       TIMESTAMPTZ,
    status            TEXT        NOT NULL DEFAULT 'running'
                      CHECK (status IN ('running','success','partial','failed')),
    records_fetched   INTEGER     NOT NULL DEFAULT 0,
    records_valid     INTEGER     NOT NULL DEFAULT 0,
    records_rejected  INTEGER     NOT NULL DEFAULT 0,
    records_inserted  INTEGER     NOT NULL DEFAULT 0,
    records_updated   INTEGER     NOT NULL DEFAULT 0,
    error_message     TEXT
);

-- ---------------------------------------------------------------------
-- Reference: monitored domains
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS domains (
    domain_id      SERIAL PRIMARY KEY,
    domain_name    TEXT    NOT NULL UNIQUE,
    organization   TEXT    NOT NULL,
    country_code   CHAR(2) NOT NULL,
    country_name   TEXT    NOT NULL,
    sector         TEXT    NOT NULL,
    is_active      BOOLEAN NOT NULL DEFAULT TRUE,
    added_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_ingested_at TIMESTAMPTZ
);

-- ---------------------------------------------------------------------
-- Certificate Authorities (issuers)
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS issuers (
    issuer_id     SERIAL PRIMARY KEY,
    crtsh_ca_id   INTEGER NOT NULL UNIQUE,      -- natural key from crt.sh
    issuer_dn     TEXT    NOT NULL,             -- full Distinguished Name
    issuer_org    TEXT,                          -- O=
    issuer_cn     TEXT,                          -- CN=
    ca_family     TEXT    NOT NULL,             -- normalised brand (Let's Encrypt, DigiCert, ...)
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ---------------------------------------------------------------------
-- Certificates (one row per unique certificate; precert/leaf merged)
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS certificates (
    cert_id          BIGINT PRIMARY KEY,         -- crt.sh certificate id
    domain_id        INTEGER NOT NULL REFERENCES domains(domain_id),
    issuer_id        INTEGER NOT NULL REFERENCES issuers(issuer_id),
    serial_number    TEXT    NOT NULL,
    common_name      TEXT,
    not_before       TIMESTAMPTZ NOT NULL,
    not_after        TIMESTAMPTZ NOT NULL,
    entry_timestamp  TIMESTAMPTZ,               -- first time seen in a CT log
    validity_days    INTEGER GENERATED ALWAYS AS
                     ((EXTRACT(EPOCH FROM (not_after - not_before)) / 86400)::INTEGER) STORED,
    san_count        INTEGER NOT NULL DEFAULT 0,
    has_wildcard     BOOLEAN NOT NULL DEFAULT FALSE,
    first_seen_run   BIGINT  REFERENCES ingestion_runs(run_id),
    last_seen_run    BIGINT  REFERENCES ingestion_runs(run_id),
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT uq_cert_issuer_serial UNIQUE (issuer_id, serial_number),
    CONSTRAINT ck_cert_dates CHECK (not_after > not_before)
);
CREATE INDEX IF NOT EXISTS ix_cert_domain     ON certificates(domain_id);
CREATE INDEX IF NOT EXISTS ix_cert_issuer     ON certificates(issuer_id);
CREATE INDEX IF NOT EXISTS ix_cert_not_before ON certificates(not_before);
CREATE INDEX IF NOT EXISTS ix_cert_not_after  ON certificates(not_after);

-- ---------------------------------------------------------------------
-- Hostnames (sub-domains discovered from certificate SANs)
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS hostnames (
    hostname_id    SERIAL PRIMARY KEY,
    domain_id      INTEGER NOT NULL REFERENCES domains(domain_id),
    hostname       TEXT    NOT NULL UNIQUE,
    is_wildcard    BOOLEAN NOT NULL DEFAULT FALSE,
    label_depth    SMALLINT NOT NULL,           -- labels left of the registered domain
    first_seen_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_resolved_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS ix_host_domain ON hostnames(domain_id);

-- Bridge table: many-to-many certificate <-> hostname
CREATE TABLE IF NOT EXISTS certificate_hostnames (
    cert_id      BIGINT  NOT NULL REFERENCES certificates(cert_id) ON DELETE CASCADE,
    hostname_id  INTEGER NOT NULL REFERENCES hostnames(hostname_id) ON DELETE CASCADE,
    PRIMARY KEY (cert_id, hostname_id)
);
CREATE INDEX IF NOT EXISTS ix_ch_host ON certificate_hostnames(hostname_id);

-- ---------------------------------------------------------------------
-- Network enrichment from RIPEstat
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS asns (
    asn           INTEGER PRIMARY KEY,
    holder        TEXT,
    country_code  CHAR(2),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS dns_records (
    dns_id            BIGSERIAL PRIMARY KEY,
    hostname_id       INTEGER NOT NULL REFERENCES hostnames(hostname_id) ON DELETE CASCADE,
    ip_address        INET    NOT NULL,
    ip_version        SMALLINT NOT NULL CHECK (ip_version IN (4,6)),
    prefix            CIDR,
    asn               INTEGER REFERENCES asns(asn),
    ip_country        CHAR(2),
    first_resolved_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_resolved_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT uq_dns_host_ip UNIQUE (hostname_id, ip_address)
);

-- ---------------------------------------------------------------------
-- Google Certificate Transparency log metadata + Signed Tree Heads
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS ct_logs (
    log_id        TEXT PRIMARY KEY,              -- base64 log id from log_list.json
    operator      TEXT NOT NULL,
    description   TEXT NOT NULL,
    url           TEXT NOT NULL,
    state         TEXT,
    mmd_seconds   INTEGER,
    interval_start TIMESTAMPTZ,
    interval_end   TIMESTAMPTZ,
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS ct_log_snapshots (
    snapshot_id    BIGSERIAL PRIMARY KEY,
    log_id         TEXT   NOT NULL REFERENCES ct_logs(log_id),
    run_id         BIGINT REFERENCES ingestion_runs(run_id),
    tree_size      BIGINT NOT NULL CHECK (tree_size >= 0),
    sth_timestamp  TIMESTAMPTZ NOT NULL,
    root_hash      TEXT,
    fetched_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT uq_sth UNIQUE (log_id, sth_timestamp)
);

-- ---------------------------------------------------------------------
-- Bronze layer: raw API payloads (kept 7 days, rolling)
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS raw_payloads (
    raw_id        BIGSERIAL PRIMARY KEY,
    run_id        BIGINT NOT NULL REFERENCES ingestion_runs(run_id) ON DELETE CASCADE,
    source        TEXT   NOT NULL,
    request_key   TEXT   NOT NULL,              -- e.g. domain or IP queried
    http_status   INTEGER,
    record_count  INTEGER,
    payload       JSONB,
    fetched_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ix_raw_fetched ON raw_payloads(fetched_at);

-- ---------------------------------------------------------------------
-- Data-quality log (Pandera failures + custom checks)
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS data_quality_issues (
    issue_id      BIGSERIAL PRIMARY KEY,
    run_id        BIGINT REFERENCES ingestion_runs(run_id) ON DELETE CASCADE,
    source        TEXT NOT NULL,
    check_name    TEXT NOT NULL,
    severity      TEXT NOT NULL CHECK (severity IN ('info','warning','error')),
    affected_rows INTEGER NOT NULL,
    sample        JSONB,
    detected_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ---------------------------------------------------------------------
-- Gold layer: one snapshot row per domain per day (historical state)
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS domain_daily_stats (
    domain_id           INTEGER NOT NULL REFERENCES domains(domain_id),
    stat_date           DATE    NOT NULL,
    total_certs         INTEGER NOT NULL,
    active_certs        INTEGER NOT NULL,
    expired_certs       INTEGER NOT NULL,
    new_certs_last_7d   INTEGER NOT NULL,
    expiring_next_30d   INTEGER NOT NULL,
    distinct_hostnames  INTEGER NOT NULL,
    wildcard_certs      INTEGER NOT NULL,
    distinct_issuers    INTEGER NOT NULL,
    top_ca_family       TEXT,
    avg_validity_days   NUMERIC(8,1),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (domain_id, stat_date)
);
