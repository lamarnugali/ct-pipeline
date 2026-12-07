# SSL/TLS Certificate Transparency — Data Engineering Pipeline

End-to-end, containerised pipeline that **collects** public Certificate Transparency
data for 15 GCC domains, **validates & transforms** it, **stores** it in PostgreSQL,
and **serves** it in a live Grafana dashboard with interactive filters.

![architecture](docs/architecture.png)

| Lifecycle stage | Implementation |
|---|---|
| 1. Generation / source | crt.sh (JSON API: `exclude=expired` + full-history queries, read-only Postgres mirror as fallback), RIPEstat Data API, Google CT log list + `get-sth` |
| 2. Ingestion | `ct-collector` Docker service, APScheduler: crt.sh & RIPEstat every 60 min, Google CT every 15 min |
| 3. Transformation | Pandas flattening/cleaning, **Pandera** contracts, quarantine of bad rows, idempotent `INSERT … ON CONFLICT` upserts, daily rolling snapshot |
| 4. Serving | Grafana OSS (auto-provisioned), 20 panels, filters: country, sector, domain, CA, time range |

## Team

| Member | Student ID | Main responsibilities |
|---|---|---|
| Rose Saleh Kurdi | 44510070 | Data sources & provenance, crt.sh / Google CT extractors |
| Shatha Sultan Al-Ghamdi | 445000514 | Docker / Compose, scheduler, ingestion resilience |
| Lamar Mohammed Naqli | 44510420 | Database schema & ER diagram, transformations, Pandera, upserts |
| Lama Mohammed Naqli | 44510443 | RIPEstat enrichment, Grafana dashboard, findings, report |

## Quick start

```bash
cp .env.example .env
docker compose up -d --build
docker compose logs -f collector        # watch live ingestion
```

* Dashboard → http://localhost:3000 (admin / admin) – opens on *SSL/TLS Certificate Transparency — GCC Domains*
* PostgreSQL → `localhost:5433`, db `ctdb`, user `ct_admin` / `ct_admin`

The first crt.sh cycle takes ~3–10 min (15 domains, 6 s pause between requests,
large domains can take >60 s on crt.sh). RIPEstat enrichment starts 10 min after boot.

## Live-demo commands

```bash
docker compose exec collector python -m ctpipeline run crtsh --domain uqu.edu.sa   # one domain now
docker compose exec collector python -m ctpipeline run google_ct
docker compose exec collector python -m ctpipeline run ripestat
docker compose exec collector python -m ctpipeline status                         # runs + KPIs
docker compose exec postgres psql -U ct_admin -d ctdb -c "SELECT * FROM ct.ingestion_runs ORDER BY run_id DESC LIMIT 5"
```

Re-running a domain shows `0 new certs, N re-seen` → the load is idempotent.

## Monitored domains

| Country | Education | Telecom | Banking | Aviation |
|---|---|---|---|---|
| Saudi Arabia | uqu.edu.sa, ksu.edu.sa | stc.com.sa | alrajhibank.com.sa | saudia.com |
| UAE | adpoly.ac.ae, uaeu.ac.ae | etisalat.ae | emiratesnbd.com | emirates.com |
| Qatar | qu.edu.qa, hbku.edu.qa | ooredoo.qa | qnb.com | qatarairways.com |

Add/disable domains with SQL: `INSERT INTO ct.domains …` / `UPDATE ct.domains SET is_active=false …`.

## Database

13 tables in schema `ct` (ER diagram: [`docs/er_diagram.png`](docs/er_diagram.png)):

* **core** `domains`, `issuers`, `certificates`, `hostnames`, `certificate_hostnames`, `asns`, `dns_records`, `ct_logs`, `ct_log_snapshots`
* **bronze** `raw_payloads` (raw JSON, 7-day rolling retention)
* **gold** `domain_daily_stats` (one row per domain per day – historical state)
* **control** `ingestion_runs`, `data_quality_issues`
* views `v_certificates`, `v_hostnames`, `v_ct_log_growth`; Grafana uses the read-only role `grafana_reader`.

## Data-quality rules (Pandera + custom)

| Check | Action |
|---|---|
| invalid/unparseable dates, non-hex serial, `not_after <= not_before`, future `not_before` | row rejected, logged |
| exact duplicate crt.sh ids | dropped |
| pre-certificate + leaf (same issuer + serial) | merged into one certificate |
| e-mail identities (S/MIME) in `name_value` | dropped |
| SANs outside the monitored domain | excluded from hostnames, counted |
| invalid hostname syntax | excluded |
| upper-case / trailing dot / whitespace names | normalised |
| missing CN / missing CT entry timestamp | kept, flagged |
| validity > 398 days | flagged (legacy) |
| hostnames with no DNS answer | flagged as stale sub-domains |

## Fair use / provenance

* crt.sh has no published quota but is a shared community service that often returns 502/504 under load → ≥60 min interval, sequential requests with 6 s pause, retries with exponential back-off, honours `Retry-After`, **circuit breaker** (API skipped for 30 min after a failure) with fallback to crt.sh's public read-only Postgres (newest-first, 300 s timeout), final safety net replays the last stored raw payload (flagged as `replay-last-raw`).
* Large crt.sh result sets can be silently capped; a dedicated `exclude=expired` query guarantees that currently valid certificates are complete.
* RIPEstat: `sourceapp` parameter sent, ≤60 hostnames/run, 1 s pause, 24 h re-resolution.
* Google CT: one log-list download + one `get-sth` per usable RFC 6962 log every 15 min.
* All requests send an identifying `User-Agent`. Only public data is collected.

## Tests (no Docker needed)

```bash
pip install -r collector/requirements.txt pytest
pytest -q tests/test_transform.py                       # unit tests (synthetic data)
PGHOST=localhost PGPORT=5433 python tests/integration_mock_run.py   # full pipeline x2 against Postgres, mocked APIs
PGHOST=localhost PGPORT=5433 python scripts/check_dashboard_sql.py  # runs every Grafana panel query
```

`tests/synthetic.py` produces **synthetic** payloads for tests only; it is never used by the running pipeline.

## Repository layout

```
collector/            Dockerfile, requirements.txt, ctpipeline/ (config, http, sources/, transform, validation, load, pipeline, __main__)
db/init/              01_schema.sql, 02_seed_domains.sql, 03_views_functions.sql  (run automatically by Postgres)
grafana/              provisioning (datasource + dashboard provider) and dashboards/ct_dashboard.json
scripts/              build_dashboard.py (generates the dashboard JSON), check_dashboard_sql.py
docs/                 architecture + ER diagrams (Mermaid source + PNG)
tests/                unit + integration tests
```
