"""PostgreSQL helpers: connections, run tracking, staging via COPY, DQ logging."""
from __future__ import annotations

import io
import json
import logging
from contextlib import contextmanager
from typing import Iterator

import pandas as pd
import psycopg2
import psycopg2.extras

from .config import settings

log = logging.getLogger(__name__)


@contextmanager
def connect() -> Iterator[psycopg2.extensions.connection]:
    conn = psycopg2.connect(settings.dsn, application_name="ct-collector")
    try:
        with conn.cursor() as cur:
            cur.execute(f"SET search_path TO {settings.pg_schema}, public")
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Ingestion-run bookkeeping
# ---------------------------------------------------------------------------
def start_run(conn, source: str) -> int:
    with conn.cursor() as cur:
        cur.execute("INSERT INTO ingestion_runs(source) VALUES (%s) RETURNING run_id", (source,))
        run_id = cur.fetchone()[0]
    conn.commit()            # visible immediately in the dashboard ("running")
    return run_id


def finish_run(conn, run_id: int, status: str, stats: dict, error: str | None = None) -> None:
    with conn.cursor() as cur:
        cur.execute(
            """UPDATE ingestion_runs SET finished_at = now(), status = %s,
                      records_fetched = %s, records_valid = %s, records_rejected = %s,
                      records_inserted = %s, records_updated = %s, error_message = %s
               WHERE run_id = %s""",
            (status, stats.get("fetched", 0), stats.get("valid", 0), stats.get("rejected", 0),
             stats.get("inserted", 0), stats.get("updated", 0), (error or "")[:2000] or None,
             run_id))
    conn.commit()


def save_raw(conn, run_id: int, source: str, key: str, payload, http_status: int | None,
             record_count: int | None) -> None:
    with conn.cursor() as cur:
        cur.execute(
            """INSERT INTO raw_payloads(run_id, source, request_key, http_status, record_count, payload)
               VALUES (%s, %s, %s, %s, %s, %s)""",
            (run_id, source, key, http_status, record_count,
             psycopg2.extras.Json(payload) if payload is not None else None))


def log_dq(conn, run_id: int, source: str, check: str, severity: str, rows: int,
           sample=None) -> None:
    if rows <= 0:
        return
    with conn.cursor() as cur:
        cur.execute(
            """INSERT INTO data_quality_issues(run_id, source, check_name, severity, affected_rows, sample)
               VALUES (%s, %s, %s, %s, %s, %s)""",
            (run_id, source, check, severity, int(rows),
             psycopg2.extras.Json(sample, dumps=lambda o: json.dumps(o, default=str))
             if sample is not None else None))


# ---------------------------------------------------------------------------
# Staging: bulk-load a DataFrame into a TEMP table with COPY (fast, typed)
# ---------------------------------------------------------------------------
def copy_to_temp(conn, df: pd.DataFrame, table: str, ddl_columns: str) -> None:
    with conn.cursor() as cur:
        cur.execute(f"DROP TABLE IF EXISTS {table}")
        cur.execute(f"CREATE TEMP TABLE {table} ({ddl_columns}) ON COMMIT DROP")
        if df.empty:
            return
        buf = io.StringIO()
        df.to_csv(buf, index=False, header=False, na_rep="\\N", date_format="%Y-%m-%d %H:%M:%S.%f%z")
        buf.seek(0)
        cols = ", ".join(df.columns)
        cur.copy_expert(
            f"COPY {table} ({cols}) FROM STDIN WITH (FORMAT csv, NULL '\\N')", buf)


def fetch_df(conn, sql: str, params=None) -> pd.DataFrame:
    with conn.cursor() as cur:
        cur.execute(sql, params)
        cols = [c.name for c in cur.description]
        return pd.DataFrame(cur.fetchall(), columns=cols)
