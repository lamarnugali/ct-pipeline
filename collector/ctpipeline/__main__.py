"""Entry point.

  python -m ctpipeline schedule                 # long-running scheduler (Docker default)
  python -m ctpipeline run crtsh [--domain d]   # one-off run (live demo)
  python -m ctpipeline run ripestat
  python -m ctpipeline run google_ct
  python -m ctpipeline status                   # last runs + KPIs
"""
from __future__ import annotations

import argparse
import logging
import sys
import time
from datetime import datetime, timedelta, timezone

from apscheduler.schedulers.blocking import BlockingScheduler

from . import db, pipeline
from .config import settings

logging.basicConfig(level=logging.INFO, stream=sys.stdout,
                    format="%(asctime)s %(levelname)-7s %(name)s | %(message)s")
log = logging.getLogger("ctpipeline")


def wait_for_db(max_wait: int = 60) -> None:
    deadline = time.time() + max_wait
    while True:
        try:
            with db.connect() as conn, conn.cursor() as cur:
                cur.execute("SELECT count(*) FROM domains")
                log.info("Database ready (%s monitored domains)", cur.fetchone()[0])
                return
        except Exception as exc:  # noqa: BLE001
            if time.time() > deadline:
                raise
            log.info("Waiting for database… (%s)", str(exc).splitlines()[0])
            time.sleep(3)


def close_interrupted_runs() -> None:
    """Runs left 'running' by a container restart are marked failed (honest run log)."""
    with db.connect() as conn, conn.cursor() as cur:
        cur.execute("""UPDATE ingestion_runs SET status = 'failed', finished_at = now(),
                              error_message = 'interrupted (collector restarted)'
                       WHERE status = 'running'""")
        if cur.rowcount:
            log.info("Marked %d interrupted run(s) as failed", cur.rowcount)


def schedule() -> None:
    wait_for_db()
    close_interrupted_runs()
    now = datetime.now(timezone.utc)
    sched = BlockingScheduler(timezone="UTC",
                              job_defaults={"coalesce": True, "max_instances": 1,
                                            "misfire_grace_time": 300})
    sched.add_job(pipeline.run_google_ct, "interval", minutes=settings.google_ct_interval_min,
                  id="google_ct", next_run_time=now)
    sched.add_job(pipeline.run_crtsh, "interval", minutes=settings.crtsh_interval_min,
                  id="crtsh", next_run_time=now + timedelta(seconds=20))
    # RIPEstat runs after crt.sh has discovered hostnames (offset by 10 minutes)
    sched.add_job(pipeline.run_ripestat, "interval", minutes=settings.ripestat_interval_min,
                  id="ripestat", next_run_time=now + timedelta(minutes=10))
    log.info("Scheduler started: crt.sh every %s min, RIPEstat every %s min, Google CT every %s min",
             settings.crtsh_interval_min, settings.ripestat_interval_min,
             settings.google_ct_interval_min)
    sched.start()


def status() -> None:
    with db.connect() as conn:
        print(db.fetch_df(conn, """
            SELECT run_id, source, status, started_at::timestamp(0) AS started,
                   round(extract(epoch FROM finished_at - started_at)) AS secs,
                   records_fetched AS fetched, records_inserted AS inserted,
                   records_updated AS updated, records_rejected AS rejected
            FROM ingestion_runs ORDER BY run_id DESC LIMIT 10""").to_string(index=False))
        print()
        print(db.fetch_df(conn, """
            SELECT d.domain_name, s.total_certs, s.active_certs, s.expiring_next_30d,
                   s.distinct_hostnames, s.top_ca_family
            FROM domain_daily_stats s JOIN domains d USING (domain_id)
            WHERE s.stat_date = CURRENT_DATE ORDER BY s.total_certs DESC""").to_string(index=False))


def main(argv=None) -> None:
    p = argparse.ArgumentParser(prog="ctpipeline")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("schedule")
    r = sub.add_parser("run")
    r.add_argument("source", choices=["crtsh", "ripestat", "google_ct"])
    r.add_argument("--domain", action="append", help="limit crt.sh run to domain(s)")
    sub.add_parser("status")
    args = p.parse_args(argv)

    if args.cmd == "schedule":
        schedule()
    elif args.cmd == "status":
        status()
    else:
        wait_for_db()
        {"crtsh": lambda: pipeline.run_crtsh(args.domain),
         "ripestat": pipeline.run_ripestat,
         "google_ct": pipeline.run_google_ct}[args.source]()


if __name__ == "__main__":
    main()
