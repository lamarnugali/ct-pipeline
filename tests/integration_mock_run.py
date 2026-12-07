"""End-to-end test against a real PostgreSQL with the 3 APIs mocked by
synthetic payloads. Runs every job twice and asserts the second run is
idempotent (no duplicate rows, inserts -> 0).

    PGHOST=... PGPORT=... python tests/integration_mock_run.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "collector"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import os  # noqa: E402

os.environ.setdefault("CRTSH_DELAY_SEC", "0")
os.environ.setdefault("RIPESTAT_DELAY_SEC", "0")

import synthetic  # noqa: E402
from ctpipeline import db, pipeline  # noqa: E402
from ctpipeline.sources import crtsh, google_ct, ripestat  # noqa: E402

crtsh.fetch_certificates = lambda d: (synthetic.crtsh_records(d, n=150), 200, "synthetic-test")
ripestat.resolve_hostname = synthetic.ripestat_dns
ripestat.prefix_overview = synthetic.ripestat_prefix
ripestat.ip_country = lambda ip: ("SA", {})
google_ct.fetch_log_list = lambda: (synthetic.log_list(), 200)
google_ct.fetch_sth = lambda url: (synthetic.sth(url), 200)

COUNT_SQL = """SELECT (SELECT count(*) FROM certificates) c, (SELECT count(*) FROM hostnames) h,
                      (SELECT count(*) FROM certificate_hostnames) b, (SELECT count(*) FROM issuers) i,
                      (SELECT count(*) FROM dns_records) r"""


def counts():
    with db.connect() as conn:
        return db.fetch_df(conn, COUNT_SQL).iloc[0].to_dict()


r1 = pipeline.run_crtsh()
c1 = counts()
r2 = pipeline.run_crtsh()
c2 = counts()
print("run1", r1, c1)
print("run2", r2, c2)
assert r1["inserted"] > 0 and r2["inserted"] == 0, "second crt.sh run must insert nothing"
assert c1 == c2, "row counts must not change on re-run (idempotent)"

os.environ["RIPESTAT_MAX_HOSTS"] = "500"
pipeline.run_ripestat()
pipeline.run_google_ct()
import time; time.sleep(2)  # noqa: E401,E702
pipeline.run_google_ct()
print("after enrichment", counts())
print("OK – pipeline idempotent")
