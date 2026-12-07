"""Executes every Grafana panel / variable query against the database with the
Grafana macros expanded ("All" selected, last 3 years). Catches SQL errors
before a demo.   PGHOST=localhost python scripts/check_dashboard_sql.py"""
import json
import os
import pathlib
import re

import psycopg2

d = json.loads((pathlib.Path(__file__).resolve().parents[1] /
                "grafana/dashboards/ct_dashboard.json").read_text(encoding="utf-8"))
conn = psycopg2.connect(host=os.getenv("PGHOST", "localhost"), port=os.getenv("PGPORT", "5432"),
                        dbname=os.getenv("PGDATABASE", "ctdb"), user="grafana_reader",
                        password="grafana_reader")
conn.autocommit = True
cur = conn.cursor()
cur.execute("""SELECT string_agg(quote_literal(domain_name), ','),
                      (SELECT string_agg(quote_literal(f), ',') FROM
                         (SELECT DISTINCT ca_family f FROM ct.issuers) x),
                      string_agg(DISTINCT quote_literal(country_name), ','),
                      string_agg(DISTINCT quote_literal(sector), ',') FROM ct.domains""")
dom, ca, co, se = cur.fetchone()
ca = ca or "''"


def expand(sql):
    sql = re.sub(r"\$__timeFilter\(([^)]+)\)", r"\1 BETWEEN now()-interval '3 years' AND now()", sql)
    return (sql.replace("$domain", dom).replace("$ca_family", ca)
            .replace("$country", co).replace("$sector", se))


queries = [(p["title"], p["targets"][0]["rawSql"]) for p in d["panels"]]
queries += [("var:" + v["name"], v["query"]) for v in d["templating"]["list"]]
errors = 0
for title, q in queries:
    try:
        cur.execute(expand(q))
        print(f"OK  {len(cur.fetchall()):5d} rows  {title}")
    except Exception as exc:  # noqa: BLE001
        errors += 1
        print(f"ERR {title}: {exc}")
print("all panel queries OK" if not errors else f"{errors} failing queries")
