"""Generates grafana/dashboards/ct_dashboard.json (provisioned automatically).

Run:  python scripts/build_dashboard.py
Every panel query is plain SQL against the ct schema; filters are Grafana
template variables ($country, $sector, $domain, $ca_family) + the time picker.
"""
import json
import pathlib

DS = {"type": "grafana-postgresql-datasource", "uid": "ctpg"}
F = "domain_name IN ($domain) AND ca_family IN ($ca_family)"      # common filter
PALETTE = "palette-classic"
_id = 0


def nid():
    global _id
    _id += 1
    return _id


def target(sql, fmt="table", ref="A"):
    return {"datasource": DS, "refId": ref, "rawQuery": True, "editorMode": "code",
            "format": fmt, "rawSql": " ".join(sql.split())}


def stat(title, sql, x, w=4, unit="short", color="blue", thresholds=None, desc=""):
    steps = thresholds or [{"color": color, "value": None}]
    return {"id": nid(), "type": "stat", "title": title, "description": desc, "datasource": DS,
            "gridPos": {"x": x, "y": 0, "w": w, "h": 4},
            "targets": [target(sql)],
            "fieldConfig": {"defaults": {"unit": unit, "color": {"mode": "thresholds"},
                                         "thresholds": {"mode": "absolute", "steps": steps}},
                            "overrides": []},
            "options": {"reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False},
                        "colorMode": "background", "graphMode": "none", "textMode": "value",
                        "justifyMode": "center", "orientation": "auto"}}


def timeseries(title, sql, pos, bars=False, stack=False, unit="short", desc="", calcs=("sum",),
               time_from=None, decimals=None):
    custom = {"drawStyle": "bars" if bars else "line", "fillOpacity": 80 if bars else 15,
              "lineWidth": 2, "pointSize": 4, "showPoints": "auto", "spanNulls": True,
              "stacking": {"mode": "normal" if stack else "none", "group": "A"},
              "barAlignment": 0, "gradientMode": "none"}
    panel = {"id": nid(), "type": "timeseries", "title": title, "description": desc,
             "datasource": DS, "gridPos": pos, "targets": [target(sql, "time_series")],
             "fieldConfig": {"defaults": {"unit": unit, "color": {"mode": PALETTE},
                                          "custom": custom}, "overrides": []},
             "options": {"legend": {"displayMode": "table", "placement": "right",
                                    "calcs": list(calcs), "showLegend": True},
                         "tooltip": {"mode": "multi", "sort": "desc"}}}
    if decimals is not None:
        panel["fieldConfig"]["defaults"]["decimals"] = decimals
    if time_from:
        panel["timeFrom"] = time_from          # panel-level relative time override
    return panel


def pie(title, sql, pos, donut=True, desc=""):
    return {"id": nid(), "type": "piechart", "title": title, "description": desc,
            "datasource": DS, "gridPos": pos, "targets": [target(sql)],
            "fieldConfig": {"defaults": {"color": {"mode": PALETTE}}, "overrides": []},
            "options": {"pieType": "donut" if donut else "pie",
                        "reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": True},
                        "legend": {"displayMode": "table", "placement": "right",
                                   "values": ["value", "percent"], "showLegend": True},
                        "displayLabels": ["percent"],
                        "tooltip": {"mode": "single"}}}


def barchart(title, sql, pos, x_field, horizontal=False, stack=False, desc="", unit="short"):
    return {"id": nid(), "type": "barchart", "title": title, "description": desc,
            "datasource": DS, "gridPos": pos, "targets": [target(sql)],
            "fieldConfig": {"defaults": {"unit": unit, "color": {"mode": PALETTE},
                                         "custom": {"fillOpacity": 85, "lineWidth": 0,
                                                    "gradientMode": "hue"}},
                            "overrides": []},
            "options": {"xField": x_field, "orientation": "horizontal" if horizontal else "vertical",
                        "stacking": "normal" if stack else "none", "showValue": "auto",
                        "barWidth": 0.8, "groupWidth": 0.7, "xTickLabelRotation": 0,
                        "legend": {"displayMode": "list", "placement": "bottom",
                                   "showLegend": True},
                        "tooltip": {"mode": "multi"}}}


def table(title, sql, pos, overrides=None, desc=""):
    return {"id": nid(), "type": "table", "title": title, "description": desc,
            "datasource": DS, "gridPos": pos, "targets": [target(sql)],
            "fieldConfig": {"defaults": {"custom": {"align": "auto", "filterable": True,
                                                    "cellOptions": {"type": "auto"}}},
                            "overrides": overrides or []},
            "options": {"showHeader": True, "cellHeight": "sm",
                        "footer": {"show": False, "reducer": ["sum"], "fields": ""}}}


def color_text_override(field, mapping):
    return {"matcher": {"id": "byName", "options": field},
            "properties": [{"id": "custom.cellOptions",
                            "value": {"type": "color-text"}},
                           {"id": "mappings", "value": [{
                               "type": "value",
                               "options": {k: {"color": v, "index": i}
                                           for i, (k, v) in enumerate(mapping.items())}}]}]}


panels = [
    # ---------------------------------------------------------------- KPIs
    stat("Certificates issued (time range)",
         f"SELECT count(*) FROM ct.v_certificates WHERE {F} AND $__timeFilter(not_before)",
         0, desc="Unique certificates (pre-cert/leaf merged) whose validity starts in the selected range."),
    stat("Active certificates",
         f"SELECT count(*) FROM ct.v_certificates WHERE {F} AND not_after >= now()",
         4, color="green", desc="Currently valid (not expired), independent of the time picker."),
    stat("Expiring ≤ 30 days",
         f"SELECT count(*) FROM ct.v_certificates WHERE {F} AND status = 'Expiring ≤30d'",
         8, thresholds=[{"color": "green", "value": None}, {"color": "orange", "value": 1},
                        {"color": "red", "value": 10}]),
    stat("Unique sub-domains",
         "SELECT count(*) FROM ct.hostnames h JOIN ct.domains d USING (domain_id) "
         "WHERE d.domain_name IN ($domain)", 12, color="purple"),
    stat("CA families",
         f"SELECT count(DISTINCT ca_family) FROM ct.v_certificates WHERE {F} "
         "AND $__timeFilter(not_before)", 16, color="dark-blue"),
    stat("Last successful ingestion",
         "SELECT extract(epoch FROM max(finished_at)) * 1000 AS \"Last run\" FROM ct.ingestion_runs "
         "WHERE status IN ('success','partial')",
         20, unit="dateTimeFromNow", color="dark-green"),

    # ---------------------------------------------------------------- issuance
    timeseries("Certificate issuance per month by Certificate Authority",
               f"""SELECT date_trunc('month', not_before) AS time, ca_family AS metric,
                          count(*) AS value
                   FROM ct.v_certificates WHERE {F} AND $__timeFilter(not_before)
                   GROUP BY 1, 2 ORDER BY 1""",
               {"x": 0, "y": 4, "w": 16, "h": 10}, bars=True, stack=True,
               desc="Stacked monthly count of newly issued certificates (not_before)."),
    pie("CA market share",
        f"""SELECT ca_family AS "CA", count(*) AS "Certificates"
            FROM ct.v_certificates WHERE {F} AND $__timeFilter(not_before)
            GROUP BY 1 ORDER BY 2 DESC""",
        {"x": 16, "y": 4, "w": 8, "h": 10}),

    # ---------------------------------------------------------------- by domain
    barchart("Certificates per domain (active vs expired)",
             f"""SELECT domain_name AS "Domain",
                        count(*) FILTER (WHERE status <> 'Expired') AS "Active",
                        count(*) FILTER (WHERE status = 'Expired')  AS "Expired"
                 FROM ct.v_certificates WHERE {F} AND $__timeFilter(not_before)
                 GROUP BY 1 ORDER BY count(*) DESC""",
             {"x": 0, "y": 14, "w": 12, "h": 11}, "Domain", horizontal=True, stack=True),
    pie("Certificates by sector",
        f"""SELECT sector AS "Sector", count(*) AS "Certificates" FROM ct.v_certificates
            WHERE {F} AND $__timeFilter(not_before) GROUP BY 1 ORDER BY 2 DESC""",
        {"x": 12, "y": 14, "w": 6, "h": 11}),
    pie("Certificates by country",
        f"""SELECT country_name AS "Country", count(*) AS "Certificates" FROM ct.v_certificates
            WHERE {F} AND $__timeFilter(not_before) GROUP BY 1 ORDER BY 2 DESC""",
        {"x": 18, "y": 14, "w": 6, "h": 11}),

    # ---------------------------------------------------------------- lifetime + discovery
    barchart("Certificate validity period distribution",
             f"""SELECT validity_bucket AS "Validity", count(*) AS "Certificates"
                 FROM ct.v_certificates WHERE {F} AND $__timeFilter(not_before)
                 GROUP BY 1 ORDER BY min(validity_days)""",
             {"x": 0, "y": 25, "w": 8, "h": 9}, "Validity",
             desc="Short-lived (≤90 d, ACME/Let's Encrypt) vs 1-year commercial certificates."),
    timeseries("Average certificate lifetime per quarter (days)",
               f"""SELECT date_trunc('quarter', not_before) AS time, sector AS metric,
                          round(avg(validity_days)) AS value
                   FROM ct.v_certificates WHERE {F} AND $__timeFilter(not_before)
                   GROUP BY 1, 2 ORDER BY 1""",
               {"x": 8, "y": 25, "w": 8, "h": 9}, unit="none", calcs=("mean",), decimals=0,
               desc="Industry trend towards shorter certificate lifetimes."),
    timeseries("New sub-domains first seen in CT logs",
               """SELECT date_trunc('month', first_cert) AS time, domain_name AS metric,
                         count(*) AS value
                  FROM (SELECT h.hostname_id, d.domain_name, min(c.not_before) AS first_cert
                        FROM ct.hostnames h
                        JOIN ct.domains d USING (domain_id)
                        JOIN ct.certificate_hostnames ch USING (hostname_id)
                        JOIN ct.certificates c USING (cert_id)
                        JOIN ct.issuers i ON i.issuer_id = c.issuer_id
                        WHERE d.domain_name IN ($domain) AND i.ca_family IN ($ca_family)
                        GROUP BY 1, 2) s
                  WHERE $__timeFilter(first_cert)
                  GROUP BY 1, 2 ORDER BY 1""",
               {"x": 16, "y": 25, "w": 8, "h": 9}, bars=True, stack=True,
               desc="Attack-surface growth: month a hostname first appeared in any certificate."),

    # ---------------------------------------------------------------- operations
    table("Upcoming expirations (next 60 days)",
          f"""SELECT domain_name AS "Domain", common_name AS "Common name", ca_family AS "CA",
                     not_after AS "Expires", days_to_expiry AS "Days left", san_count AS "SANs"
              FROM ct.v_certificates
              WHERE {F} AND not_after BETWEEN now() AND now() + interval '60 days'
              ORDER BY not_after LIMIT 200""",
          {"x": 0, "y": 34, "w": 14, "h": 10},
          overrides=[{"matcher": {"id": "byName", "options": "Days left"},
                      "properties": [{"id": "custom.cellOptions",
                                      "value": {"type": "color-background", "mode": "gradient"}},
                                     {"id": "thresholds", "value": {"mode": "absolute", "steps": [
                                         {"color": "red", "value": None},
                                         {"color": "orange", "value": 15},
                                         {"color": "green", "value": 30}]}},
                                     {"id": "color", "value": {"mode": "thresholds"}}]}]),
    pie("Hosting providers of resolved sub-domains (RIPEstat ASN)",
        """SELECT hosting_provider AS "Provider (ASN holder)", count(DISTINCT hostname_id) AS "Hosts"
           FROM ct.v_hostnames
           WHERE domain_name IN ($domain) AND NOT is_wildcard AND ip_address IS NOT NULL
           GROUP BY 1 ORDER BY 2 DESC LIMIT 12""",
        {"x": 14, "y": 34, "w": 10, "h": 10}),

    # ---------------------------------------------------------------- Google CT
    timeseries("CT log size (Signed Tree Head tree_size)",
               """SELECT sth_timestamp AS time, operator || ' – ' || description AS metric,
                         tree_size AS value
                  FROM ct.v_ct_log_growth WHERE $__timeFilter(sth_timestamp) ORDER BY 1""",
               {"x": 0, "y": 44, "w": 12, "h": 9}, unit="short", calcs=("lastNotNull",),
               time_from="24h", desc="Snapshots every 15 min from Google's CT log list (get-sth)."),
    timeseries("Global issuance rate (entries appended per second)",
               """SELECT sth_timestamp AS time, operator AS metric,
                         sum(entries_per_second) AS value
                  FROM ct.v_ct_log_growth
                  WHERE $__timeFilter(sth_timestamp) AND entries_per_second IS NOT NULL
                  GROUP BY 1, 2 ORDER BY 1""",
               {"x": 12, "y": 44, "w": 12, "h": 9}, unit="short", calcs=("mean",),
               time_from="24h", decimals=0),

    # ---------------------------------------------------------------- pipeline health
    table("Pipeline runs (latest 25)",
          """SELECT run_id AS "Run", source AS "Source", status AS "Status",
                    started_at AS "Started",
                    round(extract(epoch FROM finished_at - started_at)) AS "Seconds",
                    records_fetched AS "Fetched", records_inserted AS "Inserted",
                    records_updated AS "Updated", records_rejected AS "Rejected"
             FROM ct.ingestion_runs ORDER BY run_id DESC LIMIT 25""",
          {"x": 0, "y": 53, "w": 14, "h": 10},
          overrides=[color_text_override("Status", {"success": "green", "partial": "orange",
                                                     "failed": "red", "running": "blue"})]),
    table("Data-quality issues (last 7 days)",
          """SELECT source AS "Source", regexp_replace(check_name, ' \\[.*\\]$', '') AS "Check",
                    severity AS "Severity",
                    sum(affected_rows) AS "Rows", max(detected_at) AS "Last seen"
             FROM ct.data_quality_issues WHERE detected_at > now() - interval '7 days'
             GROUP BY 1, 2, 3 ORDER BY 4 DESC LIMIT 50""",
          {"x": 14, "y": 53, "w": 10, "h": 10},
          overrides=[color_text_override("Severity", {"info": "blue", "warning": "orange",
                                                       "error": "red"})]),
]


def var(name, label, sql):
    return {"name": name, "label": label, "type": "query", "datasource": DS,
            "query": sql, "definition": sql, "refresh": 2, "multi": True, "includeAll": True,
            "current": {"selected": True, "text": ["All"], "value": ["$__all"]},
            "sort": 1, "hide": 0}


dashboard = {
    "uid": "ct-overview",
    "title": "SSL/TLS Certificate Transparency — GCC Domains",
    "description": "Live view of certificates, issuers, sub-domains and CT logs "
                   "(crt.sh + RIPEstat + Google CT).",
    "tags": ["certificate-transparency", "data-engineering"],
    "timezone": "browser",
    "editable": True,
    "graphTooltip": 1,
    "refresh": "1m",
    "schemaVersion": 39,
    "time": {"from": "now-10y", "to": "now"},
    "timepicker": {"refresh_intervals": ["30s", "1m", "5m", "15m", "1h"]},
    "templating": {"list": [
        var("country", "Country", "SELECT DISTINCT country_name FROM ct.domains ORDER BY 1"),
        var("sector", "Sector", "SELECT DISTINCT sector FROM ct.domains ORDER BY 1"),
        var("domain", "Domain",
            "SELECT domain_name FROM ct.domains WHERE country_name IN ($country) "
            "AND sector IN ($sector) ORDER BY 1"),
        var("ca_family", "Certificate Authority",
            "SELECT DISTINCT ca_family FROM ct.issuers ORDER BY 1"),
    ]},
    "annotations": {"list": [{
        "name": "Ingestion runs", "datasource": DS, "enable": True, "iconColor": "rgba(120,180,255,0.6)",
        "target": target("""SELECT finished_at AS time, source || ': +' || records_inserted || ' new'
                             AS text FROM ct.ingestion_runs WHERE $__timeFilter(finished_at)
                             AND status <> 'running' AND records_inserted > 0""")}]},
    "panels": panels,
}

out = pathlib.Path(__file__).resolve().parents[1] / "grafana" / "dashboards" / "ct_dashboard.json"
out.write_text(json.dumps(dashboard, indent=2, ensure_ascii=False), encoding="utf-8")
print(f"wrote {out} ({len(panels)} panels)")
