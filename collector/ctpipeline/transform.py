"""TRANSFORM — clean, flatten, normalise and validate crt.sh / RIPEstat / CT data."""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field

import pandas as pd

from .validation import (CertificateSchema, HostnameSchema, IssuerSchema,
                         RawCrtshSchema, SthSchema, validate_and_split)

log = logging.getLogger(__name__)

RAW_COLUMNS = ["id", "issuer_ca_id", "issuer_name", "common_name", "name_value",
               "serial_number", "not_before", "not_after", "entry_timestamp"]

# Map issuer organisation / CN keywords -> CA brand ("family")
CA_FAMILY_RULES = [
    (r"let'?s ?encrypt|isrg",                          "Let's Encrypt"),
    (r"digicert|thawte|geotrust|rapidssl|symantec|baltimore|verisign|encryption everywhere",
                                                       "DigiCert"),
    (r"zerossl",                                       "ZeroSSL"),
    (r"cpanel",                                        "cPanel (Sectigo)"),
    (r"sectigo|comodo|usertrust|the usertrust network", "Sectigo"),
    (r"globalsign|alphassl",                           "GlobalSign"),
    (r"go ?daddy|starfield",                           "GoDaddy"),
    (r"amazon",                                        "Amazon"),
    (r"google trust services|gts ",                    "Google Trust Services"),
    (r"entrust",                                       "Entrust"),
    (r"microsoft|azure",                               "Microsoft"),
    (r"cloudflare",                                    "Cloudflare"),
    (r"buypass",                                       "Buypass"),
    (r"ssl\.com",                                      "SSL.com"),
    (r"certum|unizeto|asseco",                         "Certum"),
    (r"harica",                                        "HARICA"),
    (r"emudhra|e-mudhra",                              "eMudhra"),
]
_DN_RE = re.compile(r'([A-Za-z.]+)=("(?:[^"]|"")*"|[^,]*)')


@dataclass
class DQEvent:
    check: str
    severity: str           # info | warning | error
    rows: int
    sample: list = field(default_factory=list)


@dataclass
class CrtshBatch:
    certificates: pd.DataFrame
    issuers: pd.DataFrame
    hostnames: pd.DataFrame
    cert_hostnames: pd.DataFrame
    fetched: int
    rejected: int
    dq: list


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
def parse_dn(dn: str) -> dict:
    """'C=US, O="DigiCert, Inc.", CN=X' -> {'C': 'US', 'O': 'DigiCert, Inc.', 'CN': 'X'}"""
    out = {}
    for key, val in _DN_RE.findall(dn or ""):
        val = val.strip()
        if val.startswith('"') and val.endswith('"'):
            val = val[1:-1].replace('""', '"')
        out.setdefault(key.strip().upper(), val)
    return out


def ca_family(org: str | None, cn: str | None) -> str:
    text = f"{org or ''} {cn or ''}".lower()
    for pattern, family in CA_FAMILY_RULES:
        if re.search(pattern, text):
            return family
    return (org or cn or "Other").strip()[:60] or "Other"


def to_utc(series: pd.Series) -> pd.Series:
    """crt.sh mixes 'YYYY-MM-DDTHH:MM:SS', '...SS.fff' and (fallback) '+00:00' forms."""
    return pd.to_datetime(series, utc=True, errors="coerce", format="ISO8601")


def _sample(df: pd.DataFrame, n: int = 3) -> list:
    return df.head(n).astype(str).to_dict("records")


# ---------------------------------------------------------------------------
# crt.sh  ->  certificates / issuers / hostnames / bridge
# ---------------------------------------------------------------------------
def transform_crtsh(records: list[dict], domain: str) -> CrtshBatch:
    dq: list[DQEvent] = []
    fetched = len(records)
    if not records:
        empty = pd.DataFrame
        return CrtshBatch(empty(columns=list(CertificateSchema.columns)),
                          empty(columns=list(IssuerSchema.columns)),
                          empty(columns=list(HostnameSchema.columns)),
                          empty(columns=["cert_id", "hostname"]), 0, 0, dq)
    raw = pd.json_normalize(records)
    for col in RAW_COLUMNS:                       # tolerate missing keys
        if col not in raw.columns:
            raw[col] = None
    raw = raw[RAW_COLUMNS].copy()

    # ---- 1. type coercion / standardisation --------------------------------
    raw["id"] = pd.to_numeric(raw["id"], errors="coerce").astype("Int64")
    raw["issuer_ca_id"] = pd.to_numeric(raw["issuer_ca_id"], errors="coerce").astype("Int64")
    for col in ("issuer_name", "common_name", "name_value", "serial_number"):
        raw[col] = raw[col].astype("object").where(raw[col].notna(), None)
        raw[col] = raw[col].map(lambda v: v.strip() if isinstance(v, str) else v)
    raw["common_name"] = raw["common_name"].map(
        lambda v: v.lower() if isinstance(v, str) and v else None)
    raw["serial_number"] = raw["serial_number"].map(
        lambda v: v.lower().replace(":", "") if isinstance(v, str) else v)
    for col in ("not_before", "not_after", "entry_timestamp"):
        raw[col] = to_utc(raw[col])

    missing_cn = int(raw["common_name"].isna().sum())
    if missing_cn:
        dq.append(DQEvent("missing_common_name", "info", missing_cn,
                          _sample(raw[raw["common_name"].isna()])))
    missing_entry = int(raw["entry_timestamp"].isna().sum())
    if missing_entry:
        dq.append(DQEvent("missing_ct_entry_timestamp", "info", missing_entry,
                          _sample(raw[raw["entry_timestamp"].isna()])))

    # ---- 2. Pandera contract on raw rows (quarantine bad rows) -------------
    valid, failures = validate_and_split(raw, RawCrtshSchema)
    rejected = fetched - len(valid)
    if not failures.empty:
        for (col, chk), grp in failures.groupby(["column", "check"], dropna=False):
            dq.append(DQEvent(f"pandera:{col}:{chk}", "error", grp["index"].nunique(),
                              grp.head(3).astype(str).to_dict("records")))

    # ---- 3. de-duplication -------------------------------------------------
    before = len(valid)
    valid = valid.drop_duplicates(subset=["id"])
    exact_dupes = before - len(valid)
    if exact_dupes:
        dq.append(DQEvent("duplicate_crtsh_id", "warning", exact_dupes))

    # pre-certificate + final (leaf) certificate share issuer+serial -> keep 1
    valid = valid.sort_values("id")
    grp = valid.groupby(["issuer_ca_id", "serial_number"], sort=False)
    merged_names = grp["name_value"].agg(lambda s: "\n".join(s))
    first_entry = grp["entry_timestamp"].min()
    before = len(valid)
    valid = valid.drop_duplicates(subset=["issuer_ca_id", "serial_number"], keep="first")
    precert_dupes = before - len(valid)
    if precert_dupes:
        dq.append(DQEvent("precert_leaf_duplicate_merged", "info", precert_dupes))
    key = pd.MultiIndex.from_frame(valid[["issuer_ca_id", "serial_number"]])
    valid = valid.assign(name_value=merged_names.reindex(key).values,
                         entry_timestamp=first_entry.reindex(key).values)

    # ---- 4. flatten SAN list (newline separated) ---------------------------
    names = (valid[["id", "name_value", "common_name"]]
             .assign(name=lambda d: d["name_value"].str.split("\n"))
             .explode("name"))
    cn_rows = valid[["id", "common_name"]].dropna().rename(columns={"common_name": "name"})
    names = pd.concat([names[["id", "name"]], cn_rows], ignore_index=True)
    names["name"] = (names["name"].astype(str).str.strip().str.lower()
                     .str.rstrip(".").str.replace(r"\s+", "", regex=True))
    names = names[names["name"].ne("") & names["name"].ne("none")].drop_duplicates()

    emails = names["name"].str.contains("@")
    if emails.any():
        dq.append(DQEvent("non_hostname_identity_email", "info", int(emails.sum()),
                          names[emails].head(3).to_dict("records")))
    names = names[~emails]

    in_scope = names["name"].eq(domain) | names["name"].str.endswith("." + domain)
    out_scope = names[~in_scope]
    if not out_scope.empty:
        dq.append(DQEvent("out_of_scope_san", "info", len(out_scope),
                          out_scope.head(3).to_dict("records")))

    san_count = names.groupby("id")["name"].nunique()
    wildcard = names.groupby("id")["name"].agg(lambda s: s.str.startswith("*.").any())
    names = names[in_scope]

    # ---- 5. hostnames dimension -------------------------------------------
    dom_labels = domain.count(".") + 1
    hosts = pd.DataFrame({"hostname": names["name"].unique()})
    hosts["is_wildcard"] = hosts["hostname"].str.startswith("*.")
    hosts["label_depth"] = (hosts["hostname"].str.count(r"\.") + 1 - dom_labels).astype("Int64")
    hosts, host_fail = validate_and_split(hosts, HostnameSchema)
    if not host_fail.empty:
        bad = host_fail["failure_case"].astype(str).unique().tolist()
        dq.append(DQEvent("invalid_hostname_syntax", "warning", len(bad), bad[:3]))
    bridge = (names.rename(columns={"id": "cert_id", "name": "hostname"})
              .merge(hosts[["hostname"]], on="hostname"))

    # ---- 6. issuers dimension ---------------------------------------------
    iss = valid[["issuer_ca_id", "issuer_name"]].drop_duplicates("issuer_ca_id").copy()
    parsed = iss["issuer_name"].map(parse_dn)
    iss["issuer_org"] = parsed.map(lambda d: d.get("O"))
    iss["issuer_cn"] = parsed.map(lambda d: d.get("CN"))
    iss["ca_family"] = [ca_family(o, c) for o, c in zip(iss["issuer_org"], iss["issuer_cn"])]
    issuers = iss.rename(columns={"issuer_ca_id": "crtsh_ca_id", "issuer_name": "issuer_dn"})
    issuers = IssuerSchema.validate(issuers.reset_index(drop=True))

    # ---- 7. certificates fact ---------------------------------------------
    certs = pd.DataFrame({
        "cert_id": valid["id"].astype("Int64"),
        "crtsh_ca_id": valid["issuer_ca_id"].astype("Int64"),
        "serial_number": valid["serial_number"],
        "common_name": valid["common_name"],
        "not_before": valid["not_before"],
        "not_after": valid["not_after"],
        "entry_timestamp": pd.to_datetime(valid["entry_timestamp"], utc=True),
    }).reset_index(drop=True)
    certs["san_count"] = certs["cert_id"].map(san_count).fillna(0).astype("Int64")
    certs["has_wildcard"] = certs["cert_id"].map(wildcard).fillna(False).astype(bool)

    long_valid = (certs["not_after"] - certs["not_before"]).dt.days > 398
    if long_valid.any():
        dq.append(DQEvent("validity_over_398_days_legacy", "info", int(long_valid.sum())))

    certs = CertificateSchema.validate(certs)
    bridge = bridge[bridge["cert_id"].isin(certs["cert_id"])].drop_duplicates()

    return CrtshBatch(certs, issuers, hosts.reset_index(drop=True),
                      bridge.reset_index(drop=True), fetched, rejected, dq)


# ---------------------------------------------------------------------------
# Google CT  — flatten nested log_list.json
# ---------------------------------------------------------------------------
def flatten_log_list(payload: dict, operators: tuple) -> pd.DataFrame:
    rows = []
    wanted = {o.strip().lower() for o in operators}
    for op in payload.get("operators", []):
        if op.get("name", "").lower() not in wanted:
            continue
        for lg in op.get("logs", []):            # RFC 6962 logs only (tiled logs have no get-sth)
            state = lg.get("state") or {}
            state_name = next(iter(state.keys()), None)
            interval = lg.get("temporal_interval") or {}
            rows.append({
                "log_id": lg.get("log_id"),
                "operator": op.get("name"),
                "description": lg.get("description"),
                "url": lg.get("url"),
                "state": state_name,
                "mmd_seconds": lg.get("mmd"),
                "interval_start": interval.get("start_inclusive"),
                "interval_end": interval.get("end_exclusive"),
            })
    df = pd.DataFrame(rows)
    if df.empty:
        return df
    df["interval_start"] = to_utc(df["interval_start"])
    df["interval_end"] = to_utc(df["interval_end"])
    df["mmd_seconds"] = pd.to_numeric(df["mmd_seconds"], errors="coerce").astype("Int64")
    return df.dropna(subset=["log_id", "url"])


def transform_sths(rows: list[dict]) -> tuple[pd.DataFrame, pd.DataFrame]:
    df = pd.DataFrame(rows, columns=["log_id", "tree_size", "timestamp", "sha256_root_hash"])
    df = df.rename(columns={"sha256_root_hash": "root_hash"})
    df["tree_size"] = pd.to_numeric(df["tree_size"], errors="coerce").astype("Int64")
    df["sth_timestamp"] = pd.to_datetime(pd.to_numeric(df["timestamp"], errors="coerce"),
                                         unit="ms", utc=True)
    df = df.drop(columns=["timestamp"])[["log_id", "tree_size", "sth_timestamp", "root_hash"]]
    return validate_and_split(df, SthSchema)
