"""Data-quality contracts written with Pandera.

Every batch is validated *lazily* (all failures collected, not just the first).
Rows that break a contract are quarantined (logged to ct.data_quality_issues
with a sample) and the remaining rows continue through the pipeline, so one
malformed record never blocks a whole run.
"""
from __future__ import annotations

import logging

import pandas as pd
import pandera.pandas as pa
from pandera.errors import SchemaErrors

log = logging.getLogger(__name__)

HOSTNAME_RE = r"^(\*\.)?([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$"
HEX_RE = r"^[0-9a-f]{1,128}$"
UTC_TS = pd.DatetimeTZDtype("ns", "UTC")

# ---------------------------------------------------------------------------
# 1) Raw crt.sh record (after flattening JSON -> DataFrame and type coercion)
# ---------------------------------------------------------------------------
RawCrtshSchema = pa.DataFrameSchema(
    name="raw_crtsh",
    columns={
        "id":              pa.Column("Int64", pa.Check.gt(0), nullable=False),
        "issuer_ca_id":    pa.Column("Int64", pa.Check.gt(0), nullable=False),
        "issuer_name":     pa.Column(str, pa.Check.str_length(min_value=3), nullable=False),
        "common_name":     pa.Column(str, nullable=True),
        "name_value":      pa.Column(str, pa.Check.str_length(min_value=1), nullable=False),
        "serial_number":   pa.Column(str, pa.Check.str_matches(HEX_RE), nullable=False),
        "not_before":      pa.Column(UTC_TS, nullable=False),
        "not_after":       pa.Column(UTC_TS, nullable=False),
        "entry_timestamp": pa.Column(UTC_TS, nullable=True),
    },
    checks=[
        pa.Check(lambda df: df["not_after"] > df["not_before"],
                 element_wise=False, name="not_after_after_not_before"),
        pa.Check(lambda df: df["not_before"] <= pd.Timestamp.now(tz="UTC") + pd.Timedelta(days=2),
                 element_wise=False, name="not_before_not_in_future"),
    ],
    strict=False,
    coerce=False,
)

# ---------------------------------------------------------------------------
# 2) Clean certificate rows ready for the warehouse
# ---------------------------------------------------------------------------
CertificateSchema = pa.DataFrameSchema(
    name="certificates",
    columns={
        "cert_id":         pa.Column("Int64", pa.Check.gt(0), unique=True),
        "crtsh_ca_id":     pa.Column("Int64", pa.Check.gt(0)),
        "serial_number":   pa.Column(str, pa.Check.str_matches(HEX_RE)),
        "common_name":     pa.Column(str, nullable=True),
        "not_before":      pa.Column(UTC_TS),
        "not_after":       pa.Column(UTC_TS),
        "entry_timestamp": pa.Column(UTC_TS, nullable=True),
        "san_count":       pa.Column("Int64", pa.Check.ge(0)),
        "has_wildcard":    pa.Column(bool),
    },
    unique=["crtsh_ca_id", "serial_number"],      # precert/leaf de-duplicated
    strict=True,
)

IssuerSchema = pa.DataFrameSchema(
    name="issuers",
    columns={
        "crtsh_ca_id": pa.Column("Int64", pa.Check.gt(0), unique=True),
        "issuer_dn":   pa.Column(str),
        "issuer_org":  pa.Column(str, nullable=True),
        "issuer_cn":   pa.Column(str, nullable=True),
        "ca_family":   pa.Column(str, pa.Check.str_length(min_value=2)),
    },
    strict=True,
)

HostnameSchema = pa.DataFrameSchema(
    name="hostnames",
    columns={
        "hostname":    pa.Column(str, [pa.Check.str_matches(HOSTNAME_RE),
                                       pa.Check.str_length(max_value=253)], unique=True),
        "is_wildcard": pa.Column(bool),
        "label_depth": pa.Column("Int64", pa.Check.in_range(0, 20)),
    },
    strict=True,
)

# ---------------------------------------------------------------------------
# 3) RIPEstat enrichment
# ---------------------------------------------------------------------------
DnsRecordSchema = pa.DataFrameSchema(
    name="dns_records",
    columns={
        "hostname_id": pa.Column("Int64", pa.Check.gt(0)),
        "ip_address":  pa.Column(str, pa.Check.str_matches(r"^[0-9a-fA-F:.]+$")),
        "ip_version":  pa.Column("Int64", pa.Check.isin([4, 6])),
        "prefix":      pa.Column(str, nullable=True),
        "asn":         pa.Column("Int64", pa.Check.in_range(1, 4_294_967_295), nullable=True),
        "ip_country":  pa.Column(str, pa.Check.str_length(2, 2), nullable=True),
    },
    unique=["hostname_id", "ip_address"],
    strict=True,
)

# ---------------------------------------------------------------------------
# 4) Google CT Signed Tree Heads
# ---------------------------------------------------------------------------
SthSchema = pa.DataFrameSchema(
    name="ct_log_snapshots",
    columns={
        "log_id":        pa.Column(str, pa.Check.str_length(min_value=20)),
        "tree_size":     pa.Column("Int64", pa.Check.ge(0)),
        "sth_timestamp": pa.Column(UTC_TS, pa.Check.le(pd.Timestamp("2100-01-01", tz="UTC"))),
        "root_hash":     pa.Column(str, nullable=True),
    },
    unique=["log_id", "sth_timestamp"],
    strict=True,
)


def validate_and_split(df: pd.DataFrame, schema: pa.DataFrameSchema):
    """Validate lazily. Returns (valid_df, failures_df).

    failures_df columns: index, column, check, failure_case
    Row-level failures quarantine the row; schema-level failures (index=None)
    are re-raised because they mean the upstream contract changed.
    """
    try:
        return schema.validate(df, lazy=True), pd.DataFrame()
    except SchemaErrors as err:
        fc = err.failure_cases.copy()
        row_level = fc[fc["index"].notna()]
        if len(row_level) < len(fc):
            schema_level = fc[fc["index"].isna()]
            # dtype / missing-column problems: the API contract changed -> fail loudly
            if not schema_level.empty and schema_level["check"].astype(str).str.contains(
                    "dtype|column_in_dataframe", regex=True).any():
                raise
        bad_idx = set(row_level["index"].astype(int).tolist())
        valid = df.loc[~df.index.isin(bad_idx)]
        return valid, row_level[["index", "column", "check", "failure_case"]]
