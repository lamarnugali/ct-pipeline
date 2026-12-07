"""Runtime configuration — every value can be overridden with an env var."""
from __future__ import annotations

import os
from dataclasses import dataclass, field


def _env(name: str, default: str) -> str:
    return os.getenv(name, default)


@dataclass(frozen=True)
class Settings:
    # --- database -------------------------------------------------------
    pg_host: str = _env("PGHOST", "localhost")
    pg_port: int = int(_env("PGPORT", "5432"))
    pg_db: str = _env("PGDATABASE", "ctdb")
    pg_user: str = _env("PGUSER", "ct_admin")
    pg_password: str = _env("PGPASSWORD", "ct_admin")
    pg_schema: str = "ct"

    # --- schedule (minutes) ---------------------------------------------
    crtsh_interval_min: int = int(_env("CRTSH_INTERVAL_MIN", "60"))
    ripestat_interval_min: int = int(_env("RIPESTAT_INTERVAL_MIN", "60"))
    google_ct_interval_min: int = int(_env("GOOGLE_CT_INTERVAL_MIN", "15"))

    # --- crt.sh fair-use ------------------------------------------------
    crtsh_base_url: str = _env("CRTSH_BASE_URL", "https://crt.sh/")
    crtsh_delay_sec: float = float(_env("CRTSH_DELAY_SEC", "6"))        # pause between domains
    crtsh_timeout_sec: int = int(_env("CRTSH_TIMEOUT_SEC", "90"))
    crtsh_use_pg_fallback: bool = _env("CRTSH_USE_PG_FALLBACK", "true").lower() == "true"
    crtsh_pg_timeout_sec: int = int(_env("CRTSH_PG_TIMEOUT_SEC", "300"))
    crtsh_max_rows_per_domain: int = int(_env("CRTSH_MAX_ROWS", "20000"))

    # --- RIPEstat fair-use ----------------------------------------------
    ripestat_base_url: str = _env("RIPESTAT_BASE_URL", "https://stat.ripe.net/data/")
    ripestat_sourceapp: str = _env("RIPESTAT_SOURCEAPP", "ct-pipeline-student-project")
    ripestat_max_hosts_per_run: int = int(_env("RIPESTAT_MAX_HOSTS", "60"))
    ripestat_delay_sec: float = float(_env("RIPESTAT_DELAY_SEC", "1"))
    ripestat_refresh_hours: int = int(_env("RIPESTAT_REFRESH_HOURS", "24"))

    # --- Google CT ------------------------------------------------------
    ct_log_list_url: str = _env(
        "CT_LOG_LIST_URL", "https://www.gstatic.com/ct/log_list/v3/log_list.json")
    ct_operators: tuple = field(default_factory=lambda: tuple(
        _env("CT_OPERATORS", "Google,Cloudflare,DigiCert,Sectigo").split(",")))

    # --- misc -----------------------------------------------------------
    raw_retention_days: int = int(_env("RAW_RETENTION_DAYS", "7"))
    crtsh_replay_on_failure: bool = _env("CRTSH_REPLAY_ON_FAILURE", "true").lower() == "true"
    user_agent: str = _env(
        "HTTP_USER_AGENT",
        "ct-pipeline/1.0 (university data-engineering project; contact: team@example.edu)")

    @property
    def dsn(self) -> str:
        return (f"host={self.pg_host} port={self.pg_port} dbname={self.pg_db} "
                f"user={self.pg_user} password={self.pg_password}")


settings = Settings()
