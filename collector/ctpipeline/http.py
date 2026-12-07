"""Polite HTTP client: identifiable User-Agent, retries with exponential back-off,
and honouring Retry-After on 429/503 (fair use of public APIs)."""
from __future__ import annotations

import logging
import time

import requests

from .config import settings

log = logging.getLogger(__name__)

RETRY_STATUS = {429, 500, 502, 503, 504}


class FetchError(RuntimeError):
    def __init__(self, msg: str, status: int | None = None):
        super().__init__(msg)
        self.status = status


_session = requests.Session()
_session.headers.update({"User-Agent": settings.user_agent, "Accept": "application/json"})


def get_json(url: str, params: dict | None = None, timeout: int = 30,
             retries: int = 3, backoff: float = 5.0):
    """GET a URL and return (json, http_status). Raises FetchError after retries."""
    last_status = None
    for attempt in range(1, retries + 1):
        try:
            resp = _session.get(url, params=params, timeout=timeout)
            last_status = resp.status_code
            if resp.status_code == 200:
                return resp.json(), 200
            if resp.status_code in RETRY_STATUS:
                wait = float(resp.headers.get("Retry-After", backoff * 2 ** (attempt - 1)))
                log.warning("HTTP %s from %s (attempt %d/%d) – sleeping %.0fs",
                            resp.status_code, url, attempt, retries, wait)
                time.sleep(min(wait, 120))
                continue
            raise FetchError(f"HTTP {resp.status_code} from {url}", resp.status_code)
        except (requests.Timeout, requests.ConnectionError) as exc:
            wait = backoff * 2 ** (attempt - 1)
            log.warning("%s on %s (attempt %d/%d) – sleeping %.0fs",
                        type(exc).__name__, url, attempt, retries, wait)
            time.sleep(wait)
        except ValueError as exc:  # invalid JSON (crt.sh sometimes returns HTML)
            raise FetchError(f"Invalid JSON from {url}: {exc}", last_status) from exc
    raise FetchError(f"Giving up on {url} after {retries} attempts", last_status)
