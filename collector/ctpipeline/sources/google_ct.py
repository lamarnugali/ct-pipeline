"""EXTRACT — Google Certificate Transparency log list + Signed Tree Heads (RFC 6962).

1. https://www.gstatic.com/ct/log_list/v3/log_list.json
   Google's authoritative list of CT logs trusted by Chrome
   (nested: operators[] -> logs[] -> state{} / temporal_interval{}).
2. For every RFC-6962 log of the selected operators that is `usable`:
   GET <log url>/ct/v1/get-sth  -> {tree_size, timestamp(ms), sha256_root_hash, ...}

Each STH is a cryptographically signed snapshot of how many entries the log
holds; storing them every 15 minutes gives a time series of global
certificate-issuance volume.
"""
from __future__ import annotations

import logging

from ..config import settings
from ..http import get_json

log = logging.getLogger(__name__)


def fetch_log_list():
    data, status = get_json(settings.ct_log_list_url, timeout=30)
    return data, status


def fetch_sth(log_url: str):
    url = log_url.rstrip("/") + "/ct/v1/get-sth"
    data, status = get_json(url, timeout=20, retries=2, backoff=3)
    return data, status
