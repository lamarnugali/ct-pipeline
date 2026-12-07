"""Unit tests for the transformation + validation layer (no DB / network)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "collector"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from ctpipeline.transform import ca_family, parse_dn, transform_crtsh  # noqa: E402
import synthetic  # noqa: E402

DOMAIN = "uqu.edu.sa"


def test_parse_dn_handles_quoted_commas():
    d = parse_dn('C=US, O="DigiCert, Inc.", CN=DigiCert Global G2')
    assert d == {"C": "US", "O": "DigiCert, Inc.", "CN": "DigiCert Global G2"}


def test_ca_family_mapping():
    assert ca_family("Let's Encrypt", "R3") == "Let's Encrypt"
    assert ca_family("DigiCert, Inc.", "x") == "DigiCert"
    assert ca_family("The USERTRUST Network", None) == "Sectigo"
    assert ca_family("Unknown CA Ltd", None) == "Unknown CA Ltd"


def test_transform_cleans_and_flattens():
    recs = synthetic.crtsh_records(DOMAIN, n=80)
    b = transform_crtsh(recs, DOMAIN)
    checks = {e.check for e in b.dq}

    # rejected: bad date, bad serial, reversed dates
    assert b.rejected == 3
    # precert/leaf merged -> unique (issuer, serial)
    assert not b.certificates.duplicated(["crtsh_ca_id", "serial_number"]).any()
    assert "precert_leaf_duplicate_merged" in checks
    assert "duplicate_crtsh_id" in checks
    # flattening / normalisation
    hosts = set(b.hostnames["hostname"])
    assert f"www.{DOMAIN}" in hosts                       # upper-case + trailing dot fixed
    assert all(h == DOMAIN or h.endswith("." + DOMAIN) for h in hosts)
    assert not any("@" in h for h in hosts)               # e-mail identities dropped
    assert "non_hostname_identity_email" in checks
    assert "out_of_scope_san" in checks
    assert "invalid_hostname_syntax" in checks
    # bridge only references known certs / hosts
    assert set(b.cert_hostnames["cert_id"]) <= set(b.certificates["cert_id"])
    assert set(b.cert_hostnames["hostname"]) <= hosts
    # wildcard flag
    assert b.hostnames.loc[b.hostnames.hostname == f"*.{DOMAIN}", "is_wildcard"].all()


def test_empty_payload():
    b = transform_crtsh([], DOMAIN)
    assert b.fetched == 0 and b.certificates.empty and b.hostnames.empty
