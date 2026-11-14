"""Specter's own Certificate Authority.

Like Caido, Specter generates its own CA on first launch and stores it under
Specter's data dir (NOT the shared ~/.mitmproxy). The proxy is pointed at this
confdir, so every intercepted TLS host is signed by the Specter CA.

We use mitmproxy's own cert library so the CA is byte-for-byte what the proxy
engine expects. mitmproxy looks for '<confdir>/mitmproxy-ca.pem' on launch, so
that is the basename we generate; the certificate's subject is branded Specter.
"""
from __future__ import annotations

import shutil
from pathlib import Path

from . import config

CA_DIR = config.DATA_DIR / "ca"
# what mitmproxy expects to find in confdir:
CA_KEY_AND_CERT = CA_DIR / "mitmproxy-ca.pem"        # key + cert (proxy uses this)
CA_CERT_PEM = CA_DIR / "mitmproxy-ca-cert.pem"       # cert only (install this)
# a friendlier copy for the operator to install:
SPECTER_CERT = CA_DIR / "specter-ca.pem"

ORG = "Specter Proxy"
CN = "Specter Proxy CA"


def exists() -> bool:
    return CA_KEY_AND_CERT.exists() and CA_CERT_PEM.exists()


def ensure() -> dict:
    """Create the CA if absent. Returns status + install paths. Idempotent."""
    CA_DIR.mkdir(parents=True, exist_ok=True)
    created = False
    if not exists():
        from mitmproxy.certs import CertStore
        CertStore.create_store(CA_DIR, "mitmproxy", 2048, organization=ORG, cn=CN)
        created = True
    if CA_CERT_PEM.exists():
        shutil.copyfile(CA_CERT_PEM, SPECTER_CERT)
    return {
        "created": created,
        "ca_dir": str(CA_DIR),
        "install_cert": str(SPECTER_CERT),
        "confdir": str(CA_DIR),
    }


def install_instructions() -> str:
    from . import osenv
    return osenv.ca_trust_instructions(CA_DIR, SPECTER_CERT, CN)
