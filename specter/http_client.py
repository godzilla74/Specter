"""Minimal HTTP sender for replay/fuzz. Stdlib only, does NOT use the proxy.

Returns a dict the rest of Specter can store and reason over.
"""
from __future__ import annotations

import json
import ssl
import time
import urllib.request
import urllib.error

_CTX = ssl.create_default_context()
_CTX.check_hostname = False
_CTX.verify_mode = ssl.CERT_NONE  # pentest targets often have self-signed certs


def send(method: str, url: str, headers: dict[str, str] | None = None,
         body: bytes | None = None, timeout: float = 20.0) -> dict:
    headers = headers or {}
    req = urllib.request.Request(url=url, method=method.upper(),
                                 data=body, headers=headers)
    start = time.time()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=_CTX) as r:
            raw = r.read()
            return {
                "ok": True,
                "status": r.status,
                "headers": dict(r.headers.items()),
                "body": raw,
                "len": len(raw),
                "duration_ms": (time.time() - start) * 1000,
            }
    except urllib.error.HTTPError as e:
        raw = e.read()
        return {
            "ok": True,
            "status": e.code,
            "headers": dict(e.headers.items()) if e.headers else {},
            "body": raw,
            "len": len(raw),
            "duration_ms": (time.time() - start) * 1000,
        }
    except Exception as e:
        return {"ok": False, "error": str(e), "duration_ms": (time.time() - start) * 1000}
