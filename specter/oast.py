"""Out-of-band interaction (OAST) via a public callback service, so SSRF and
other blind vulns can be confirmed against real external targets without running
your own server. Default provider: webhook.site (HTTP(S) callbacks, no signup).
"""
from __future__ import annotations

import json
import os

from .http_client import send

BASE = os.environ.get("SPECTER_OAST_BASE", "https://webhook.site")


def create() -> dict:
    """Create a fresh callback URL. Returns {url, token}."""
    r = send("POST", f"{BASE}/token", {"Content-Type": "application/json"}, b"{}")
    if not r.get("ok"):
        raise RuntimeError(f"could not reach OAST service: {r.get('error') or r.get('status')}")
    uuid = json.loads(r["body"])["uuid"]
    return {"url": f"{BASE}/{uuid}", "token": uuid}


def poll(token: str) -> list:
    """Return recorded interactions (requests) for a token, newest first."""
    r = send("GET", f"{BASE}/token/{token}/requests?sorting=newest&per_page=50")
    if not r.get("ok"):
        return []
    try:
        data = json.loads(r["body"])
    except Exception:
        return []
    out = []
    for req in data.get("data", []):
        out.append({"ip": req.get("ip"), "method": req.get("method"),
                    "url": req.get("url"), "created_at": req.get("created_at"),
                    "user_agent": (req.get("headers") or {}).get("user-agent")})
    return out
