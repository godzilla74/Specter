"""mitmproxy addon: records every flow into SQLite.

Run with:
    mitmdump -s specter/capture.py --listen-host 127.0.0.1 -p 8080

Set the active auth-session label from the Specter CLI; the addon reads it
from a small sidecar file so you can switch contexts (admin/user/anon) while
browsing without restarting the proxy.
"""
from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

# mitmproxy loads this file as a standalone script (no package context), so make
# the project root importable and use absolute imports. Works both as
# `mitmdump -s specter/capture.py` and as `from specter import capture`.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from specter import config, db, scope

# exclude list is hot-reloaded from config.json so UI/CLI edits take effect
# without restarting the proxy
_cfg_cache = {"mtime": 0.0, "excludes": []}


def _excludes() -> list:
    try:
        m = config.CONFIG_PATH.stat().st_mtime
    except OSError:
        return _cfg_cache["excludes"]
    if m != _cfg_cache["mtime"]:
        _cfg_cache["mtime"] = m
        try:
            _cfg_cache["excludes"] = config.Settings.load().exclude_hosts
        except Exception:
            pass
    return _cfg_cache["excludes"]

_SESSION_FILE = config.DATA_DIR / "active_session"

# bodies larger than this are truncated in storage to keep the db sane
MAX_BODY = 512 * 1024


def _active_session() -> str | None:
    try:
        v = _SESSION_FILE.read_text().strip()
        return v or None
    except Exception:
        return None


def _headers_json(headers) -> str:
    return json.dumps([[k, v] for k, v in headers.items()])


class SpecterCapture:
    def __init__(self) -> None:
        db.init()

    def response(self, flow) -> None:
        try:
            req = flow.request
            resp = flow.response
            if scope.matches_any(req.host, _excludes()):
                return  # background noise, dropped before storage
            start = getattr(flow.request, "timestamp_start", None)
            end = getattr(flow.response, "timestamp_end", None)
            dur = (end - start) * 1000 if (start and end) else None
            body = resp.raw_content or b""
            db.insert_flow(
                ts=time.time(),
                session=_active_session(),
                method=req.method,
                scheme=req.scheme,
                host=req.host,
                port=req.port,
                path=req.path.split("?")[0],
                query=req.query and str(req.query) or None,
                req_headers=_headers_json(req.headers),
                req_body=(req.raw_content or b"")[:MAX_BODY],
                status=resp.status_code,
                resp_headers=_headers_json(resp.headers),
                resp_body=body[:MAX_BODY],
                resp_len=len(body),
                duration_ms=dur,
                source="proxy",
            )
        except Exception as e:  # never kill the proxy over a logging error
            print(f"[specter] capture error: {e}")


addons = [SpecterCapture()]
