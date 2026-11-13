"""Append-only audit log. Every active action and every approval is recorded.

This is both a safety control and the evidence trail that feeds reports.
"""
from __future__ import annotations

import json
import time
from pathlib import Path

from . import config


def log(event: str, **fields) -> None:
    rec = {"ts": time.time(), "iso": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "event": event}
    rec.update(fields)
    line = json.dumps(rec, default=str)
    with open(config.AUDIT_PATH, "a") as fh:
        fh.write(line + "\n")


def tail(n: int = 50) -> list[dict]:
    p = Path(config.AUDIT_PATH)
    if not p.exists():
        return []
    lines = p.read_text().splitlines()[-n:]
    out = []
    for ln in lines:
        try:
            out.append(json.loads(ln))
        except Exception:
            continue
    return out
