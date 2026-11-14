"""Specter configuration and scope state.

Scope is the single most important safety primitive. Every active action
(replay, fuzz) is checked against scope in code, not in the prompt, so a
local model cannot talk its way past it.
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field, asdict
from pathlib import Path

DATA_DIR = Path(os.environ.get("SPECTER_DATA", Path.home() / ".specter"))
DATA_DIR.mkdir(parents=True, exist_ok=True)

DB_PATH = DATA_DIR / "specter.db"
AUDIT_PATH = DATA_DIR / "audit.log"
CONFIG_PATH = DATA_DIR / "config.json"

# mitmproxy listen address
PROXY_HOST = os.environ.get("SPECTER_PROXY_HOST", "127.0.0.1")
PROXY_PORT = int(os.environ.get("SPECTER_PROXY_PORT", "8080"))

# Ollama
OLLAMA_HOST = os.environ.get("OLLAMA_HOST", "http://127.0.0.1:11434")
OLLAMA_MODEL = os.environ.get("SPECTER_MODEL", "qwen2.5:14b")
# seconds to wait for a single model inference before giving up
OLLAMA_TIMEOUT = float(os.environ.get("SPECTER_LLM_TIMEOUT", "240"))

# SecLists / external wordlists root (e.g. a cloned SecLists repo).
SECLISTS_PATH = os.environ.get("SPECTER_SECLISTS", "")


@dataclass
class Settings:
    """Mutable runtime settings, persisted to config.json."""

    # Scope: request hosts must match one of these suffixes to be actively tested.
    # Empty list means "nothing in scope" -> all active actions refused.
    scope_hosts: list[str] = field(default_factory=list)

    # Capture noise filter: flows whose host matches one of these are dropped at
    # capture time and never stored. Browsers (esp. Firefox/Chrome) and Google
    # spray background telemetry that would otherwise bury the real target.
    exclude_hosts: list[str] = field(default_factory=lambda: [
        "mozilla.org", "mozilla.net", "mozilla.com", "firefox.com",
        "services.mozilla.com", "detectportal.firefox.com", "mozaws.net",
        "google.com", "googleapis.com", "gstatic.com", "googleusercontent.com",
        "gvt1.com", "gvt2.com", "google-analytics.com", "doubleclick.net",
        "safebrowsing.googleapis.com", "clients2.google.com",
        "firefox-portal-detection.com", "mozilla-ohttp.fastly-edge.com",
    ])

    # Require human approval before any active (state-touching) action.
    require_approval: bool = True

    # Auto-triage: passively scan new flows and raise high-signal findings.
    auto_triage: bool = False

    # ReAct text protocol for chat-only models that lack native tool-calling.
    react_mode: bool = False

    # Spider defaults (used when the agent does not specify).
    spider_depth: int = 2
    spider_max_pages: int = 60

    # HTTP methods considered "safe" for replay without extra warning.
    safe_methods: list[str] = field(default_factory=lambda: ["GET", "HEAD", "OPTIONS"])

    # Max requests a single fuzz run may send (belt-and-suspenders rate guard).
    fuzz_max_requests: int = 500

    # Filesystem path to a SecLists checkout (or any wordlist tree). Empty =
    # autodiscover common locations. Lets the fuzzer/crawler load big lists.
    seclists_path: str = SECLISTS_PATH

    # Model override
    model: str = OLLAMA_MODEL

    @classmethod
    def load(cls) -> "Settings":
        if CONFIG_PATH.exists():
            try:
                data = json.loads(CONFIG_PATH.read_text())
                return cls(**{k: v for k, v in data.items() if k in cls.__dataclass_fields__})
            except Exception:
                pass
        return cls()

    def save(self) -> None:
        CONFIG_PATH.write_text(json.dumps(asdict(self), indent=2))
