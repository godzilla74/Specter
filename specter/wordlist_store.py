"""Wordlist resolution for the fuzzer and crawler.

Resolves a wordlist *name* to a list of words from three sources, in order:
  1. built-in payload lists in payloads.WORDLISTS (small, curated)
  2. files under the local specter/wordlists/ directory (*.txt)
  3. a SecLists-style tree pointed at by settings.seclists_path (or env /
     autodiscovery) - resolved by relative path OR by basename search.

Big SecLists files are read line-by-line and capped, never slurped whole.
Lines that are blank or start with '#' are skipped.
"""
from __future__ import annotations

import os
from pathlib import Path

from . import payloads

# Local lists that ship with Specter.
LOCAL_DIR = Path(__file__).parent / "wordlists"

# Common places a SecLists checkout lands, checked when no path is configured.
_AUTODISCOVER = [
    "~/SecLists", "~/seclists", "~/tools/SecLists", "~/Tools/SecLists",
    "~/Downloads/SecLists", "~/Code/SecLists", "~/opt/SecLists",
    "/usr/share/seclists", "/usr/share/wordlists/seclists",
    "/opt/SecLists", "/snap/seclists/current",
]

# Friendly name -> relative path inside a SecLists tree, for the ones people
# reach for most. Only those that actually exist on disk are surfaced.
_SECLISTS_CATALOG = {
    "dirs-common": "Discovery/Web-Content/common.txt",
    "dirs-small": "Discovery/Web-Content/directory-list-2.3-small.txt",
    "dirs-medium": "Discovery/Web-Content/directory-list-2.3-medium.txt",
    "raft-dirs": "Discovery/Web-Content/raft-medium-directories.txt",
    "raft-files": "Discovery/Web-Content/raft-medium-files.txt",
    "api-endpoints": "Discovery/Web-Content/api/api-endpoints.txt",
    "api-common": "Discovery/Web-Content/api/common_paths.txt",
    "params": "Discovery/Web-Content/burp-parameter-names.txt",
    "xss": "Fuzzing/XSS/XSS-Jhaddix.txt",
    "sqli": "Fuzzing/SQLi/Generic-SQLi.txt",
    "lfi": "Fuzzing/LFI/LFI-Jhaddix.txt",
    "usernames": "Usernames/top-usernames-shortlist.txt",
    "passwords": "Passwords/Common-Credentials/10-million-password-list-top-1000.txt",
}

_READ_CAP = 20000  # hard ceiling on lines read from any one file


def root(settings=None) -> Path | None:
    """The active SecLists root: configured path, else first autodiscovered."""
    configured = getattr(settings, "seclists_path", "") if settings else ""
    if not configured:
        configured = os.environ.get("SPECTER_SECLISTS", "")
    if configured:
        p = Path(configured).expanduser()
        return p if p.is_dir() else None
    for cand in _AUTODISCOVER:
        p = Path(cand).expanduser()
        if p.is_dir():
            return p
    return None


def _read_file(path: Path, cap: int) -> list[str]:
    words: list[str] = []
    try:
        with path.open("r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                w = line.strip()
                if not w or w.startswith("#"):
                    continue
                words.append(w)
                if len(words) >= cap:
                    break
    except OSError:
        return []
    return words


def _find_file(name: str, settings=None) -> Path | None:
    """Resolve a name to a file path: catalog alias, local dir, or SecLists."""
    r = root(settings)
    # catalog alias
    if name in _SECLISTS_CATALOG and r is not None:
        p = r / _SECLISTS_CATALOG[name]
        if p.is_file():
            return p
    # absolute / user path
    pp = Path(name).expanduser()
    if pp.is_file():
        return pp
    # relative to SecLists root
    if r is not None:
        rel = r / name
        if rel.is_file():
            return rel
    # local wordlists dir, by name or name.txt
    for cand in (LOCAL_DIR / name, LOCAL_DIR / f"{name}.txt"):
        if cand.is_file():
            return cand
    # last resort: basename search under SecLists (first match wins)
    if r is not None:
        base = os.path.basename(name)
        if base:
            for found in r.rglob(base):
                if found.is_file():
                    return found
    return None


def resolve(name: str, cap: int = _READ_CAP, settings=None) -> tuple[list[str], dict]:
    """Return (words, meta). meta.source is 'builtin' | 'file' | 'none'."""
    cap = max(1, min(int(cap or _READ_CAP), _READ_CAP))
    if name in payloads.WORDLISTS:
        words = list(payloads.WORDLISTS[name])[:cap]
        return words, {"source": "builtin", "name": name, "count": len(words)}
    path = _find_file(name, settings)
    if path is not None:
        words = _read_file(path, cap)
        return words, {"source": "file", "name": name, "path": str(path),
                       "count": len(words),
                       "capped": len(words) >= cap}
    return [], {"source": "none", "name": name, "count": 0,
                "error": f"wordlist '{name}' not found"}


def catalog(settings=None) -> dict:
    """What's available to pick from, for the UI and the agent."""
    r = root(settings)
    builtins = [{"name": k, "count": len(v), "source": "builtin"}
                for k, v in payloads.WORDLISTS.items()]
    local = []
    if LOCAL_DIR.is_dir():
        for f in sorted(LOCAL_DIR.glob("*.txt")):
            local.append({"name": f.stem, "path": str(f), "source": "local"})
    seclists = []
    if r is not None:
        for alias, rel in _SECLISTS_CATALOG.items():
            p = r / rel
            if p.is_file():
                try:
                    kb = round(p.stat().st_size / 1024)
                except OSError:
                    kb = None
                seclists.append({"name": alias, "path": rel, "size_kb": kb,
                                 "source": "seclists"})
    return {"seclists_root": str(r) if r else None,
            "builtin": builtins, "local": local, "seclists": seclists}
