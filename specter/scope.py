"""Scope enforcement. Hard gate for all active actions.

A host is in scope if it exactly equals, or is a subdomain of, any configured
scope host. Matching is done on the hostname only (port stripped).
"""
from __future__ import annotations

from urllib.parse import urlsplit


class ScopeError(Exception):
    """Raised when an action targets a host outside the allowlist."""


def _host_of(url_or_host: str) -> str:
    s = url_or_host.strip()
    if "://" in s:
        s = urlsplit(s).hostname or ""
    else:
        # strip any :port
        s = s.split("/")[0].split(":")[0]
    return s.lower().rstrip(".")


def matches_any(url_or_host: str, patterns: list[str]) -> bool:
    """True if the host equals or is a subdomain of any pattern."""
    host = _host_of(url_or_host)
    if not host:
        return False
    for allowed in patterns:
        a = allowed.lower().lstrip("*.").rstrip(".")
        if not a:
            continue
        if host == a or host.endswith("." + a):
            return True
    return False


def in_scope(url_or_host: str, scope_hosts: list[str]) -> bool:
    return matches_any(url_or_host, scope_hosts)


def require_in_scope(url_or_host: str, scope_hosts: list[str]) -> None:
    if not scope_hosts:
        raise ScopeError(
            "Scope is empty. Set an allowlist with `/scope add <host>` before any active test."
        )
    if not in_scope(url_or_host, scope_hosts):
        raise ScopeError(
            f"Target '{_host_of(url_or_host)}' is not in scope {scope_hosts}. Refusing."
        )
