"""Pentest tool functions the agent can call.

Design rules:
  * PASSIVE tools (map, search, get, passive_scan, findings) never touch the
    network and are always allowed.
  * ACTIVE tools (replay, fuzz, multi_session_diff) send traffic. They are
    hard-gated: scope is enforced in code, and if settings.require_approval is
    on, ctx.approve(...) must return True or the action is refused.
Every active action is written to the audit log.
"""
from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass
from typing import Callable
from urllib.parse import urlencode, urlsplit, parse_qsl

from . import audit, db, scope
from .config import Settings
from .http_client import send


@dataclass
class ToolContext:
    settings: Settings
    # approve(summary, detail) -> bool. Set by the CLI; defaults to deny.
    approve: Callable[[str, str], bool] = lambda summary, detail: False


# ---------- helpers ----------

def _flow_url(row) -> str:
    q = f"?{row['query']}" if row["query"] else ""
    return f"{row['scheme']}://{row['host']}:{row['port']}{row['path']}{q}"


def _decode(b) -> str:
    if b is None:
        return ""
    if isinstance(b, bytes):
        return b.decode("utf-8", "replace")
    return str(b)


def _host_only(h: str) -> str:
    """Strip scheme and :port so a filter like '127.0.0.1:3000' matches stored
    host '127.0.0.1'. Flows store the bare hostname."""
    h = (h or "").strip()
    if "://" in h:
        h = h.split("://", 1)[1]
    h = h.split("/")[0]
    # strip :port but keep IPv6 bracket form intact
    if h.count(":") == 1:
        h = h.split(":")[0]
    return h


def _session_creds(name: str) -> dict:
    rows = db.query("SELECT * FROM sessions WHERE name=?", (name,))
    if not rows:
        return {}
    r = rows[0]
    h = {}
    if r["cookie"]:
        h["Cookie"] = r["cookie"]
    if r["auth"]:
        h["Authorization"] = r["auth"]
    return h


# ---------- passive tools ----------

def map_attack_surface(ctx: ToolContext, host: str | None = None) -> dict:
    """Summarize observed endpoints, params, methods, auth contexts, tech."""
    where, params = "", []
    if host:
        where = "WHERE host LIKE ?"
        params = [f"%{_host_only(host)}%"]
    rows = db.query(f"SELECT method,host,path,query,status,session,resp_headers "
                    f"FROM flows {where}", params)
    endpoints: dict[str, dict] = {}
    params_seen: set[str] = set()
    tech: set[str] = set()
    sessions: set[str] = set()
    for r in rows:
        key = f"{r['method']} {r['host']}{r['path']}"
        e = endpoints.setdefault(key, {"methods": set(), "statuses": set(), "params": set()})
        e["methods"].add(r["method"])
        if r["status"]:
            e["statuses"].add(r["status"])
        for k, _ in parse_qsl(r["query"] or ""):
            e["params"].add(k)
            params_seen.add(k)
        if r["session"]:
            sessions.add(r["session"])
        try:
            for hk, hv in json.loads(r["resp_headers"] or "[]"):
                if hk.lower() in ("server", "x-powered-by"):
                    tech.add(f"{hk}: {hv}")
        except Exception:
            pass
    # numeric/id-shaped path segments: IDOR candidates
    idor = sorted({f"{r['method']} {r['host']}{r['path']}"
                   for r in rows if re.search(r"/\d+(?:/|$)", r["path"])})
    out = {
        "endpoint_count": len(endpoints),
        "endpoints": [
            {"endpoint": k, "methods": sorted(v["methods"]),
             "statuses": sorted(v["statuses"]), "params": sorted(v["params"])}
            for k, v in sorted(endpoints.items())
        ][:200],
        "params_seen": sorted(params_seen),
        "tech": sorted(tech),
        "auth_sessions": sorted(sessions),
        "idor_candidates": idor[:100],
    }
    return out


def search_history(ctx: ToolContext, query: str = "", host: str = "",
                   method: str = "", status: int = 0, limit: int = 40) -> dict:
    """Search captured flows. `query` matches path/query/body substring."""
    sql = "SELECT id,ts,session,method,host,path,query,status,resp_len FROM flows WHERE 1=1"
    p: list = []
    if host:
        sql += " AND host LIKE ?"; p.append(f"%{_host_only(host)}%")
    if method:
        sql += " AND method=?"; p.append(method.upper())
    if status:
        sql += " AND status=?"; p.append(status)
    if query:
        sql += " AND (path LIKE ? OR query LIKE ? OR req_body LIKE ?)"
        p += [f"%{query}%", f"%{query}%", f"%{query}%".encode()]
    sql += " ORDER BY id DESC LIMIT ?"; p.append(limit)
    rows = db.query(sql, p)
    return {"count": len(rows), "flows": [
        {"id": r["id"], "session": r["session"], "method": r["method"],
         "host": r["host"], "path": r["path"], "status": r["status"],
         "resp_len": r["resp_len"]} for r in rows]}


def get_flow(ctx: ToolContext, flow_id: int, body_chars: int = 2000) -> dict:
    rows = db.query("SELECT * FROM flows WHERE id=?", (flow_id,))
    if not rows:
        return {"error": f"no flow {flow_id}"}
    r = rows[0]
    return {
        "id": r["id"], "session": r["session"], "method": r["method"],
        "url": _flow_url(r), "status": r["status"],
        "req_headers": json.loads(r["req_headers"] or "[]"),
        "req_body": _decode(r["req_body"])[:body_chars],
        "resp_headers": json.loads(r["resp_headers"] or "[]"),
        "resp_body": _decode(r["resp_body"])[:body_chars],
        "resp_len": r["resp_len"],
    }


SECRET_PATTERNS = [
    ("aws_key", r"AKIA[0-9A-Z]{16}"),
    ("jwt", r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    ("private_key", r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----"),
    ("bearer", r"(?i)bearer\s+[a-z0-9._-]{20,}"),
    ("api_key_kv", r"(?i)(api[_-]?key|secret|token)\"?\s*[:=]\s*\"?[A-Za-z0-9._-]{16,}"),
]
SEC_HEADERS = ["content-security-policy", "strict-transport-security",
               "x-content-type-options", "x-frame-options"]


def passive_scan(ctx: ToolContext, flow_id: int) -> dict:
    """Non-invasive checks on a stored flow: headers, cookies, reflection, secrets."""
    rows = db.query("SELECT * FROM flows WHERE id=?", (flow_id,))
    if not rows:
        return {"error": f"no flow {flow_id}"}
    r = rows[0]
    issues = []
    resp_headers = {k.lower(): v for k, v in json.loads(r["resp_headers"] or "[]")}
    body = _decode(r["resp_body"])

    for h in SEC_HEADERS:
        if h not in resp_headers:
            issues.append({"category": "headers", "severity": "low",
                           "detail": f"missing {h}"})
    for k, v in json.loads(r["resp_headers"] or "[]"):
        if k.lower() == "set-cookie":
            lv = v.lower()
            if "httponly" not in lv:
                issues.append({"category": "cookie", "severity": "low",
                               "detail": "cookie without HttpOnly"})
            if "secure" not in lv:
                issues.append({"category": "cookie", "severity": "low",
                               "detail": "cookie without Secure"})
    # reflected params -> XSS candidate
    for pk, pv in parse_qsl(r["query"] or ""):
        if pv and len(pv) >= 3 and pv in body:
            issues.append({"category": "reflection", "severity": "info",
                           "detail": f"param '{pk}' value reflected in response (XSS candidate)"})
    # secrets in response
    for name, pat in SECRET_PATTERNS:
        if re.search(pat, body):
            issues.append({"category": "secret", "severity": "high",
                           "detail": f"possible {name} in response body"})
    return {"flow_id": flow_id, "url": _flow_url(r), "issue_count": len(issues),
            "issues": issues}


def add_finding(ctx: ToolContext, title: str, severity: str, category: str = "",
                flow_id: int = 0, notes: str = "", extra_flows: list | None = None) -> dict:
    sev = severity.lower()
    if sev not in ("info", "low", "medium", "high", "critical"):
        return {"error": "severity must be info|low|medium|high|critical"}
    evidence = None
    if flow_id:
        rows = db.query("SELECT * FROM flows WHERE id=?", (flow_id,))
        if rows:
            r = rows[0]
            evidence = json.dumps({
                "flow_id": r["id"], "session": r["session"], "method": r["method"],
                "url": _flow_url(r), "status": r["status"],
                "req_headers": json.loads(r["req_headers"] or "[]"),
                "req_body": _decode(r["req_body"])[:2000],
                "resp_headers": json.loads(r["resp_headers"] or "[]"),
                "resp_body": _decode(r["resp_body"])[:2000],
            }, default=str)
    fid = db.execute(
        "INSERT INTO findings (ts,title,severity,category,flow_id,extra_flows,notes,evidence) "
        "VALUES (?,?,?,?,?,?,?,?)",
        (time.time(), title, sev, category, flow_id or None,
         json.dumps(extra_flows or []), notes, evidence))
    audit.log("finding_added", id=fid, title=title, severity=sev)
    return {"finding_id": fid, "title": title, "severity": sev}


def list_findings(ctx: ToolContext) -> dict:
    rows = db.query("SELECT id,title,severity,category,flow_id,status,notes FROM findings ORDER BY "
                    "CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 "
                    "WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, id")
    return {"count": len(rows), "findings": [dict(r) for r in rows]}


# ---------- active tools (scope + approval gated) ----------

def _gate(ctx: ToolContext, url: str, summary: str, detail: str) -> None:
    scope.require_in_scope(url, ctx.settings.scope_hosts)
    if ctx.settings.require_approval:
        if not ctx.approve(summary, detail):
            raise PermissionError(f"Action not approved by operator: {summary}")


def replay(ctx: ToolContext, flow_id: int, method: str = "", path: str = "",
           add_headers: dict | None = None, body: str | None = None,
           session: str = "") -> dict:
    """Resend a stored request, optionally modified. Active, scope+approval gated."""
    rows = db.query("SELECT * FROM flows WHERE id=?", (flow_id,))
    if not rows:
        return {"error": f"no flow {flow_id}"}
    r = rows[0]
    m = (method or r["method"]).upper()
    p = path or r["path"]
    q = f"?{r['query']}" if (r["query"] and not path) else ""
    url = f"{r['scheme']}://{r['host']}:{r['port']}{p}{q}"
    headers = {k: v for k, v in json.loads(r["req_headers"] or "[]")
               if k.lower() not in ("content-length", "host")}
    if session:
        headers.update(_session_creds(session))
    if add_headers:
        headers.update(add_headers)
    data = body.encode() if body is not None else (r["req_body"] or None)

    _gate(ctx, url, f"Replay {m} {url}",
          f"session={session or r['session']} headers={list((add_headers or {}).keys())}")
    res = send(m, url, headers, data)
    audit.log("replay", flow_id=flow_id, method=m, url=url, session=session,
              status=res.get("status"), ok=res.get("ok"))
    if res.get("ok"):
        nid = db.insert_flow(session=session or r["session"], method=m,
                             scheme=r["scheme"], host=r["host"], port=r["port"],
                             path=p, query=(r["query"] if not path else None),
                             req_headers=json.dumps(list(headers.items())),
                             req_body=data, status=res["status"],
                             resp_headers=json.dumps(list(res["headers"].items())),
                             resp_body=res["body"][:524288], resp_len=res["len"],
                             duration_ms=res["duration_ms"], source="replay")
        return {"new_flow_id": nid, "status": res["status"], "len": res["len"],
                "duration_ms": round(res["duration_ms"], 1)}
    return {"error": res.get("error")}


def multi_session_diff(ctx: ToolContext, flow_id: int,
                       sessions: list[str] | None = None) -> dict:
    """Replay one request under each auth context and diff status/length.

    The core authorization-testing engine: a low-priv or anonymous session
    getting a 200 of the same length as admin is a likely IDOR/broken-authz.
    """
    rows = db.query("SELECT * FROM flows WHERE id=?", (flow_id,))
    if not rows:
        return {"error": f"no flow {flow_id}"}
    r = rows[0]
    url = _flow_url(r)
    known = [row["name"] for row in db.query("SELECT name FROM sessions")]
    sessions = sessions or known
    if not sessions:
        return {"error": "no sessions defined; add with set_session_creds first"}
    _gate(ctx, url, f"Multi-session diff on {r['method']} {url}",
          f"sessions={sessions} ({len(sessions)} requests)")
    base_headers = {k: v for k, v in json.loads(r["req_headers"] or "[]")
                    if k.lower() not in ("content-length", "host", "cookie", "authorization")}
    results = []
    for s in sessions:
        headers = dict(base_headers)
        headers.update(_session_creds(s))
        res = send(r["method"], url, headers, r["req_body"] or None)
        audit.log("session_diff", flow_id=flow_id, session=s, url=url,
                  status=res.get("status"))
        results.append({"session": s, "status": res.get("status"),
                        "len": res.get("len"), "ok": res.get("ok"),
                        "error": res.get("error")})
    oks = [x for x in results if x.get("status")]
    flag = len({(x["status"], x["len"]) for x in oks}) == 1 and len(oks) > 1
    return {"url": url, "results": results,
            "authz_concern": flag,
            "note": "identical status+len across privilege levels suggests broken access control"
                    if flag else "responses differ across sessions (expected if authz works)"}


def fuzz(ctx: ToolContext, flow_id: int, param: str, wordlist: list[str],
         location: str = "query") -> dict:
    """Send the request repeatedly, substituting `param` with each word.

    location: 'query' (replace query param) or 'path' (append to path).
    Active, scope+approval gated, hard-capped by settings.fuzz_max_requests.
    """
    rows = db.query("SELECT * FROM flows WHERE id=?", (flow_id,))
    if not rows:
        return {"error": f"no flow {flow_id}"}
    r = rows[0]
    words = list(wordlist)[: ctx.settings.fuzz_max_requests]
    if len(wordlist) > ctx.settings.fuzz_max_requests:
        words_note = f"capped to {ctx.settings.fuzz_max_requests} of {len(wordlist)}"
    else:
        words_note = f"{len(words)} requests"
    base = f"{r['scheme']}://{r['host']}:{r['port']}{r['path']}"
    _gate(ctx, base, f"Fuzz {param} on {r['method']} {base}",
          f"{words_note}, location={location}")
    headers = {k: v for k, v in json.loads(r["req_headers"] or "[]")
               if k.lower() not in ("content-length", "host")}
    qs = dict(parse_qsl(r["query"] or ""))
    results = []
    for w in words:
        if location == "query":
            qs[param] = w
            url = f"{base}?{urlencode(qs)}"
        else:  # path
            url = f"{base.rstrip('/')}/{w}"
        res = send(r["method"], url, headers, r["req_body"] or None)
        results.append({"word": w, "status": res.get("status"), "len": res.get("len")})
    audit.log("fuzz", flow_id=flow_id, param=param, count=len(results), base=base)
    # surface outliers: statuses/lengths that differ from the most common
    from collections import Counter
    common_status = Counter(x["status"] for x in results).most_common(1)
    common_len = Counter(x["len"] for x in results).most_common(1)
    cs = common_status[0][0] if common_status else None
    cl = common_len[0][0] if common_len else None
    outliers = [x for x in results if x["status"] != cs or x["len"] != cl]
    return {"sent": len(results), "baseline": {"status": cs, "len": cl},
            "outlier_count": len(outliers), "outliers": outliers[:50]}


def set_session_creds(ctx: ToolContext, name: str, cookie: str = "",
                      auth: str = "", note: str = "") -> dict:
    """Define/update an auth context (e.g. 'admin','user','anon') for diffing."""
    db.execute(
        "INSERT INTO sessions (name,note,cookie,auth,created) VALUES (?,?,?,?,?) "
        "ON CONFLICT(name) DO UPDATE SET cookie=excluded.cookie, auth=excluded.auth, "
        "note=excluded.note",
        (name, note, cookie or None, auth or None, time.time()))
    audit.log("session_set", name=name, has_cookie=bool(cookie), has_auth=bool(auth))
    return {"session": name, "ok": True}


# registry: name -> (func, is_active)
REGISTRY = {
    "map_attack_surface": (map_attack_surface, False),
    "search_history": (search_history, False),
    "get_flow": (get_flow, False),
    "passive_scan": (passive_scan, False),
    "add_finding": (add_finding, False),
    "list_findings": (list_findings, False),
    "set_session_creds": (set_session_creds, False),
    "replay": (replay, True),
    "multi_session_diff": (multi_session_diff, True),
    "fuzz": (fuzz, True),
}
