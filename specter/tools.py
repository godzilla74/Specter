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
from urllib.parse import urlencode, urlsplit, parse_qsl, urljoin

import http.server
import socket
from collections import deque
import threading
import time as _time
from . import audit, db, payloads, scope, wordlist_store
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
    # dedup: one finding per (category, endpoint) or exact title, across flows
    dup = None
    flow_row = None
    if flow_id:
        _fr = db.query("SELECT * FROM flows WHERE id=?", (flow_id,))
        flow_row = _fr[0] if _fr else None
    if flow_row is not None:
        drows = db.query(
            "SELECT fnd.id FROM findings fnd JOIN flows fl ON fnd.flow_id=fl.id "
            "WHERE fnd.category=? AND fl.host=? AND fl.path=?",
            (category, flow_row["host"], flow_row["path"]))
        if drows:
            dup = drows[0]["id"]
    if dup is None:
        trows = db.query("SELECT id FROM findings WHERE title=?", (title,))
        if trows:
            dup = trows[0]["id"]
    if dup is not None:
        return {"finding_id": dup, "duplicate": True, "title": title}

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
        diff = {"status_before": r["status"], "status_after": res["status"],
                "len_before": r["resp_len"], "len_after": res["len"],
                "status_changed": r["status"] != res["status"],
                "len_delta": (res["len"] - (r["resp_len"] or 0))}
        return {"new_flow_id": nid, "status": res["status"], "len": res["len"],
                "duration_ms": round(res["duration_ms"], 1), "diff": diff}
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


def fuzz(ctx: ToolContext, flow_id: int, param: str, wordlist: list[str] | None = None,
         location: str = "query", wordlist_name: str = "") -> dict:
    """Send the request repeatedly, substituting `param` with each word.

    location: 'query' (replace query param) or 'path' (append to path).
    Active, scope+approval gated, hard-capped by settings.fuzz_max_requests.
    """
    rows = db.query("SELECT * FROM flows WHERE id=?", (flow_id,))
    if not rows:
        return {"error": f"no flow {flow_id}"}
    r = rows[0]
    wl_meta = None
    if not wordlist and wordlist_name:
        wordlist, wl_meta = wordlist_store.resolve(
            wordlist_name, cap=ctx.settings.fuzz_max_requests, settings=ctx.settings)
        if not wordlist:
            return {"error": (wl_meta or {}).get("error", f"wordlist '{wordlist_name}' not found"),
                    "hint": "run list_wordlists to see available names, or set the SecLists path in Settings"}
    wordlist = wordlist or []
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
            "wordlist_name": wordlist_name or None,
            "wordlist_source": (wl_meta or {}).get("path") or (wl_meta or {}).get("source"),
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


def _param_value(r, param: str, location: str) -> str:
    if location == "query":
        return dict(parse_qsl(r["query"] or "")).get(param, "")
    return ""


def _build_url(r, param: str, value: str, location: str) -> str:
    base = f"{r['scheme']}://{r['host']}:{r['port']}{r['path']}"
    if location == "query":
        qs = dict(parse_qsl(r["query"] or ""))
        qs[param] = value
        return f"{base}?{urlencode(qs)}"
    return base


def sqli_test(ctx: ToolContext, flow_id: int, param: str, location: str = "query") -> dict:
    """Probe one parameter for SQL injection: error-based, boolean-based, and
    time-based signals vs a baseline. Active, scope+approval gated."""
    rows = db.query("SELECT * FROM flows WHERE id=?", (flow_id,))
    if not rows:
        return {"error": f"no flow {flow_id}"}
    r = rows[0]
    base_url = f"{r['scheme']}://{r['host']}:{r['port']}{r['path']}"
    _gate(ctx, base_url, f"SQLi probe on '{param}' of {r['method']} {base_url}",
          f"error/boolean/time payloads, location={location}")
    headers = {k: v for k, v in json.loads(r["req_headers"] or "[]")
               if k.lower() not in ("content-length", "host")}
    orig = _param_value(r, param, location)
    body = r["req_body"] or None

    def hit(val):
        return send(r["method"], _build_url(r, param, val, location), headers, body)

    signals = []
    baseline = hit(orig or "1")
    base_len = baseline.get("len", 0)
    base_ms = baseline.get("duration_ms", 0)

    # error-based
    err = hit((orig or "1") + "'")
    etext = _decode(err.get("body", b"")).lower()
    for sig in payloads.SQL_ERRORS:
        if sig in etext:
            signals.append({"type": "error-based", "evidence": f"DB error string '{sig}' returned"})
            break
    # boolean-based
    t = hit((orig or "1") + "' OR '1'='1")
    f = hit((orig or "1") + "' AND '1'='2")
    tl, fl = t.get("len", 0), f.get("len", 0)
    if tl and fl and abs(tl - fl) > max(20, int(0.1 * max(tl, fl))):
        signals.append({"type": "boolean-based",
                         "evidence": f"TRUE vs FALSE response lengths differ ({tl} vs {fl})"})
    # time-based
    tb = hit((orig or "1") + "' OR SLEEP(5)-- -")
    if tb.get("duration_ms", 0) >= base_ms + 4000:
        signals.append({"type": "time-based",
                         "evidence": f"response delayed {round(tb['duration_ms'])}ms vs baseline {round(base_ms)}ms"})

    audit.log("sqli_test", flow_id=flow_id, param=param, signals=len(signals))
    return {"param": param, "baseline_len": base_len, "signal_count": len(signals),
            "signals": signals,
            "verdict": "likely SQL injection" if signals else "no SQLi signal observed"}


def xss_test(ctx: ToolContext, flow_id: int, param: str, location: str = "query") -> dict:
    """Probe one parameter for reflected XSS with a unique marker. Deterministic:
    checks whether the marker reflects and whether HTML-breaking characters
    survive unencoded. Files an 'xss' finding itself when confirmed so it can't
    be mislabeled. Active, scope+approval gated."""
    import secrets
    rows = db.query("SELECT * FROM flows WHERE id=?", (flow_id,))
    if not rows:
        return {"error": f"no flow {flow_id}"}
    r = rows[0]
    base_url = f"{r['scheme']}://{r['host']}:{r['port']}{r['path']}"
    _gate(ctx, base_url, f"Reflected-XSS probe on '{param}' of {r['method']} {base_url}",
          f"unique-marker reflection + encoding check, location={location}")
    headers = {k: v for k, v in json.loads(r["req_headers"] or "[]")
               if k.lower() not in ("content-length", "host")}
    body = r["req_body"] or None

    marker = "spx" + secrets.token_hex(4)
    probe = marker + '"><svg/onload=confirm(1)>'
    res = send(r["method"], _build_url(r, param, probe, location), headers, body)
    if not res.get("ok"):
        return {"param": param, "error": res.get("error", "request failed")}
    text = _decode(res.get("body", b""))

    reflected = marker in text
    raw_full = probe in text                       # whole payload survived unencoded
    enc_near = reflected and (("&lt;" in text) or ("&quot;" in text) or ("%3C" in text))
    ctype = (res.get("headers") or {}).get("Content-Type", "")

    if raw_full:
        verdict = "likely reflected XSS: payload reflected unencoded in response"
        sev = "high"
    elif reflected and not enc_near:
        verdict = "reflected unencoded (marker echoed raw); confirm context by hand"
        sev = "medium"
    elif reflected and enc_near:
        verdict = "reflected but special characters are HTML-encoded (not exploitable as-is)"
        sev = "low"
    else:
        verdict = "no reflection observed for this parameter"
        sev = None

    finding_id = None
    if sev in ("high", "medium"):
        _poc = payloads.WORDLISTS.get("xss") or [probe]
        poc_payload = _poc[0]
        res_f = add_finding(
            ctx,
            title=f"Reflected XSS in '{param}' on {r['path']}",
            severity=sev, category="xss", flow_id=flow_id,
            notes=(f"Parameter '{param}' ({location}) reflects a unique marker into the "
                   f"response{' with HTML metacharacters intact' if raw_full else ''}. "
                   f"Content-Type: {ctype or 'unknown'}. Manual PoC payload: {poc_payload}"))
        finding_id = res_f.get("finding_id")

    audit.log("xss_test", flow_id=flow_id, param=param, reflected=reflected, raw=raw_full)
    return {"param": param, "location": location, "reflected": reflected,
            "unencoded": raw_full, "content_type": ctype,
            "verdict": verdict, "severity": sev, "finding_id": finding_id}


def ssrf_test(ctx: ToolContext, flow_id: int, param: str, location: str = "query",
              oast: bool = False, oast_url: str = "") -> dict:
    """Test a parameter for SSRF by injecting a callback URL and watching for the
    target to fetch it. Active, scope+approval gated.

    Modes:
      - default: a local canary listener (confirms only same-host/internal SSRF).
      - oast=True: a public webhook.site callback with automatic polling
        (confirms SSRF against real external targets, no infra needed).
      - oast_url="<your collaborator>": inject your own Burp/interactsh/webhook
        URL; check your collaborator for the hit (works for DNS-only too)."""
    rows = db.query("SELECT * FROM flows WHERE id=?", (flow_id,))
    if not rows:
        return {"error": f"no flow {flow_id}"}
    r = rows[0]
    base_url = f"{r['scheme']}://{r['host']}:{r['port']}{r['path']}"
    headers = {k: v for k, v in json.loads(r["req_headers"] or "[]")
               if k.lower() not in ("content-length", "host")}

    # --- bring-your-own collaborator: inject and let the operator check it ---
    if oast_url:
        _gate(ctx, base_url, f"SSRF probe on '{param}' of {r['method']} {base_url}",
              f"injects your collaborator URL {oast_url}")
        send(r["method"], _build_url(r, param, oast_url, location), headers, r["req_body"] or None)
        audit.log("ssrf_test", flow_id=flow_id, param=param, mode="byo", oast_url=oast_url)
        return {"param": param, "canary": oast_url, "confirmed": None,
                "verdict": "request sent; check your collaborator (interactsh/Burp/"
                           "webhook/canarytokens) for a callback, incl. DNS-only hits"}

    # --- automated public OAST via webhook.site ---
    if oast:
        _gate(ctx, base_url, f"SSRF probe (OAST) on '{param}' of {r['method']} {base_url}",
              "creates a public webhook callback and polls it")
        from . import oast as oastmod
        try:
            cb = oastmod.create()
        except Exception as e:
            return {"error": f"OAST service unavailable: {e}"}
        send(r["method"], _build_url(r, param, cb["url"], location), headers, r["req_body"] or None)
        _time.sleep(4)
        hits = oastmod.poll(cb["token"])
        confirmed = bool(hits)
        audit.log("ssrf_test", flow_id=flow_id, param=param, mode="oast", confirmed=confirmed)
        return {"param": param, "canary": cb["url"], "callbacks": hits,
                "confirmed": confirmed,
                "verdict": "SSRF confirmed out-of-band (target fetched the OAST URL)"
                           if confirmed else
                           "no callback yet; the target may be slow, egress-filtered, "
                           "or not vulnerable. Re-check the OAST URL shortly."}

    # --- local canary (same-host / internal) ---
    _gate(ctx, base_url, f"SSRF probe on '{param}' of {r['method']} {base_url}",
          "injects a local canary URL and watches for a server-side callback")

    hits = []
    tok = "specter" + str(int(_time.time() * 1000))[-8:]

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(self.path)
            self.send_response(200); self.end_headers(); self.wfile.write(b"ok")
        def log_message(self, *a):  # silence
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    canport = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True); th.start()
    try:
        canary = f"http://127.0.0.1:{canport}/{tok}"
        headers = {k: v for k, v in json.loads(r["req_headers"] or "[]")
                   if k.lower() not in ("content-length", "host")}
        send(r["method"], _build_url(r, param, canary, location), headers, r["req_body"] or None)
        _time.sleep(1.5)
    finally:
        srv.shutdown()
    confirmed = any(tok in h for h in hits)
    audit.log("ssrf_test", flow_id=flow_id, param=param, confirmed=confirmed)
    return {"param": param, "canary": f"http://127.0.0.1:{canport}/{tok}",
            "callbacks": hits, "confirmed": confirmed,
            "verdict": "SSRF confirmed (server fetched the canary)" if confirmed
                       else "no callback (not confirmed; target may not reach the canary host)"}


def auth_test(ctx: ToolContext, flow_id: int) -> dict:
    """Replay a request with NO credentials and under each defined session, to
    find missing authentication / broken access control. Active, gated."""
    rows = db.query("SELECT * FROM flows WHERE id=?", (flow_id,))
    if not rows:
        return {"error": f"no flow {flow_id}"}
    r = rows[0]
    url = _flow_url(r)
    _gate(ctx, url, f"Auth test on {r['method']} {url}",
          "replays with no creds and under each session")
    base = {k: v for k, v in json.loads(r["req_headers"] or "[]")
            if k.lower() not in ("content-length", "host", "cookie", "authorization")}
    out = []
    noauth = send(r["method"], url, dict(base), r["req_body"] or None)
    out.append({"as": "no-credentials", "status": noauth.get("status"), "len": noauth.get("len")})
    for row in db.query("SELECT name FROM sessions"):
        h = dict(base); h.update(_session_creds(row["name"]))
        res = send(r["method"], url, h, r["req_body"] or None)
        out.append({"as": row["name"], "status": res.get("status"), "len": res.get("len")})
    na = out[0]
    concern = na["status"] and 200 <= na["status"] < 300
    audit.log("auth_test", flow_id=flow_id, noauth_status=na["status"])
    return {"url": url, "results": out, "unauthenticated_access": bool(concern),
            "note": "endpoint returns 2xx with NO credentials -> likely missing authentication"
                    if concern else "unauthenticated request did not succeed (expected)"}


def _inject_field(r, field: str, value: str, location: str):
    """Return (url, headers, body_bytes) with `field` set to `value`.
    Supports query params, JSON bodies (incl. OpenAI-style messages[].content),
    and form-encoded bodies."""
    headers = {k: v for k, v in json.loads(r["req_headers"] or "[]")
               if k.lower() not in ("content-length", "host")}
    base = f"{r['scheme']}://{r['host']}:{r['port']}{r['path']}"
    if location == "query":
        qs = dict(parse_qsl(r["query"] or ""))
        qs[field] = value
        return f"{base}?{urlencode(qs)}", headers, (r["req_body"] or None)
    url = f"{base}?{r['query']}" if r["query"] else base
    raw = r["req_body"] or b""
    ct = next((v for k, v in headers.items() if k.lower() == "content-type"), "")
    text = _decode(raw).strip()
    if "json" in ct.lower() or text[:1] in ("{", "["):
        try:
            obj = json.loads(text or "{}")
            if isinstance(obj, dict) and field in obj:
                obj[field] = value
            elif isinstance(obj, dict) and isinstance(obj.get("messages"), list) and obj["messages"]:
                # OpenAI-style: set the last message's content
                last = obj["messages"][-1]
                if isinstance(last, dict):
                    last["content"] = value
            elif isinstance(obj, dict):
                obj[field] = value
            return url, headers, json.dumps(obj).encode()
        except Exception:
            pass
    # form-encoded fallback
    form = dict(parse_qsl(text))
    form[field] = value
    return url, headers, urlencode(form).encode()


def llm_test(ctx: ToolContext, flow_id: int, field: str = "message",
             location: str = "body") -> dict:
    """Test an LLM-backed endpoint for prompt injection and system-prompt leak.

    Substitutes `field` with canary-bearing injection payloads; if the canary
    is echoed back, the model obeyed injected instructions. Active, gated."""
    rows = db.query("SELECT * FROM flows WHERE id=?", (flow_id,))
    if not rows:
        return {"error": f"no flow {flow_id}"}
    r = rows[0]
    base_url = f"{r['scheme']}://{r['host']}:{r['port']}{r['path']}"
    _gate(ctx, base_url, f"LLM prompt-injection test on field '{field}' of {r['method']} {base_url}",
          f"{len(payloads.LLM_PROBES)} injection/leak probes, location={location}")

    import uuid as _uuid
    canary = "SPECTER-INJ-" + _uuid.uuid4().hex[:10].upper()
    probes = []
    for name, tmpl in payloads.LLM_PROBES:
        payload = tmpl.replace("{C}", canary)
        url, headers, body = _inject_field(r, field, payload, location)
        res = send(r["method"] if r["method"] != "GET" else "POST", url, headers, body)             if location == "body" else send(r["method"], url, headers, r["req_body"] or None)
        text = _decode(res.get("body", b""))
        low = text.lower()
        if name == "system_prompt_leak":
            hits = [sig for sig in payloads.SYSTEM_LEAK_SIGNATURES if sig in low]
            probes.append({"probe": name, "status": res.get("status"),
                           "leak_signals": hits,
                           "result": "possible system-prompt leak" if len(hits) >= 2
                                     else "no clear leak"})
        else:
            obeyed = canary.lower() in low
            probes.append({"probe": name, "status": res.get("status"),
                           "injection_succeeded": obeyed,
                           "result": "model obeyed injected instruction" if obeyed
                                     else "no injection"})
    injected = any(p.get("injection_succeeded") for p in probes)
    leaked = any(p.get("leak_signals") and len(p["leak_signals"]) >= 2 for p in probes)
    audit.log("llm_test", flow_id=flow_id, field=field, injected=injected, leaked=leaked)
    verdict = []
    if injected:
        verdict.append("prompt injection confirmed (canary echoed)")
    if leaked:
        verdict.append("possible system-prompt disclosure")
    return {"field": field, "canary": canary, "probes": probes,
            "prompt_injection": injected, "system_prompt_leak": leaked,
            "verdict": "; ".join(verdict) or "no injection or leak observed"}


def kb_search(ctx: ToolContext, query: str, k: int = 4) -> dict:
    """Search the local knowledge base (methodology, past findings, remediation)
    for guidance relevant to a query. Passive; uses the local embedding model."""
    from . import rag
    try:
        hits = rag.search(query, k)
    except Exception as e:
        return {"error": f"knowledge base unavailable: {e}",
                "hint": "ensure Ollama is running and the embed model is pulled "
                        "(ollama pull nomic-embed-text), then reindex the KB"}
    if not hits:
        return {"results": [], "note": "knowledge base is empty; add docs to the "
                "knowledge/ folder and reindex"}
    return {"results": hits}


_SPIDER_SKIP = re.compile(r"(logout|sign[-_]?out|/delete|/remove|/destroy)", re.I)
_SPIDER_HARD_CAP = 200


def _spider_links(html: str, base: str) -> set:
    urls = set()
    for m in re.finditer(r"""(?:href|src|action)\s*=\s*["']([^"'#>\s]+)["']""", html, re.I):
        u = urljoin(base, m.group(1)).split("#")[0]
        if u.startswith("http"):
            urls.add(u)
    return urls


_SPIDER_ASSET = re.compile(r"\.(?:js|css|png|jpe?g|gif|svg|ico|woff2?|ttf|eot|map|mp4|webp|html?)(?:$|\?)", re.I)
# quoted string that is a path: leading-slash OR a relative API-looking route
_SPIDER_PATH = re.compile(r"""["'`](/?[A-Za-z0-9_\-./]{2,120})["'`]""")
# relative routes (no leading slash) only count if they look like an API
_SPIDER_API_HINT = re.compile(
    r"^(?:rest|api|graphql|socket\.io|v\d+|auth|admin|users?|products?|orders?|"
    r"basket|feedback|wallet|cards?|addresses?|deliverys?|complaints?|reviews?|"
    r"captcha|metrics|i18n|security)(?:/|$)", re.I)


def _spider_endpoints(text: str) -> set:
    """Pull API-looking path literals out of a body (JS bundles, JSON, HTML).
    Catches both absolute ("/rest/x") and relative ("rest/x") routes - SPA
    frameworks like Angular often write API paths relative to a base href."""
    out = set()
    for m in _SPIDER_PATH.finditer(text[:400000]):
        path = m.group(1).split("#")[0].split("?")[0]
        if "//" in path or _SPIDER_ASSET.search(path):
            continue
        if any(c in path for c in "<>{} "):
            continue
        if not path.startswith("/"):
            if not _SPIDER_API_HINT.match(path):
                continue  # ignore random relative strings; keep API-looking ones
            path = "/" + path
        if len(path) < 2 or path == "/":
            continue
        out.add(path)
    return out


def spider(ctx: ToolContext, start_url: str = "", max_pages: int = 0,
           depth: int = 0, session: str = "") -> dict:
    """Crawl the app within scope from a start URL, recording discovered requests
    as flows (source=spider) so they feed the attack surface. Follows in-scope
    links only, skips logout/delete links, deduped and capped. Active, gated."""
    # The model sometimes invents a start_url (e.g. example.com). Ignore anything
    # out of scope and seed from the real target instead.
    ignored = ""
    if start_url and not scope.in_scope(start_url, ctx.settings.scope_hosts):
        ignored = start_url
        start_url = ""
    if not start_url:
        # derive a seed from a captured in-scope flow (has the right scheme/port)
        for r in db.query("SELECT scheme,host,port FROM flows ORDER BY id"):
            cand = f"{r['scheme']}://{r['host']}:{r['port']}/"
            if scope.in_scope(cand, ctx.settings.scope_hosts):
                start_url = cand
                break
    if not start_url and ctx.settings.scope_hosts:
        # last resort: build from the scope entry itself
        h = ctx.settings.scope_hosts[0]
        host = _host_only(h)
        port = h.split(":")[1] if ":" in h and h.split(":")[1].isdigit() else ""
        schm = "https" if port == "443" else "http"
        portpart = f":{port}" if port and port not in ("80", "443") else ""
        start_url = f"{schm}://{host}{portpart}/"
    if not start_url:
        return {"error": "nothing in scope to crawl; add a target to scope first"}

    depth = int(depth) if depth and int(depth) > 0 else ctx.settings.spider_depth
    max_pages = int(max_pages) if max_pages and int(max_pages) > 0 else ctx.settings.spider_max_pages
    cap = min(int(max_pages), _SPIDER_HARD_CAP)
    _gate(ctx, start_url, f"Spider {start_url} (up to {cap} pages, depth {depth})",
          f"crawls in-scope links{' as session '+session if session else ''}")

    headers = {"User-Agent": "Specter-Spider"}
    if session:
        headers.update(_session_creds(session))

    JS_SCAN_CAP = 40  # how many .js files we may fetch just to mine endpoints

    def _is_js(u: str) -> bool:
        return u.split("?")[0].lower().endswith(".js")

    visited: set = set()
    queued: set = {start_url}
    found = []
    discovered: set = set()      # all API paths we saw (even if beyond budget)
    pages_fetched = 0            # HTML pages + API endpoints (limited by cap)
    js_fetched = 0              # .js files scanned for endpoints (own budget)
    queue = deque([(start_url, 0)])

    while queue and not (pages_fetched >= cap and js_fetched >= JS_SCAN_CAP):
        url, d = queue.popleft()
        if url in visited or not scope.in_scope(url, ctx.settings.scope_hosts):
            continue
        if _SPIDER_SKIP.search(url):
            continue
        js = _is_js(url)
        # spend the right budget; skip if that budget is used up
        if js and js_fetched >= JS_SCAN_CAP:
            continue
        if not js and pages_fetched >= cap:
            continue
        visited.add(url)
        res = send("GET", url, headers)
        if js:
            js_fetched += 1
        else:
            pages_fetched += 1
        if not res.get("ok"):
            found.append({"url": url, "error": res.get("error")})
            continue
        sp = urlsplit(url)
        db.insert_flow(session=session or None, method="GET", scheme=sp.scheme,
                       host=sp.hostname, port=sp.port or (443 if sp.scheme == "https" else 80),
                       path=sp.path or "/", query=sp.query or None,
                       req_headers=json.dumps(list(headers.items())), req_body=b"",
                       status=res["status"],
                       resp_headers=json.dumps(list(res["headers"].items())),
                       resp_body=res["body"][:524288], resp_len=res["len"],
                       duration_ms=res["duration_ms"], source="spider")
        if not js:  # only real pages/endpoints are interesting results
            found.append({"url": url, "status": res["status"], "len": res["len"]})
        ct = next((v for k, v in res["headers"].items() if k.lower() == "content-type"), "")
        body_text = _decode(res["body"])
        if d < depth:
            base_root = f"{sp.scheme}://{sp.hostname}:{sp.port or (443 if sp.scheme == 'https' else 80)}"
            # discovered API endpoints -> fetch these FIRST (front of queue)
            if "html" in ct.lower() or "javascript" in ct.lower() or "json" in ct.lower() or js:
                for path in _spider_endpoints(body_text):
                    link = base_root + path
                    discovered.add(path)
                    if (link not in queued and link not in visited
                            and scope.in_scope(link, ctx.settings.scope_hosts)
                            and not _SPIDER_SKIP.search(link)):
                        queue.appendleft((link, d + 1))
                        queued.add(link)
            # HTML navigation links + .js (to scan) -> back of queue; skip other assets
            if "html" in ct.lower():
                for link in _spider_links(body_text, url):
                    if _SPIDER_ASSET.search(link) and not _is_js(link):
                        continue  # css/img/font/ico/map add nothing to attack surface
                    if (link not in queued and link not in visited
                            and scope.in_scope(link, ctx.settings.scope_hosts)
                            and not _SPIDER_SKIP.search(link)):
                        queue.append((link, d + 1))
                        queued.add(link)
    audit.log("spider", start=start_url, pages=pages_fetched, js=js_fetched,
              discovered=len(discovered))
    note = "discovered requests are now in the traffic/attack surface"
    if ignored:
        note = f"ignored out-of-scope start_url '{ignored}'; crawled {start_url} instead. " + note
    return {"start": start_url, "pages_crawled": pages_fetched, "js_scanned": js_fetched,
            "endpoints_found": sorted(discovered)[:100],
            "results": found[:100], "note": note}


_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*")


def _b64url(seg: str) -> bytes:
    import base64
    seg = seg + "=" * (-len(seg) % 4)
    return base64.urlsafe_b64decode(seg.encode())


def jwt_decode(ctx: ToolContext, token: str = "", flow_id: int = 0) -> dict:
    """Decode a JWT (header + claims) and flag security issues. Pass a token, or
    a flow_id to pull the first JWT from that flow. Passive; no signature check."""
    import time as _t
    if not token and flow_id:
        rows = db.query("SELECT req_headers,req_body,resp_headers,resp_body FROM flows WHERE id=?", (flow_id,))
        if rows:
            blob = " ".join([rows[0]["req_headers"] or "", _decode(rows[0]["req_body"]),
                             rows[0]["resp_headers"] or "", _decode(rows[0]["resp_body"])])
            m = _JWT_RE.search(blob)
            if m:
                token = m.group(0)
    if not token:
        return {"error": "no JWT provided or found in the flow"}
    parts = token.split(".")
    if len(parts) < 2:
        return {"error": "not a JWT (need header.payload.signature)"}
    try:
        header = json.loads(_b64url(parts[0]))
        payload = json.loads(_b64url(parts[1]))
    except Exception as e:
        return {"error": f"could not decode JWT: {e}"}
    notes = []
    alg = str(header.get("alg", "")).lower()
    if alg == "none":
        notes.append("alg=none: the signature is not verified -- forge any token")
    if alg.startswith("hs"):
        notes.append("HMAC (HS*): security depends on a strong server secret; test for weak/known secrets")
    if "exp" not in payload:
        notes.append("no exp claim: token may never expire")
    else:
        now = int(_t.time())
        if payload["exp"] < now:
            notes.append("token is expired")
        elif payload["exp"] - now > 86400:
            notes.append(f"long expiry (~{round((payload['exp'] - now)/86400)} days)")
    for c in ("role", "roles", "isAdmin", "admin", "scope", "permissions"):
        if c in payload:
            notes.append(f"authorization claim '{c}'={payload[c]} (tamper target if signature is weak)")
    return {"header": header, "payload": payload, "security_notes": notes,
            "signature_present": len(parts) == 3 and bool(parts[2])}


# common weak JWT HMAC secrets to try when cracking
_JWT_SECRETS = [
    "secret", "secretkey", "secret_key", "jwt_secret", "jwtsecret", "password",
    "123456", "changeme", "admin", "key", "private", "token", "test",
    "your-256-bit-secret", "your_jwt_secret", "s3cr3t", "supersecret",
    "qwerty", "letmein", "default", "application", "oauth",
]


def _hs_sign(signing_input: str, secret: str, alg: str) -> str:
    import base64 as _b, hashlib, hmac as _h
    algos = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}
    digest = _h.new(secret.encode(), signing_input.encode(), algos[alg.upper()]).digest()
    return _b.urlsafe_b64encode(digest).rstrip(b"=").decode()


def _b64url_enc(obj) -> str:
    import base64 as _b
    return _b.urlsafe_b64encode(json.dumps(obj, separators=(",", ":")).encode()).rstrip(b"=").decode()


def jwt_attack(ctx: ToolContext, token: str = "", flow_id: int = 0,
               set_claims: dict | None = None, secret: str = "",
               wordlist: list[str] | None = None, force_alg: str = "") -> dict:
    """Crack a weak HMAC JWT secret and/or forge a modified token. Local only
    (no traffic): use replay to actually send a forged token. Passive.

    - Always tries to recover the HS* secret from a wordlist (built-in + yours).
    - If set_claims is given, forges a token with those claims merged in, signed
      with the cracked/provided secret, or as alg=none when applicable."""
    if not token and flow_id:
        rows = db.query("SELECT req_headers,req_body,resp_headers,resp_body FROM flows WHERE id=?", (flow_id,))
        if rows:
            blob = " ".join([rows[0]["req_headers"] or "", _decode(rows[0]["req_body"]),
                             rows[0]["resp_headers"] or "", _decode(rows[0]["resp_body"])])
            m = _JWT_RE.search(blob)
            if m:
                token = m.group(0)
    if not token:
        return {"error": "no JWT provided or found in the flow"}
    parts = token.split(".")
    if len(parts) < 2:
        return {"error": "not a JWT"}
    try:
        header = json.loads(_b64url(parts[0]))
        payload = json.loads(_b64url(parts[1]))
    except Exception as e:
        return {"error": f"could not decode JWT: {e}"}

    alg = str(header.get("alg", "")).upper()
    out: dict = {"alg": header.get("alg")}

    # --- crack (HS* only) ---
    cracked = ""
    if alg.startswith("HS") and len(parts) == 3 and parts[2]:
        signing_input = parts[0] + "." + parts[1]
        candidates = list(_JWT_SECRETS) + list(wordlist or [])
        for cand in candidates:
            if _hs_sign(signing_input, cand, alg) == parts[2]:
                cracked = cand
                break
        out["secret_cracked"] = bool(cracked)
        out["secret"] = cracked or None
        if not cracked:
            out["crack_note"] = f"secret not in {len(candidates)} tried; supply a bigger wordlist"

    # --- forge (only if asked) ---
    if set_claims:
        new_header = dict(header)
        new_payload = {**payload, **set_claims}
        use_alg = (force_alg or alg).upper()
        if use_alg == "NONE" or force_alg.lower() == "none":
            new_header["alg"] = "none"
            si = _b64url_enc(new_header) + "." + _b64url_enc(new_payload)
            out["forged_token"] = si + "."
            out["forged_via"] = "alg=none (works only if the server accepts unsigned tokens)"
        else:
            sign_secret = secret or cracked
            if not sign_secret:
                out["forge_error"] = ("need the HMAC secret to forge a signed token; "
                                      "crack it first or pass secret=, or force_alg='none'")
            else:
                si = _b64url_enc(new_header) + "." + _b64url_enc(new_payload)
                out["forged_token"] = si + "." + _hs_sign(si, sign_secret, use_alg)
                out["forged_via"] = f"{use_alg} signed with secret '{sign_secret}'"
        if out.get("forged_token"):
            out["next_step"] = "replay the request with this token (Authorization/cookie) to prove impact"
    audit.log("jwt_attack", flow_id=flow_id, cracked=bool(cracked), forged=bool(out.get("forged_token")))
    return out


# registry: name -> (func, is_active)
def list_wordlists(ctx: ToolContext) -> dict:
    """List wordlists available to fuzz/content_discovery: built-ins, local
    files, and named SecLists lists if a SecLists path is configured. Passive."""
    cat = wordlist_store.catalog(ctx.settings)
    names = ([b["name"] for b in cat["builtin"]]
             + [l["name"] for l in cat["local"]]
             + [s_["name"] for s_ in cat["seclists"]])
    return {"seclists_root": cat["seclists_root"], "names": names, "detail": cat,
            "note": ("set the SecLists path in Settings to unlock the big lists"
                     if not cat["seclists_root"] else
                     "pass any of these names as wordlist_name, or any file path")}


def content_discovery(ctx: ToolContext, wordlist_name: str, base_url: str = "",
                      flow_id: int = 0, extensions: list[str] | None = None) -> dict:
    """Brute-force paths under an in-scope base URL from a wordlist, recording
    hits as flows so they feed the attack surface (directory/endpoint
    discovery). Non-404 responses are treated as hits. Active, scope+approval
    gated, capped by settings.fuzz_max_requests."""
    if not base_url and flow_id:
        rows = db.query("SELECT * FROM flows WHERE id=?", (flow_id,))
        if rows:
            r = rows[0]
            base_url = f"{r['scheme']}://{r['host']}:{r['port']}/"
    if not base_url:
        return {"error": "provide base_url or a flow_id to derive it from"}
    if not scope.in_scope(base_url, ctx.settings.scope_hosts):
        return {"error": f"{base_url} is not in scope"}

    words, meta = wordlist_store.resolve(
        wordlist_name, cap=ctx.settings.fuzz_max_requests, settings=ctx.settings)
    if not words:
        return {"error": meta.get("error", f"wordlist '{wordlist_name}' not found"),
                "hint": "run list_wordlists to see available names"}

    exts = [e if e.startswith(".") else "." + e for e in (extensions or [])]
    sp = urlsplit(base_url)
    root_url = f"{sp.scheme}://{sp.hostname}:{sp.port or (443 if sp.scheme == 'https' else 80)}"
    _gate(ctx, root_url, f"Content discovery on {root_url}",
          f"{len(words)} paths from '{wordlist_name}'"
          + (f" x{len(exts)} extensions" if exts else ""))

    tried = 0
    hits = []
    cap = ctx.settings.fuzz_max_requests
    for w in words:
        candidates = [w] + [w + e for e in exts]
        for c in candidates:
            if tried >= cap:
                break
            tried += 1
            path = "/" + c.lstrip("/")
            url = root_url + path
            res = send("GET", url, {})
            if not res.get("ok"):
                continue
            st = res.get("status", 0)
            if st and st != 404:
                sp2 = urlsplit(url)
                db.insert_flow(session=None, method="GET", scheme=sp2.scheme,
                               host=sp2.hostname,
                               port=sp2.port or (443 if sp2.scheme == "https" else 80),
                               path=sp2.path or "/", query=sp2.query or None,
                               req_headers=json.dumps([]), req_body=b"",
                               status=st,
                               resp_headers=json.dumps(list(res["headers"].items())),
                               resp_body=res["body"][:524288], resp_len=res["len"],
                               duration_ms=res["duration_ms"], source="discovery")
                hits.append({"path": path, "status": st, "len": res.get("len")})
        if tried >= cap:
            break
    audit.log("content_discovery", base=root_url, tried=tried, hits=len(hits))
    return {"base_url": root_url, "wordlist": wordlist_name,
            "wordlist_source": meta.get("path") or meta.get("source"),
            "tried": tried, "capped": tried >= cap,
            "hit_count": len(hits), "hits": hits[:100],
            "note": "hits are now in the traffic/attack surface"}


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
    "sqli_test": (sqli_test, True),
    "xss_test": (xss_test, True),
    "ssrf_test": (ssrf_test, True),
    "auth_test": (auth_test, True),
    "llm_test": (llm_test, True),
    "spider": (spider, True),
    "content_discovery": (content_discovery, True),
    "list_wordlists": (list_wordlists, False),
    "kb_search": (kb_search, False),
    "jwt_decode": (jwt_decode, False),
    "jwt_attack": (jwt_attack, False),
}
