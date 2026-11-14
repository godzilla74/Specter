"""Specter local web server: the UI backend.

Wraps the same Agent and tools the CLI uses. The browser is the UI; everything
runs locally. Chat and approvals flow over a WebSocket so an active action can
raise a modal and block until you decide. Traffic and findings are polled over
REST.

Run:  python specter.py --web      (or: uvicorn specter.server:app)
"""
from __future__ import annotations

import asyncio
import threading
from pathlib import Path
from uuid import uuid4

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, JSONResponse, Response
from pydantic import BaseModel

from . import audit, ca, config, db, knowledge, osenv, proxy_ctl, rag, report, wordlist_store
from .agent import Agent
from .tools import ToolContext, list_findings

STATIC = Path(__file__).parent / "static"
SETTINGS = config.Settings.load()

app = FastAPI(title="Specter")


@app.on_event("startup")
def _startup() -> None:
    db.init()
    ca.ensure()


# ---------- REST ----------

@app.get("/", response_class=HTMLResponse)
def index() -> str:
    return (STATIC / "index.html").read_text()


@app.get("/api/readiness")
def readiness() -> dict:
    px = proxy_ctl.status()
    nflows = db.query("SELECT count(*) c FROM flows")[0]["c"]
    nsess = db.query("SELECT count(*) c FROM sessions")[0]["c"]
    return {
        "proxy": px["running"],
        "ca": ca.exists(),
        "scope": len(SETTINGS.scope_hosts) > 0,
        "sessions": nsess,
        "capturing": nflows > 0,
        "flow_count": nflows,
    }


@app.post("/api/proxy/start")
def proxy_start() -> dict:
    return proxy_ctl.start()


@app.post("/api/proxy/stop")
def proxy_stop() -> dict:
    return proxy_ctl.stop()


@app.get("/api/proxy/status")
def proxy_status() -> dict:
    return proxy_ctl.status()


@app.get("/api/report")
def report_html() -> Response:
    target = ", ".join(SETTINGS.scope_hosts)
    body = report.build(target)
    return Response(content=body, media_type="text/html",
                    headers={"Content-Disposition": "inline; filename=specter-report.html"})


@app.get("/api/explain/{category}")
def explain(category: str) -> dict:
    return knowledge.explain(category)


@app.get("/api/models")
def models() -> dict:
    try:
        import ollama
        data = ollama.Client(host=config.OLLAMA_HOST).list()
        raw = data.get("models") if isinstance(data, dict) else getattr(data, "models", [])
        names = []
        for m in raw or []:
            n = (m.get("model") or m.get("name")) if isinstance(m, dict) else \
                (getattr(m, "model", None) or getattr(m, "name", None))
            if n:
                names.append(n)
        return {"models": names, "current": SETTINGS.model}
    except Exception as e:
        return {"models": [], "current": SETTINGS.model, "error": str(e)}


class ModelBody(BaseModel):
    model: str


@app.post("/api/model")
def set_model(body: ModelBody) -> dict:
    SETTINGS.model = body.model
    SETTINGS.save()
    return {"model": SETTINGS.model}


@app.get("/api/kb/stats")
def kb_stats() -> dict:
    return rag.stats()


@app.post("/api/kb/reindex")
def kb_reindex() -> dict:
    try:
        return {"ok": True, **rag.reindex()}
    except Exception as e:
        return {"ok": False, "error": str(e),
                "hint": "start Ollama and run: ollama pull " + rag.EMBED_MODEL}


class KbNote(BaseModel):
    title: str
    text: str


@app.post("/api/kb/add")
def kb_add(body: KbNote) -> dict:
    try:
        return {"ok": True, **rag.add_note(body.title, body.text)}
    except Exception as e:
        return {"ok": False, "error": str(e),
                "hint": "start Ollama and run: ollama pull " + rag.EMBED_MODEL}


class KbFromFinding(BaseModel):
    finding_id: int


@app.post("/api/kb/add_finding")
def kb_add_finding(body: KbFromFinding) -> dict:
    import json as _json
    rows = db.query("SELECT * FROM findings WHERE id=?", (body.finding_id,))
    if not rows:
        return {"ok": False, "error": f"no finding {body.finding_id}"}
    r = rows[0]
    k = knowledge.explain(r["category"])
    ev = _json.loads(r["evidence"]) if r["evidence"] else {}
    text = (f"Severity: {r['severity']} | Category: {r['category']}\n\n"
            f"What it is: {k['what']}\n\nWhy it matters: {k['why']}\n\n"
            f"How to confirm: {k['confirm']}\n\nHow to fix: {k['fix']}\n\n"
            f"Evidence: {ev.get('method','')} {ev.get('url','')} (status {ev.get('status','')})\n\n"
            f"Notes: {r['notes'] or ''}")
    try:
        return {"ok": True, **rag.add_note(f"Finding: {r['title']}", text)}
    except Exception as e:
        return {"ok": False, "error": str(e),
                "hint": "start Ollama and run: ollama pull " + rag.EMBED_MODEL}


@app.get("/api/state")
def state() -> dict:
    return {
        "scope": SETTINGS.scope_hosts,
        "exclude": SETTINGS.exclude_hosts,
        "require_approval": SETTINGS.require_approval,
        "auto_triage": SETTINGS.auto_triage,
        "react_mode": SETTINGS.react_mode,
        "spider_depth": SETTINGS.spider_depth,
        "spider_max_pages": SETTINGS.spider_max_pages,
        "model": SETTINGS.model,
        "seclists_path": SETTINGS.seclists_path,
        "proxy": f"{config.PROXY_HOST}:{config.PROXY_PORT}",
        "active_session": _read_label(),
        "proxy_cmd": (f"mitmdump -s specter/capture.py --set confdir='{ca.CA_DIR}' "
                      f"--listen-host {config.PROXY_HOST} -p {config.PROXY_PORT}"),
        "browser_cmd": osenv.chrome_launch_cmd(config.DATA_DIR, config.PROXY_HOST, config.PROXY_PORT),
        "platform": osenv.system(),
    }


class ScopeBody(BaseModel):
    action: str  # add | rm
    host: str


@app.post("/api/scope")
def scope_edit(body: ScopeBody) -> dict:
    if body.action == "add" and body.host and body.host not in SETTINGS.scope_hosts:
        SETTINGS.scope_hosts.append(body.host)
        audit.log("scope_add", host=body.host)
    elif body.action == "rm":
        SETTINGS.scope_hosts = [h for h in SETTINGS.scope_hosts if h != body.host]
        audit.log("scope_rm", host=body.host)
    SETTINGS.save()
    return {"scope": SETTINGS.scope_hosts}


class ExcludeBody(BaseModel):
    action: str  # add | rm
    host: str


@app.post("/api/exclude")
def exclude_edit(body: ExcludeBody) -> dict:
    if body.action == "add" and body.host and body.host not in SETTINGS.exclude_hosts:
        SETTINGS.exclude_hosts.append(body.host)
    elif body.action == "rm":
        SETTINGS.exclude_hosts = [h for h in SETTINGS.exclude_hosts if h != body.host]
    SETTINGS.save()
    audit.log("exclude_edit", action=body.action, host=body.host)
    return {"exclude": SETTINGS.exclude_hosts}


class ClearBody(BaseModel):
    flows: bool = True
    findings: bool = False


@app.post("/api/clear")
def clear(body: ClearBody) -> dict:
    conn = db.connect()
    nf = nfind = 0
    with conn:
        if body.findings:
            nfind = conn.execute("DELETE FROM findings").rowcount
        if body.flows:
            if body.findings:
                nf = conn.execute("DELETE FROM flows").rowcount
            else:
                # keep flows that back a finding so evidence + diff stay usable
                nf = conn.execute(
                    "DELETE FROM flows WHERE id NOT IN "
                    "(SELECT flow_id FROM findings WHERE flow_id IS NOT NULL)").rowcount
        kept = conn.execute("SELECT count(*) FROM flows").fetchone()[0]
    conn.close()
    audit.log("clear", flows=nf, findings=nfind, kept=kept)
    return {"cleared_flows": nf, "cleared_findings": nfind, "kept_flows": kept}


class ApprovalBody(BaseModel):
    require_approval: bool


@app.post("/api/approval")
def approval_edit(body: ApprovalBody) -> dict:
    SETTINGS.require_approval = body.require_approval
    SETTINGS.save()
    return {"require_approval": SETTINGS.require_approval}


class AutoTriageBody(BaseModel):
    on: bool


@app.post("/api/auto_triage")
def auto_triage_toggle(body: AutoTriageBody) -> dict:
    SETTINGS.auto_triage = body.on
    SETTINGS.save()
    return {"auto_triage": SETTINGS.auto_triage}


class ReactBody(BaseModel):
    on: bool


@app.post("/api/react")
def react_toggle(body: ReactBody) -> dict:
    SETTINGS.react_mode = body.on
    SETTINGS.save()
    return {"react_mode": SETTINGS.react_mode}


class SpiderConfig(BaseModel):
    depth: int | None = None
    max_pages: int | None = None


@app.post("/api/spider_config")
def spider_config(body: SpiderConfig) -> dict:
    if body.depth is not None:
        SETTINGS.spider_depth = max(1, min(int(body.depth), 6))
    if body.max_pages is not None:
        SETTINGS.spider_max_pages = max(1, min(int(body.max_pages), 200))
    SETTINGS.save()
    return {"spider_depth": SETTINGS.spider_depth, "spider_max_pages": SETTINGS.spider_max_pages}


@app.get("/api/wordlists")
def wordlists() -> dict:
    return wordlist_store.catalog(SETTINGS)


class SecListsBody(BaseModel):
    path: str = ""


@app.post("/api/seclists")
def seclists_set(body: SecListsBody) -> dict:
    SETTINGS.seclists_path = (body.path or "").strip()
    SETTINGS.save()
    audit.log("seclists_path", path=SETTINGS.seclists_path)
    cat = wordlist_store.catalog(SETTINGS)
    return {"seclists_path": SETTINGS.seclists_path,
            "resolved_root": cat["seclists_root"],
            "seclists_count": len(cat["seclists"])}


# incremental: only scan flows we have not seen yet this process
_last_triaged = {"id": 0}


@app.post("/api/triage")
def triage() -> dict:
    import re
    from .tools import passive_scan, add_finding
    ctx = ToolContext(settings=SETTINGS)
    existing = {r["title"] for r in db.query("SELECT title FROM findings")}
    rows = db.query("SELECT id,host,path,method,query,req_body FROM flows WHERE id > ? ORDER BY id",
                    (_last_triaged["id"],))
    created = 0
    import json as _json
    from urllib.parse import parse_qsl as _pq
    LLM_FIELDS = {"prompt", "message", "messages", "input", "question", "query", "text", "content"}
    for r in rows:
        _last_triaged["id"] = max(_last_triaged["id"], r["id"])
        # LLM-backed endpoint heuristic
        fields = set()
        body = (r["req_body"] or b"")
        try:
            btxt = body.decode("utf-8", "replace").strip()
            if btxt[:1] in ("{", "["):
                obj = _json.loads(btxt)
                if isinstance(obj, dict):
                    fields |= set(obj.keys())
        except Exception:
            pass
        fields |= {k for k, _ in _pq(r["query"] or "")}
        hit = LLM_FIELDS & {f.lower() for f in fields}
        if hit:
            title = f"llm-endpoint: {r['method']} {r['host']}{r['path']} (field: {sorted(hit)[0]})"
            if title not in existing:
                add_finding(ctx, title=title, severity="info", category="llm-endpoint",
                            flow_id=r["id"],
                            notes=f"looks LLM-backed; run llm_test on field '{sorted(hit)[0]}'")
                existing.add(title); created += 1
        scan = passive_scan(ctx, r["id"])
        for iss in scan.get("issues", []):
            if iss["category"] not in ("secret", "reflection"):
                continue  # skip ubiquitous header/cookie noise in auto mode
            sev = "high" if iss["category"] == "secret" else "medium"
            title = f"{iss['category']}: {iss['detail']} [{r['host']}{r['path']}]"
            if title in existing:
                continue
            add_finding(ctx, title=title, severity=sev, category=iss["category"],
                        flow_id=r["id"], notes="auto-triage")
            existing.add(title); created += 1
        if re.search(r"/\d+(?:/|$)", r["path"]):
            title = f"idor-candidate: {r['method']} {r['host']}{r['path']}"
            if title not in existing:
                add_finding(ctx, title=title, severity="low", category="idor",
                            flow_id=r["id"],
                            notes="auto-triage: numeric id in path; test access control across sessions")
                existing.add(title); created += 1
    return {"created": created}


class LabelBody(BaseModel):
    label: str


def _read_label() -> str:
    f = config.DATA_DIR / "active_session"
    try:
        return f.read_text().strip()
    except Exception:
        return ""


@app.post("/api/session_label")
def session_label(body: LabelBody) -> dict:
    lbl = "" if body.label.lower() == "none" else body.label
    (config.DATA_DIR / "active_session").write_text(lbl)
    return {"active_session": lbl}


@app.get("/api/sessions")
def sessions_list() -> dict:
    rows = db.query("SELECT name,note,cookie,auth FROM sessions ORDER BY name")
    return {"sessions": [
        {"name": r["name"], "note": r["note"],
         "has_cookie": bool(r["cookie"]), "has_auth": bool(r["auth"])}
        for r in rows]}


class SessionBody(BaseModel):
    name: str
    cookie: str = ""
    auth: str = ""
    note: str = ""


@app.post("/api/sessions")
def sessions_set(body: SessionBody) -> dict:
    from .tools import set_session_creds
    set_session_creds(ToolContext(settings=SETTINGS), name=body.name,
                      cookie=body.cookie, auth=body.auth, note=body.note)
    return sessions_list()


class SessionFromFlow(BaseModel):
    name: str
    flow_id: int


@app.post("/api/sessions/from_flow")
def sessions_from_flow(body: SessionFromFlow) -> dict:
    import json as _json
    from .tools import set_session_creds
    rows = db.query("SELECT req_headers FROM flows WHERE id=?", (body.flow_id,))
    if not rows:
        return {"error": f"no flow {body.flow_id}"}
    cookie = auth = ""
    for k, v in _json.loads(rows[0]["req_headers"] or "[]"):
        if k.lower() == "cookie":
            cookie = v
        elif k.lower() == "authorization":
            auth = v
    if not cookie and not auth:
        return {"error": "that request carried no Cookie or Authorization header"}
    set_session_creds(ToolContext(settings=SETTINGS), name=body.name,
                      cookie=cookie, auth=auth, note=f"captured from flow {body.flow_id}")
    return {"ok": True, "name": body.name,
            "has_cookie": bool(cookie), "has_auth": bool(auth), **sessions_list()}


class SessionDelete(BaseModel):
    name: str


@app.post("/api/sessions/delete")
def sessions_delete(body: SessionDelete) -> dict:
    db.execute("DELETE FROM sessions WHERE name=?", (body.name,))
    return sessions_list()


@app.get("/api/flows")
def flows(limit: int = 200) -> dict:
    rows = db.query(
        "SELECT id,ts,session,method,host,path,status,resp_len,source "
        "FROM flows ORDER BY id DESC LIMIT ?", (limit,))
    return {"flows": [dict(r) for r in rows]}


@app.get("/api/flow/{flow_id}")
def flow_detail(flow_id: int) -> JSONResponse:
    ctx = ToolContext(settings=SETTINGS)
    from .tools import get_flow, passive_scan
    detail = get_flow(ctx, flow_id, body_chars=4000)
    scan = passive_scan(ctx, flow_id)
    return JSONResponse({"detail": detail, "scan": scan})


@app.get("/api/findings")
def findings() -> dict:
    return list_findings(ToolContext(settings=SETTINGS))


@app.get("/api/finding/{fid}")
def finding_detail(fid: int) -> JSONResponse:
    import json as _json
    rows = db.query("SELECT * FROM findings WHERE id=?", (fid,))
    if not rows:
        return JSONResponse({"error": f"no finding {fid}"}, status_code=404)
    r = rows[0]
    ev = _json.loads(r["evidence"]) if r["evidence"] else None
    live = False
    if r["flow_id"]:
        live = bool(db.query("SELECT 1 FROM flows WHERE id=?", (r["flow_id"],)))
    return JSONResponse({
        "id": r["id"], "title": r["title"], "severity": r["severity"],
        "category": r["category"], "flow_id": r["flow_id"], "status": r["status"],
        "notes": r["notes"], "evidence": ev, "flow_live": live})


@app.get("/api/ca")
def ca_info() -> dict:
    info = ca.ensure()
    return {"info": info, "instructions": ca.install_instructions()}


@app.get("/api/audit")
def audit_tail(n: int = 50) -> dict:
    return {"events": audit.tail(n)}


# ---------- WebSocket: chat + approval ----------

@app.websocket("/ws")
async def ws(websocket: WebSocket) -> None:
    await websocket.accept()
    loop = asyncio.get_running_loop()
    outq: asyncio.Queue = asyncio.Queue()
    pending: dict[str, dict] = {}
    busy = {"on": False}

    def approve(summary: str, detail: str) -> bool:
        # called from the agent's executor thread; block until UI replies
        rid = uuid4().hex
        ev = threading.Event()
        pending[rid] = {"event": ev, "result": False}
        loop.call_soon_threadsafe(outq.put_nowait, {
            "type": "approval_request", "id": rid,
            "summary": summary, "detail": detail})
        ev.wait()
        return pending.pop(rid)["result"]

    def on_tool(name: str, args: dict) -> None:
        preview = {k: (f"[{len(v)} items]" if isinstance(v, list) else v)
                   for k, v in args.items()}
        loop.call_soon_threadsafe(outq.put_nowait, {
            "type": "tool", "name": name, "args": preview})

    def on_result(name: str, result) -> None:
        import json as _json
        text = _json.dumps(result, indent=2, default=str)
        truncated = len(text) > 3000
        loop.call_soon_threadsafe(outq.put_nowait, {
            "type": "tool_result", "name": name,
            "text": text[:3000], "truncated": truncated})

    ctx = ToolContext(settings=SETTINGS, approve=approve)
    agent = Agent(ctx)

    async def sender() -> None:
        while True:
            msg = await outq.get()
            await websocket.send_json(msg)

    async def run_turn(text: str) -> None:
        busy["on"] = True
        try:
            result = await loop.run_in_executor(None, lambda: agent.chat(text, on_tool=on_tool, on_result=on_result))
            await outq.put({"type": "assistant", "text": result})
        except Exception as e:
            await outq.put({"type": "error", "text": f"{type(e).__name__}: {e}"})
        finally:
            busy["on"] = False

    sender_task = asyncio.create_task(sender())
    try:
        while True:
            data = await websocket.receive_json()
            t = data.get("type")
            if t == "chat":
                if busy["on"]:
                    await outq.put({"type": "error", "text": "still working on the previous message"})
                else:
                    asyncio.create_task(run_turn(data.get("text", "")))
            elif t == "approval_response":
                p = pending.get(data.get("id"))
                if p:
                    p["result"] = bool(data.get("approved"))
                    p["event"].set()
    except WebSocketDisconnect:
        pass
    finally:
        sender_task.cancel()
        # release any blocked approvals so the executor thread can exit
        for p in pending.values():
            p["event"].set()


def serve(host: str = "127.0.0.1", port: int = 8777) -> None:
    import uvicorn
    uvicorn.run(app, host=host, port=port, log_level="info")
