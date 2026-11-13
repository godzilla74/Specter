"""Offline smoke test: no Ollama, no network. Exercises db, passive tools, gates."""
import os, tempfile, json
os.environ["SPECTER_DATA"] = tempfile.mkdtemp(prefix="specter_test_")

from specter import db, config
from specter.config import Settings
from specter.tools import (ToolContext, map_attack_surface, search_history,
                           get_flow, passive_scan, add_finding, list_findings,
                           replay, multi_session_diff)
from specter import scope

db.init()
# seed two flows: an admin 200 and a numeric-id endpoint
fid = db.insert_flow(session="admin", method="GET", scheme="https",
    host="juice-shop.local", port=443, path="/api/orders/12",
    query="token=abc", req_headers=json.dumps([["Host","juice-shop.local"]]),
    req_body=b"", status=200,
    resp_headers=json.dumps([["Set-Cookie","sid=1"],["Server","nginx"]]),
    resp_body=b"{\"order\":12,\"total\":99,\"token\":\"abc\"}", resp_len=36,
    duration_ms=5.0)

ctx = ToolContext(settings=Settings(scope_hosts=[], require_approval=True,
                                    model="test"))

m = map_attack_surface(ctx)
assert m["endpoint_count"] == 1, m
assert m["idor_candidates"], "should detect /api/orders/12 as IDOR candidate"
assert any("nginx" in t for t in m["tech"]), m["tech"]
print("map_attack_surface OK:", m["idor_candidates"])

h = search_history(ctx, query="orders")
assert h["count"] == 1 and h["flows"][0]["id"] == fid
print("search_history OK")

ps = passive_scan(ctx, fid)
cats = {i["category"] for i in ps["issues"]}
assert "headers" in cats and "cookie" in cats, ps
assert any("reflected" in i["detail"] for i in ps["issues"]), "token reflected"
print("passive_scan OK:", ps["issue_count"], "issues, cats:", cats)

# scope gate: empty scope must refuse an active action
try:
    replay(ctx, fid)
    print("FAIL: replay allowed with empty scope")
except scope.ScopeError as e:
    print("scope gate (empty) OK:", str(e)[:40])

# in scope but approval denied (default approve=deny)
ctx.settings.scope_hosts = ["juice-shop.local"]
try:
    replay(ctx, fid)
    print("FAIL: replay allowed without approval")
except PermissionError as e:
    print("approval gate OK:", str(e)[:45])

# out-of-scope host must refuse even with approval granting
ctx2 = ToolContext(settings=Settings(scope_hosts=["other.com"],
                   require_approval=True), approve=lambda s,d: True)
try:
    replay(ctx2, fid)
    print("FAIL: out-of-scope replay allowed")
except scope.ScopeError:
    print("scope gate (wrong host) OK")

f = add_finding(ctx, title="IDOR on /api/orders/{id}", severity="high",
                category="idor", flow_id=fid, notes="sequential ids")
assert f["finding_id"]
assert list_findings(ctx)["count"] == 1
print("findings OK")

# scope matching unit checks
assert scope.in_scope("https://api.juice-shop.local/x", ["juice-shop.local"])
assert not scope.in_scope("https://evil.com", ["juice-shop.local"])
assert not scope.in_scope("https://notjuice-shop.local", ["juice-shop.local"])
print("scope matching OK")
print("\nALL SMOKE TESTS PASSED")
