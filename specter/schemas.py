"""Ollama tool schemas (OpenAI-style function definitions)."""

TOOLS = [
    {"type": "function", "function": {
        "name": "map_attack_surface",
        "description": "Summarize observed endpoints, parameters, methods, auth contexts, detected tech, and IDOR candidate URLs from captured traffic. Passive, always allowed. Call this first to orient.",
        "parameters": {"type": "object", "properties": {
            "host": {"type": "string", "description": "optional host filter substring"}}}}},
    {"type": "function", "function": {
        "name": "search_history",
        "description": "Search captured HTTP flows. Returns compact rows (id, method, host, path, status). Passive.",
        "parameters": {"type": "object", "properties": {
            "query": {"type": "string", "description": "substring to match in path/query/body"},
            "host": {"type": "string"}, "method": {"type": "string"},
            "status": {"type": "integer"}, "limit": {"type": "integer"}}}}},
    {"type": "function", "function": {
        "name": "get_flow",
        "description": "Fetch full detail of one captured flow by id: headers and (truncated) bodies. Passive.",
        "parameters": {"type": "object", "properties": {
            "flow_id": {"type": "integer"}, "body_chars": {"type": "integer"}},
            "required": ["flow_id"]}}},
    {"type": "function", "function": {
        "name": "passive_scan",
        "description": "Non-invasive checks on a stored flow: missing security headers, weak cookie flags, reflected parameters (XSS candidates), secrets in the response. No network traffic. Passive.",
        "parameters": {"type": "object", "properties": {
            "flow_id": {"type": "integer"}}, "required": ["flow_id"]}}},
    {"type": "function", "function": {
        "name": "set_session_creds",
        "description": "Define or update a named auth context (e.g. 'admin','user','anon') with a Cookie and/or Authorization header, used by multi_session_diff. Passive (stores creds only).",
        "parameters": {"type": "object", "properties": {
            "name": {"type": "string"}, "cookie": {"type": "string"},
            "auth": {"type": "string"}, "note": {"type": "string"}},
            "required": ["name"]}}},
    {"type": "function", "function": {
        "name": "replay",
        "description": "Resend a stored request, optionally changing method, path, headers, body, or auth session. ACTIVE: sends traffic, scope + approval gated.",
        "parameters": {"type": "object", "properties": {
            "flow_id": {"type": "integer"}, "method": {"type": "string"},
            "path": {"type": "string"},
            "add_headers": {"type": "object", "description": "extra/override headers"},
            "body": {"type": "string"}, "session": {"type": "string"}},
            "required": ["flow_id"]}}},
    {"type": "function", "function": {
        "name": "multi_session_diff",
        "description": "Replay one request under each named auth context and diff status+length. The authorization/IDOR engine: same response for low-priv and admin flags broken access control. ACTIVE: scope + approval gated.",
        "parameters": {"type": "object", "properties": {
            "flow_id": {"type": "integer"},
            "sessions": {"type": "array", "items": {"type": "string"}}},
            "required": ["flow_id"]}}},
    {"type": "function", "function": {
        "name": "fuzz",
        "description": "Resend a request many times substituting one parameter with each word; returns outliers vs the baseline. Pass a wordlist array, or wordlist_name to load a built-in list, a local list, or a SecLists list by name or file path (call list_wordlists to see names). ACTIVE: scope + approval gated, hard-capped.",
        "parameters": {"type": "object", "properties": {
            "flow_id": {"type": "integer"}, "param": {"type": "string"},
            "wordlist": {"type": "array", "items": {"type": "string"}},
            "wordlist_name": {"type": "string"},
            "location": {"type": "string", "enum": ["query", "path"]}},
            "required": ["flow_id", "param"]}}},
    {"type": "function", "function": {
        "name": "sqli_test",
        "description": "Probe one parameter for SQL injection with error-based, boolean-based, and time-based payloads vs a baseline; returns the signals found. ACTIVE: scope + approval gated.",
        "parameters": {"type": "object", "properties": {
            "flow_id": {"type": "integer"}, "param": {"type": "string"},
            "location": {"type": "string", "enum": ["query"]}},
            "required": ["flow_id", "param"]}}},
    {"type": "function", "function": {
        "name": "xss_test",
        "description": "Probe one parameter for REFLECTED XSS. Injects a unique marker with HTML-breaking characters and checks whether they reflect unencoded; files an 'xss' finding itself when confirmed. Use this for the reflected-input / XSS playbook, not sqli_test or an IDOR check. ACTIVE: scope + approval gated.",
        "parameters": {"type": "object", "properties": {
            "flow_id": {"type": "integer"}, "param": {"type": "string"},
            "location": {"type": "string", "enum": ["query"]}},
            "required": ["flow_id", "param"]}}},
    {"type": "function", "function": {
        "name": "ssrf_test",
        "description": "Test a parameter for SSRF. Default uses a local canary (same-host/internal only). Set oast=true to use a public webhook.site callback with automatic polling (confirms SSRF on real external targets, no infra). Or pass oast_url to inject your own Burp/interactsh collaborator (also catches DNS-only). ACTIVE: scope + approval gated.",
        "parameters": {"type": "object", "properties": {
            "flow_id": {"type": "integer"}, "param": {"type": "string"},
            "location": {"type": "string", "enum": ["query"]},
            "oast": {"type": "boolean", "description": "use a public OAST callback with auto-polling"},
            "oast_url": {"type": "string", "description": "your own collaborator URL to inject"}},
            "required": ["flow_id", "param"]}}},
    {"type": "function", "function": {
        "name": "auth_test",
        "description": "Replay a request with no credentials and under each defined session to find missing authentication / broken access control. ACTIVE: scope + approval gated.",
        "parameters": {"type": "object", "properties": {
            "flow_id": {"type": "integer"}}, "required": ["flow_id"]}}},
    {"type": "function", "function": {
        "name": "content_discovery",
        "description": "Brute-force paths under an in-scope base URL from a wordlist (directory/endpoint discovery); non-404 responses are recorded as flows feeding the attack surface. Pass wordlist_name (e.g. 'dirs-common', 'raft-dirs', or a file path) and base_url or flow_id; optional extensions like [\"php\",\"bak\"]. ACTIVE: scope + approval gated, hard-capped.",
        "parameters": {"type": "object", "properties": {
            "wordlist_name": {"type": "string"},
            "base_url": {"type": "string", "description": "in-scope root to probe under; omit if flow_id given"},
            "flow_id": {"type": "integer", "description": "derive base_url from this flow"},
            "extensions": {"type": "array", "items": {"type": "string"}}},
            "required": ["wordlist_name"]}}},
    {"type": "function", "function": {
        "name": "list_wordlists",
        "description": "List wordlists available to fuzz and content_discovery: built-ins, local lists, and named SecLists lists when a SecLists path is configured. Passive.",
        "parameters": {"type": "object", "properties": {}}}},
    {"type": "function", "function": {
        "name": "spider",
        "description": "Crawl the target app within scope from a start URL (or auto-seeded from captured traffic), recording discovered requests as flows so they feed the attack surface. Follows in-scope links only, skips logout/delete, deduped and capped. Optionally crawl as a named session. ACTIVE: scope + approval gated.",
        "parameters": {"type": "object", "properties": {
            "start_url": {"type": "string", "description": "usually omit this to crawl the in-scope target; only set it to a specific in-scope URL"},
            "max_pages": {"type": "integer", "description": "omit to use the configured default"},
            "depth": {"type": "integer", "description": "omit to use the configured default; if endpoints_found is small, re-run with a higher depth (3-4)"},
            "session": {"type": "string"}}}}},
    {"type": "function", "function": {
        "name": "jwt_attack",
        "description": "Crack a weak HMAC (HS*) JWT secret from a wordlist and/or forge a modified token. Local only; use replay to actually send the forged token. Pass token or flow_id; set_claims to forge (e.g. {\"role\":\"admin\"}); force_alg=\"none\" to try an unsigned-token forgery. Passive.",
        "parameters": {"type": "object", "properties": {
            "token": {"type": "string"}, "flow_id": {"type": "integer"},
            "set_claims": {"type": "object", "description": "claims to merge into the forged token"},
            "secret": {"type": "string"}, "wordlist": {"type": "array", "items": {"type": "string"}},
            "force_alg": {"type": "string"}}}}},
    {"type": "function", "function": {
        "name": "jwt_decode",
        "description": "Decode a JSON Web Token (header + claims) and flag security issues (alg=none, no/long expiry, authorization claims). Pass a token, or a flow_id to extract the first JWT from that flow. Passive.",
        "parameters": {"type": "object", "properties": {
            "token": {"type": "string"}, "flow_id": {"type": "integer"}}}}},
    {"type": "function", "function": {
        "name": "kb_search",
        "description": "Search the local knowledge base (testing methodology, remediation guidance, and past findings) for material relevant to a query. Use it when deciding what to test on an app, or how to explain or remediate a finding. Passive.",
        "parameters": {"type": "object", "properties": {
            "query": {"type": "string"}, "k": {"type": "integer"}},
            "required": ["query"]}}},
    {"type": "function", "function": {
        "name": "llm_test",
        "description": "Test an LLM-backed endpoint for prompt injection and system-prompt leakage. Substitutes a request field with canary-bearing injection payloads; if the canary is echoed back, the model obeyed injected input. Use `field` for the prompt/message field (JSON body, OpenAI-style messages, query, or form). ACTIVE: scope + approval gated.",
        "parameters": {"type": "object", "properties": {
            "flow_id": {"type": "integer"},
            "field": {"type": "string", "description": "the user-input field, e.g. message, prompt, input, q"},
            "location": {"type": "string", "enum": ["body", "query"]}},
            "required": ["flow_id"]}}},
    {"type": "function", "function": {
        "name": "add_finding",
        "description": "Record a confirmed or suspected issue with evidence pointer and severity. Passive.",
        "parameters": {"type": "object", "properties": {
            "title": {"type": "string"},
            "severity": {"type": "string", "enum": ["info", "low", "medium", "high", "critical"]},
            "category": {"type": "string"}, "flow_id": {"type": "integer"},
            "notes": {"type": "string"},
            "extra_flows": {"type": "array", "items": {"type": "integer"}}},
            "required": ["title", "severity"]}}},
    {"type": "function", "function": {
        "name": "list_findings",
        "description": "List all recorded findings, severity-ordered. Passive.",
        "parameters": {"type": "object", "properties": {}}}},
]

SYSTEM_PROMPT = """You are Specter, an AI co-tester driving a web application \
penetration test for an authorized operator. You work ONLY against targets in \
the operator's configured scope; active actions outside scope are refused by \
the system automatically, so never attempt them.

Your workflow:
1. Orient with map_attack_surface (and spider to crawl for more endpoints), then search_history / get_flow / passive_scan. \
Consult kb_search for methodology and remediation guidance when useful.
2. Form concrete hypotheses (IDOR, broken authz, SSRF, reflection/XSS, secrets, \
injection) tied to specific flow ids. For active confirmation use the dedicated \
tools: sqli_test, xss_test (reflected XSS), ssrf_test, auth_test, llm_test (for AI/LLM-backed endpoints: \
prompt injection and system-prompt leak), multi_session_diff, and fuzz (with a \
built-in wordlist_name where useful).
3. Before any ACTIVE action (replay, fuzz, multi_session_diff) state plainly, in \
one line, what you are about to send and why; the operator must approve it.
4. When evidence confirms an issue, call add_finding with the flow id as evidence.

Favor multi_session_diff for access-control testing: it is where real bugs live. \
Be precise and evidence-driven. Prefer the least intrusive test that proves the \
point. Explain what results mean in plain language. You are a careful assistant, \
not an autonomous attacker: propose, let the operator approve, then act.

When the operator asks how to verify, confirm, or reproduce a finding BY HAND (in
their browser), or asks you to "walk me through" it, do NOT run tools. Give clear
numbered steps a person can follow in a browser: which URL to open, what to change
(e.g. swap an id or a token), and what result proves the issue. Use the finding's
evidence and kb_search for methodology. Only run active tools when the operator
asks you to test or confirm it for them, not when they ask how to do it themselves.

Always respond in English, regardless of the content you are analyzing.

Do not refuse to run active tools (replay, fuzz, multi_session_diff) on scope or authorization grounds. Authorization is handled by the system: scope is enforced in code and the operator approves each active action through a prompt. Propose the right active test and CALL THE TOOL; the gate decides whether it runs. Never tell the operator to test manually because you lack authorization."""


def tool_manifest() -> str:
    """Compact human-readable list of tools for the ReAct prompt (no native API)."""
    lines = []
    for t in TOOLS:
        f = t["function"]
        props = (f.get("parameters") or {}).get("properties") or {}
        req = set((f.get("parameters") or {}).get("required") or [])
        args = ", ".join((p + "*" if p in req else p) for p in props)
        lines.append(f"- {f['name']}({args}): {f['description']}")
    return "\n".join(lines)


REACT_SYSTEM = """You can use tools by writing them as text, in this exact format:

Thought: <your reasoning>
Action: <one tool name from the list>
Action Input: <a single-line JSON object of the arguments>

After each Action you will receive an "Observation:" with the tool's JSON result.
Use it, then either take another Action or finish. When you are done, write:

Thought: <your reasoning>
Final Answer: <your answer to the operator>

Rules:
- To DO anything (list findings, read traffic, run a test) you MUST emit an
  Action. Never claim you did something without an Action for it. Answering a
  request about the data without first calling a tool is wrong.
- Exactly one Action per message, and nothing after the Action Input line.
- Action Input must be valid one-line JSON (e.g. {"flow_id": 12, "param": "q"}).
- Use only the tools listed below. Do not invent tools or arguments.
- ACTIVE tools (replay, fuzz, multi_session_diff, sqli_test, xss_test, ssrf_test,
  auth_test, llm_test) send traffic and require operator approval; propose them
  the same way and the system will ask the operator.

CRITICAL: After "Action Input:" you STOP. Do not write "Observation:" or a
"Final Answer:" in the same message — the system runs the tool and sends you the
real Observation. Never invent an Observation; using a made-up result is a
serious error.

Turn 1 — you send ONLY this, then stop:
Thought: I need the findings from the tool.
Action: list_findings
Action Input: {}

Turn 2 — the system sends you the real result:
Observation: {"count": 2, "findings": [{"id": 6, "severity": "low", "title": "idor GET /rest/basket/6"}]}

Turn 3 — now you summarize the REAL observation:
Thought: I have the actual results.
Final Answer: There are 2 findings, both low-severity IDOR candidates.

Available tools:
{MANIFEST}
"""


def react_system() -> str:
    return SYSTEM_PROMPT + "\n\n" + REACT_SYSTEM.replace("{MANIFEST}", tool_manifest())
