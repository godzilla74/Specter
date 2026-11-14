# Changelog

## 0.3.0

Active testing, LLM security, and a beginner-friendly UI.

### Added
- **Active test tools** (scope + approval gated): `sqli_test` (error/boolean/
  time-based), `ssrf_test` (local canary callback), `auth_test` (missing
  authN / broken access control), and `multi_session_diff` for IDOR/authz.
- **LLM / prompt-injection module** (`llm_test`): canary-based injection probes
  plus system-prompt-leak detection; handles JSON, OpenAI-style `messages[]`,
  query, and form fields. Auto-triage flags likely LLM endpoints.
- **Local RAG knowledge base**: `kb_search` tool, `nomic-embed-text` embeddings
  in SQLite, seeded methodology/remediation docs. Add notes in-app or save a
  finding to the KB with one click; `/kb` and `/kb reindex`.
- **Auto-triage** passive scanner: raises reflected-input, secret, IDOR, and
  LLM-endpoint findings automatically; findings carry an evidence snapshot.
- **Web UI**: readiness bar, one-click proxy, empty-state guidance, Playbook
  tab, slash-command palette with autocomplete, live model picker, HTML report
  export, finding cards (Explain / Confirm / Save to KB), traffic-row finding
  flags, request/response pretty-printing.
- **Sessions**: define anon/user/admin auth contexts (paste creds or capture
  from a request) for access-control diffs.
- **Host exclusion** noise filter (hot-reloaded) and independent clear of
  traffic vs findings.
- Stronger **replay** (response diff) and **fuzz** (built-in wordlists).

### Fixed
- `capture.py` import when loaded as a standalone mitmproxy script.
- Scope and history filters now tolerate a `host:port` scope entry.
- Agent pinned to English, no longer over-refuses active tools on scope/authz
  grounds; temperature lowered for stability.
- Tool-round loop: higher ceiling, repeat-call breaker, summary on exhaustion.

## 0.2.0
- Local web UI (FastAPI + WebSocket) with live traffic, findings, approval modals.

## 0.1.0
- mitmproxy capture to SQLite, Ollama agent, scope/approval/audit guardrails,
  self-generated CA.
