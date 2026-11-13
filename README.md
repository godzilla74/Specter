# Specter

Conversational web-application pentesting. You browse and talk; Specter watches
the traffic and does the clicking. Local-first: the agent runs on your own
machine through Ollama, so client data never leaves it.

The conversation **is** the workflow. Instead of eyeballing proxy history and
hand-driving Repeater, you say "check every endpoint that takes a URL param for
SSRF" or "diff /api/orders/{id} across admin, user, and anon" and Specter plans
the test, asks you to approve anything that touches the target, runs it in
scope, and records the evidence as a finding.

## How it works

- **Capture** — a mitmproxy addon logs every request/response into SQLite.
- **Its own CA** — on first launch Specter generates its own Certificate
  Authority (branded `Specter Proxy CA`) under `~/.specter/ca`, separate from
  the shared `~/.mitmproxy` default. The proxy is pointed at that confdir, so
  intercepted HTTPS is signed by Specter's CA. Run `/ca` to install/trust it.
- **Agent** — an Ollama tool-calling loop with pentest tools: map attack
  surface, search history, replay, fuzz, multi-session diff, passive scan,
  findings.
- **Guardrails, in code not prompt**:
  - a **scope allowlist** every active action is checked against;
  - an **approval gate** (on by default) before anything that sends traffic;
  - an **append-only audit log** of every active action — your evidence trail.

## Requirements

- Python 3.10+
- [Ollama](https://ollama.com) running locally with a tool-capable model,
  e.g. `ollama pull qwen2.5:14b`
- `pip install -r requirements.txt`

## Quick start

```bash
pip install -r requirements.txt
python specter.py                     # first run generates the Specter CA
```

In the Specter prompt:

```
/ca                                   # install/trust the Specter CA for HTTPS
/scope add juice-shop.local           # nothing is active-testable until you do this
/proxy                                # prints the mitmdump command to run in another terminal
/session admin                        # label captured traffic as the 'admin' context
```

Then start the proxy (second terminal), point your browser's proxy at
`127.0.0.1:8080`, browse the target, and come back to Specter:

```
specter> map the attack surface
specter> anything that looks like an IDOR? diff it across my sessions
```

### Practice targets

OWASP Juice Shop or the PortSwigger Web Security Academy labs. Add the host to
`/scope` first.

## Commands

`/scope add|rm|list` · `/session <name>` · `/approval on|off` · `/proxy` ·
`/ca` · `/findings` · `/audit` · `/model <name>` · `/help` · `/quit`

## Config

Settings live in `~/.specter/config.json` (scope, approval, model, fuzz cap).
Env overrides: `SPECTER_DATA`, `SPECTER_MODEL`, `OLLAMA_HOST`,
`SPECTER_PROXY_HOST`, `SPECTER_PROXY_PORT`.

## Scope and authorization

Specter is for systems you are authorized to test. Active actions are refused
unless the target host is in your scope allowlist, and (by default) every one
needs your approval. Keep it that way when pointing it at anything real.
