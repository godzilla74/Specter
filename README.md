# Specter

Conversational web-application and LLM pentesting. You browse and talk; Specter
watches the traffic and does the testing. Local-first: the agent runs on your
own machine through Ollama, so client data never leaves it.

The conversation **is** the workflow. Instead of eyeballing proxy history and
hand-driving a repeater, you say "diff `/api/orders/{id}` across admin, user, and
anon" or "test that chat endpoint for prompt injection" and Specter plans the
test, asks you to approve anything that touches the target, runs it in scope, and
records the evidence as a finding.

## What's in it

**Capture**
- A mitmproxy addon logs every request/response into SQLite, tagged by auth
  session.
- Specter generates and manages **its own Certificate Authority** (`Specter
  Proxy CA`, under `~/.specter/ca`) so intercepted HTTPS is signed by it. No
  shared `~/.mitmproxy`, no `mitm.it` flow.
- **One-click proxy**: the app starts and stops mitmdump for you (no second
  terminal).
- **Host exclusion** (noise filter) drops browser/telemetry traffic at capture
  time, hot-reloaded without restarting the proxy.

**Web UI** (also a `--cli` terminal mode)
- **Readiness bar**: proxy / CA / scope / sessions / capturing, with a next-step
  hint so you always know what to do next.
- Live **traffic** table and **findings** list; findings are flagged on the
  traffic rows and link back to their evidence request.
- **Playbook** tab: one-click guided tests that drive the agent.
- **Slash-command palette** (type `/`) with autocomplete.
- **Model picker**: switch between installed Ollama models live.
- **Report** export: a clean, self-contained HTML findings report.

**Passive analysis**
- **Auto-triage** scans new flows and raises high-signal findings on its own:
  reflected input (XSS candidates), secrets in responses, IDOR-shaped endpoints,
  and likely **LLM-backed endpoints**.
- Findings carry an **evidence snapshot** (request/response), so they survive a
  traffic clear and stand alone in a report.

**Active testing** (every one is scope + approval gated)
- **replay** — resend a request, modified, with a status/length diff.
- **fuzz** — substitute a parameter across a wordlist (built-in lists: SQLi,
  traversal, XSS, common dirs), with outlier detection.
- **multi_session_diff** — replay one request under anon/user/admin and diff the
  responses; the core broken-access-control / IDOR engine.
- **sqli_test** — error-based, boolean-based, and time-based SQL injection.
- **ssrf_test** — confirms SSRF via a local canary listener and callback.
- **auth_test** — replays with no credentials and under each session to find
  missing authentication / broken access control.
- **llm_test** — prompt injection and system-prompt leakage on LLM-backed
  endpoints, using unique canary tokens (handles JSON, OpenAI-style
  `messages[]`, query, and form fields).

**Knowledge base (local RAG)**
- `kb_search` lets the agent pull methodology, remediation guidance, and your
  past findings into its reasoning.
- Add knowledge **from inside the app** (KB panel) or with one click from any
  finding ("Save to KB"). Notes are embedded locally; client notes stay on-box
  and out of git.

**Guardrails, in code not prompt**
- A **scope allowlist** every active action is checked against (port-tolerant).
- An **approval gate** (on by default) before anything that sends traffic.
- An **append-only audit log** of every active action — your evidence trail.

## Requirements

- Python 3.10+
- [Ollama](https://ollama.com) running locally
- `pip install -r requirements.txt`

### Ollama models

Specter needs two kinds of model, both local:

```bash
# 1) A tool-capable chat model (the agent). Default:
ollama pull qwen2.5:14b

# 2) The embedding model for the knowledge base (RAG). Required for kb_search:
ollama pull nomic-embed-text
```

**Recommended: a security-tuned chat model.** General models sometimes refuse
legitimate pentest prompts or drift off-task. [WhiteRabbitNeo](https://ollama.com/WhiteRabbitNeo)
(now also "Deep Hat") is tuned for offensive security. Because Specter's agent drives tools, the model must support tool-calling. Among
the WhiteRabbitNeo variants, prefer the Llama 3.1 base (native tool-calling):

```bash
ollama pull WhiteRabbitNeo/Llama-3.1-WhiteRabbitNeo-2-8B
# if you have the RAM (~40GB+):
ollama pull WhiteRabbitNeo/Llama-3.1-WhiteRabbitNeo-2-70B
```

Note: `WhiteRabbitNeo-2.5-Qwen-2.5-Coder-7B` is chat-only (no tool-calling) and
will not drive the agent over the native API. Pick a model from the **dropdown**
and verify it actually *invokes* tools before trusting it — security fine-tunes
often weaken or drop tool-calling.

Switch models live in the header, or set a default with `SPECTER_MODEL`. The
embedding model can be overridden with `SPECTER_EMBED_MODEL`.

## Quick start

```bash
pip install -r requirements.txt
pip install -r requirements-desktop.txt   # optional: native desktop window
python specter.py                          # opens Specter in its own window
```

Without the desktop deps, `python specter.py` serves the UI in your browser at
`http://127.0.0.1:8777`. Modes: default = native window, `--web` = headless
server (open the URL yourself), `--cli` = terminal. Add `--debug` for verbose logs.

First launch generates the Specter CA. In the UI, the readiness bar walks you
through it:

1. Click **Proxy: off** to start the capturing proxy (one click).
2. Click **CA cert** and run the one-line command to trust the Specter CA.
3. Point your browser's proxy at `127.0.0.1:8080`. **To test a local target,
   Chrome won't proxy `localhost`/`127.0.0.1` unless you strip its built-in
   loopback bypass** — launch a dedicated Chrome:
   `/Applications/Google\ Chrome.app/Contents/MacOS/Google\ Chrome --user-data-dir="$HOME/.specter/chrome" --proxy-server="127.0.0.1:8080" --proxy-bypass-list="<-loopback>"`
   (In Firefox, set `network.proxy.allow_hijacking_localhost` to `true` instead.)
4. Add your target to **scope** (nothing is active-testable until you do).
5. Define **sessions** (anon / user / admin): browse as each, then right-click a
   request and "Save auth as session". Needed for access-control diffs.
6. Build the KB once: `ollama pull nomic-embed-text`, then run `/kb reindex`.

Then just talk:

> map the attack surface
> anything that looks like an IDOR? diff it across my sessions
> test the /chat endpoint for prompt injection

Active actions raise an approval modal before anything is sent. Traffic and
findings update live.

### Practice targets

OWASP Juice Shop or the PortSwigger Web Security Academy labs. Add the host to
scope first.

## Commands

Type `/` in the chat for an autocompleting palette. Available:

`/scope add|rm <host>` · `/exclude add|rm <host>` · `/session <name|none>` ·
`/clear [findings|all]` · `/kb [reindex]` · `/approval on|off` (CLI) ·
`/proxy` (CLI) · `/ca` (CLI) · `/findings` (CLI) · `/audit` (CLI) ·
`/model <name>` (CLI) · `/help`

## Config

Settings live in `~/.specter/config.json` (scope, excludes, approval, model,
auto-triage, fuzz cap). Env overrides: `SPECTER_DATA`, `SPECTER_MODEL`,
`SPECTER_EMBED_MODEL`, `OLLAMA_HOST`, `SPECTER_PROXY_HOST`, `SPECTER_PROXY_PORT`.

## Platforms

Specter runs on macOS, Windows, and Linux (Python + Ollama). The in-app **CA
cert** and **Start proxy** panels generate the correct commands for your OS
(keychain vs `certutil` vs NSS; the right Chrome path and loopback-bypass flag).
Running the agent on an NVIDIA GPU (e.g. a Windows box with an RTX 4080/16 GB)
lets you use larger, more reliable tool-calling models (14B-32B), which behave
far better than a 7B for agentic use.

## Packaging

Specter installs as a normal Python package with a `specter` command:

```bash
pip install .
pip install ".[desktop]"     # with the native window
specter                      # launch
```

The UI runs in a native window via pywebview (macOS uses the built-in WebKit, no
extra system dependencies). To build a standalone, double-click app bundle,
PyInstaller works against `specter/app.py` as the entry point; bundle
`specter/static` and `specter/wordlists` as data. Ollama still runs separately.

## Scope and authorization

Specter is for systems you are authorized to test. Active actions are refused
unless the target host is in your scope allowlist, and (by default) every one
needs your approval. Auto-triage and `llm_test` send real payloads — keep
approval on when pointing at anything you don't own. A candidate is not a
finding; confirm before you report.
