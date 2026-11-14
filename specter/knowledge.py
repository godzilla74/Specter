"""Plain-English explanations for finding categories.

Keeps the UI beginner-friendly: every finding can show what it means, why it
matters, how to confirm it, and how to fix it. Keyed by category; 'default'
covers anything without a specific entry.
"""
from __future__ import annotations

EXPLAIN = {
    "idor": {
        "what": "Insecure Direct Object Reference. The URL or body names a "
                "record by an ID (e.g. /orders/12), and the server may not "
                "check that the record belongs to you.",
        "why": "If it doesn't check, anyone can change the ID and read or edit "
               "other users' data. One of the most common and highest-impact "
               "web bugs.",
        "confirm": "Replay the request as a different (lower-privilege) user and "
                   "with a neighbouring ID. If you still get the data back, it's "
                   "confirmed. The multi-session diff does this automatically.",
        "fix": "Enforce an ownership/authorization check on the server for every "
               "object lookup, not just in the UI.",
    },
    "reflection": {
        "what": "A value you sent in the request appears, unescaped, in the "
                "response body.",
        "why": "If it's rendered as HTML/JS without encoding, it can lead to "
               "Cross-Site Scripting (XSS), letting an attacker run script in a "
               "victim's browser.",
        "confirm": "Send a harmless marker, then a context-appropriate payload, "
                   "and check whether it executes vs. renders as text. Keep it "
                   "non-destructive.",
        "fix": "Context-aware output encoding, a Content-Security-Policy, and "
               "input validation.",
    },
    "secret": {
        "what": "Something that looks like a credential or key (API key, token, "
                "private key) was found in a response.",
        "why": "Leaked secrets can be reused to access systems directly, often "
               "bypassing the app entirely.",
        "confirm": "Verify it's a live secret, not a placeholder or example. Do "
                   "not use it against third-party systems.",
        "fix": "Remove secrets from responses, rotate anything exposed, and keep "
               "secrets server-side only.",
    },
    "headers": {
        "what": "A security-relevant HTTP response header is missing.",
        "why": "Headers like CSP, HSTS, and X-Content-Type-Options are defense-"
               "in-depth. Missing them makes other attacks easier.",
        "confirm": "Low severity on its own; note it and move on unless it "
                   "enables a specific attack here.",
        "fix": "Add the missing headers at the server or reverse proxy.",
    },
    "cookie": {
        "what": "A cookie is set without HttpOnly and/or Secure flags.",
        "why": "Without HttpOnly, script can read the cookie (worse if XSS "
               "exists). Without Secure, it can leak over plain HTTP.",
        "confirm": "Note it; combine with any XSS finding to show real impact.",
        "fix": "Set HttpOnly and Secure (and SameSite) on session cookies.",
    },
    "ssrf": {
        "what": "Server-Side Request Forgery. A parameter makes the server fetch "
                "a URL you supply.",
        "why": "You may be able to make the server reach internal systems or "
               "cloud metadata it shouldn't.",
        "confirm": "Point the parameter at a host you control and watch for the "
                   "server's callback. Stay in scope.",
        "fix": "Allowlist destinations, block internal ranges, and don't let "
               "user input choose server-side request targets.",
    },
    "prompt-injection": {
        "what": "The application passes user input to an LLM, and crafted input "
                "can override the model's instructions (prompt injection).",
        "why": "An attacker can make the model ignore its rules: leak its system "
               "prompt or data, take unintended actions, or produce harmful "
               "output. In agentic apps this can pivot to real actions.",
        "confirm": "Send input that instructs the model to echo a unique token; "
                   "if the token comes back, injection worked. Also ask it to "
                   "repeat its system prompt. llm_test does both.",
        "fix": "Treat model output as untrusted, separate instructions from data, "
               "constrain tools/permissions, and add input/output filtering. "
               "Prompt wording alone is not a reliable defense.",
    },
    "llm-endpoint": {
        "what": "An endpoint that appears to pass user text to an LLM and return "
                "generated text.",
        "why": "LLM-backed endpoints are exposed to prompt injection, data "
               "leakage, and abuse of any tools the model can call.",
        "confirm": "Run llm_test against the input field to probe for injection "
                   "and system-prompt leakage.",
        "fix": "See prompt-injection guidance.",
    },
    "default": {
        "what": "A potential issue worth a closer look.",
        "why": "Review the request and response to judge impact.",
        "confirm": "Reproduce it and test the specific behaviour.",
        "fix": "Depends on the issue; see the evidence.",
    },
}


def explain(category: str | None) -> dict:
    return EXPLAIN.get((category or "").lower(), EXPLAIN["default"])
