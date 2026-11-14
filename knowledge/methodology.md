# Web app test methodology (quick reference)

## Recon and mapping
Map every endpoint, parameter, and auth context before testing. Note the tech
stack, how authentication works (cookie vs bearer token), and any object IDs in
URLs or bodies. Browse as each role (anonymous, user, admin) so access-control
differences are observable.

## Access control (highest value)
For every endpoint that references an object by ID, test it as a lower-privilege
or anonymous user. If a low-priv session gets the same data as a high-priv one,
that is broken access control (IDOR). Also replay sensitive requests with no
credentials at all to catch missing authentication. This class of bug is common,
high-impact, and often missed by scanners.

## Injection
Test inputs that reach a database (SQLi), a shell, or a template. For SQLi, look
for error messages, boolean differences between true/false conditions, and time
delays from sleep payloads. Reflected input in responses points to XSS.

## SSRF
Any parameter that makes the server fetch a URL is an SSRF candidate. Confirm by
pointing it at a listener you control and watching for the callback, or at
internal-only addresses and observing differential responses.

## LLM-backed endpoints
If user input reaches a language model, test for prompt injection (does crafted
input override the model's instructions) and system-prompt leakage. Treat the
model's output as untrusted, especially if it can trigger tools or actions.

## Evidence and reporting
Every finding needs a reproducible request, the response that proves it, a clear
severity, and remediation. Confirm before reporting; a candidate is not a finding.
