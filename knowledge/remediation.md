# Remediation guidance

## Broken access control / IDOR
Enforce an authorization check on the server for every object access, keyed to
the authenticated principal, not just hiding the control in the UI. Prefer
indirect references (per-user mapping) over exposing raw sequential IDs.

## SQL injection
Use parameterized queries / prepared statements everywhere. Never concatenate
user input into SQL. Apply least-privilege database accounts and validate input
types. An ORM used correctly removes most risk.

## Cross-site scripting (XSS)
Context-aware output encoding on everything rendered. Add a strict
Content-Security-Policy. Set HttpOnly on session cookies so script cannot read
them even if XSS slips through.

## SSRF
Allowlist the destinations the server may fetch, block requests to internal and
link-local ranges (including cloud metadata endpoints), and do not let user input
choose the host of a server-side request.

## Prompt injection (LLM)
Separate trusted instructions from untrusted input, constrain what tools or
actions the model can take, filter inputs and outputs, and never rely on prompt
wording alone as a security boundary. Give the model the least privilege needed.

## Security headers and cookies
Set Content-Security-Policy, Strict-Transport-Security, X-Content-Type-Options,
and X-Frame-Options. Mark session cookies HttpOnly, Secure, and SameSite.
