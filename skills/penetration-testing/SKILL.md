---
name: penetration-testing
description: >-
  Professional ethical penetration testing, vulnerability assessment, and security auditing framework.
  Based on OWASP WSTG v4.2, PTES, NIST SP 800-115, OWASP API Top 10 (2023), and OWASP Top 10 for LLM Applications.
  Use when conducting authorized penetration tests, auditing web apps, APIs, codebases, or AI/MCP agents for security flaws,
  running non-destructive PoCs, calculating verified CVSS v3.1 scores, and generating actionable remediation reports.
license: MIT
---

# Penetration Testing & Vulnerability Assessment

## Overview

Ethical penetration testing is the authorized, structured simulation of real-world attacks to identify, verify, and remediate vulnerabilities before malicious actors can exploit them.

This skill implements **OWASP WSTG v4.2**, **PTES**, **NIST SP 800-115**, **OWASP API Top 10 (2023)**, and **OWASP Top 10 for LLM & Agentic Applications**.

### Mandatory Rules of Engagement
1. **Explicit Authorization:** Only test systems, applications, and codebases you have explicit authorization to audit (local dev environments, owned repositories, authorized bug bounties, or explicit scope).
2. **Non-Destructive Verification:** Use benign proof-of-concept canaries (e.g., `print(1)`, timing/read-only probes, header reflection checks). Never run DoS floods, destructive SQL payloads (`DROP`, `DELETE`), or state-corrupting exploits.
3. **Secret Hygiene & Redaction:** Never persist, echo, or exfiltrate real credentials, PII, or tokens. Always redact discovered secrets (e.g., `sk-proj-****...1234`) in outputs and reports.
4. **Evidence-Only Reporting:** Never claim a vulnerability is confirmed from speculation alone. Every confirmed finding must cite either a **verified vulnerable code path** (file + line + sink/source trace) or a **reproducible non-destructive PoC**. Unverified suspicions must be labeled **Needs Manual Verification**.
5. **Remediation-First Focus:** Every confirmed finding must include concrete before/after patch code and a regression test case.

---

## Bundled References, Templates & Scripts

Use these bundled assets directly rather than inventing formats from scratch:
- **Web Checklist:** [references/owasp-wstg-checklist.md](references/owasp-wstg-checklist.md) — OWASP WSTG v4.2 coverage checklist.
- **API Checklist:** [references/api-security-checklist.md](references/api-security-checklist.md) — OWASP API Top 10 (2023) & webhook checks.
- **AI & Agent Security Checklist:** [references/ai-agent-security-checklist.md](references/ai-agent-security-checklist.md) — OWASP LLM Top 10, prompt injection, MCP tool poisoning, and secret leakage checks.
- **Report Template:** [assets/templates/penetration-test-report.md](assets/templates/penetration-test-report.md) — Standardized executive + technical + retest report.
- **Static & Passive Recon Script (Zero Dependencies):** `python scripts/recon_audit.py`
  - Codebase audit: `python scripts/recon_audit.py repo <path> [--json]`
  - Live passive HTTP header/CORS audit: `python scripts/recon_audit.py http <url> [--check-cors] [--check-metafiles] [--json]`
- **Non-Destructive Active DAST Probe:** `python scripts/pentest_probe.py` (enforces `--authorized` on non-localhost targets)
  - JWT structural & `alg=none` check: `python scripts/pentest_probe.py jwt <token> [--url <endpoint>] [--authorized]`
  - Auth boundary, BOLA/IDOR & TRACE check: `python scripts/pentest_probe.py auth <url> [--token-a <tok>] [--url-other <url>] [--authorized]`
  - Surface, GraphQL introspection & Open Redirect probe: `python scripts/pentest_probe.py surface <base_url> [--authorized]`
- **Deterministic CVSS v3.1 Calculator:** `python scripts/cvss_calc.py "<VECTOR>"` (never estimate CVSS scores mentally — always compute them with `cvss_calc.py`).

---

## The 7-Phase Penetration Testing Lifecycle

```text
1. SCOPING & RECON       -> Target boundaries, whitebox/blackbox mode, surface mapping
2. THREAT MODELING       -> Trust boundaries, asset classification, STRIDE analysis
3. VULNERABILITY AUDIT   -> Automated SAST/recon scripts + manual code & logic playbooks
4. VERIFICATION (PoC)    -> Non-destructive canary validation to eliminate false positives
5. IMPACT ASSESSMENT     -> Verified CVSS v3.1 calculation + blast radius analysis
6. REMEDIATION CODE      -> Defense-in-depth patch + security regression unit test
7. RETESTING & REPORT    -> Verify patch closes exploit path + generate final report
```

---

## Operating Mode Selection (Whitebox vs. Gray/Blackbox)

- **Whitebox (Source Code Available):**
  1. Run `python scripts/recon_audit.py repo <target_dir>` first to catch secrets, `.env` exposures, and dangerous sinks.
  2. Trace untrusted inputs (route handlers, query/body/headers, webhook payloads) from **Source -> Middleware/Validator -> Sink** before reporting.
  3. Inspect auth middleware, tenant isolation (`userId` / `orgId` filters), and dependency lockfiles (`npm audit`, `pip-audit`, `trivy`).
- **Graybox / Blackbox (Running App / Staging URL):**
  1. Run `python scripts/recon_audit.py http <url> --check-cors --check-metafiles` for passive headers, cookies, CORS, and metadata files.
  2. Run `python scripts/pentest_probe.py surface <url> --authorized` and `pentest_probe.py auth` / `jwt` to test authentication boundaries, BOLA/IDOR, JWT `alg=none`, GraphQL introspection, and open redirects.
  3. Test remaining rate-limit and business-logic edge cases with test accounts.

---

## Phase 1: Scoping & Attack Surface Discovery

1. **Endpoint & Route Inventory:**
   - Public REST/GraphQL/RPC routes (`/api/...`, `/graphql`, `/trpc/...`)
   - Server Actions & SSR data loaders (Next.js `actions`, `/_next/data/...`)
   - Auth, OAuth callbacks, password reset, MFA, and webhook endpoints
   - Health, metrics, debug, and OpenAPI/Swagger routes (`/healthz`, `/metrics`, `/docs`, `/openapi.json`)
2. **Technology & Trust Boundary Mapping:**
   - Framework, ORM/DB driver, session/JWT implementation, cloud/CDN layer, and connected AI/MCP tools.
3. **Input Vectors:**
   - Query/path params, JSON/multipart/XML bodies, HTTP headers (`Host`, `Origin`, `X-Forwarded-For`, `Authorization`), file uploads, WebSockets, and LLM prompts/retrieved context.

---

## Phase 2: Threat Modeling (STRIDE)

Before deep testing, map critical assets (user PII, credentials, tenant DB, billing, admin actions) against **STRIDE**:
- **S**poofing: Can auth tokens, cookies, OAuth `state`, or webhook HMAC signatures be forged?
- **T**ampering: Can parameters, object IDs, prices, roles, or serialized state be modified in transit?
- **R**epudiation: Are privileged actions, auth failures, and admin mutations audit-logged with actor + timestamp?
- **I**nformation Disclosure: Do error stack traces, client JS bundles (`NEXT_PUBLIC_*`), logs, or LLM responses leak secrets/PII?
- **D**enial of Service: Are pagination limits, upload sizes, regexes (ReDoS), and LLM token/rate budgets bounded?
- **E**levation of Privilege: Can a regular user invoke admin functions (BFLA) or access another tenant's objects (BOLA/IDOR)?

---

## Phase 3: Core Vulnerability Audit Playbooks

### 1. Authentication & Session Management (`WSTG-ATHN` / `WSTG-SESS`)
- **Brute-Force & Rate Limiting:** Verify throttling/lockout on login, OTP, MFA, and password reset.
- **JWT Hardening:** Reject `alg: none`, enforce explicit `algorithms=[...]` allowlist, verify `exp`/`nbf`/`iss`/`aud`, and ensure strong secrets/asymmetric keys.
- **Session Cookies:** Require `HttpOnly`, `Secure`, `SameSite=Lax|Strict`; rotate session IDs on login and privilege elevation (prevent session fixation).
- **CSRF & OAuth:** Enforce anti-CSRF tokens or strict `SameSite` + `Origin` validation on state-changing routes; validate OAuth `state` and exact `redirect_uri` match.

### 2. Authorization & Access Control (`WSTG-ATHZ` / `API1`, `API5`)
- **IDOR / BOLA:** Scope every DB lookup by `AND userId = session.userId` (or `tenantId`), never by client-supplied ID alone.
- **BFLA & Privilege Escalation:** Enforce role/capability checks inside every endpoint and server action — never rely on frontend hiding or single-path middleware regexes that miss trailing slashes/methods.

### 3. Injection & SSRF (`WSTG-INPV` / `API7`)
- **SQL / NoSQL Injection:** Require parameterized queries / bound ORM parameters; flag raw string interpolation (`f"SELECT ... {x}"`, `$queryRawUnsafe`, `knex.raw`, `$where` / unvalidated Mongo operator objects).
- **Command Injection & Deserialization:** Ban `shell=True` with user input, `eval()`, `new Function()`, `pickle.loads()`, and unsafe `yaml.load()`.
- **SSRF:** On URL-fetching features (webhooks, image/PDF generators, link previews), block loopback (`127.0.0.0/8`, `::1`), RFC1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), link-local/cloud metadata (`169.254.169.254`), and validate resolved DNS IPs before connecting (prevent DNS rebinding and HTTP redirects to internal hosts).

### 4. Client-Side, Headers & Modern Frameworks (`WSTG-CLNT` / `WSTG-CONF`)
- **XSS:** Audit `dangerouslySetInnerHTML`, `innerHTML`, `document.write()`, `v-html`, and `javascript:` URLs in `href`/`src`. Enforce context-aware escaping, DOMPurify, and strict CSP.
- **CORS:** Never reflect arbitrary `Origin` headers alongside `Access-Control-Allow-Credentials: true`.
- **Next.js / SSR / SPA Pitfalls:** Verify no private keys appear in `NEXT_PUBLIC_*` / `VITE_*` client env vars, confirm Server Actions re-verify auth/ownership independently of page loaders, and check middleware matcher bypasses.
- **Security Headers:** Verify `Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY` (or `frame-ancestors`), and `Referrer-Policy`.

### 5. Business Logic, File Uploads & Race Conditions (`WSTG-BUSL` / `API3`, `API6`)
- **Mass Assignment & Excessive Exposure:** Validate input via strict allowlist schemas (Zod/Pydantic) and project explicit safe fields in API responses.
- **File Uploads:** Validate magic bytes + extension allowlist, store outside webroot with randomized filenames (prevent `../` path traversal), strip/sandbox SVG scripts, and disable XML external entities (XXE).
- **Race Conditions (TOCTOU):** Audit coupon redemptions, wallet transfers, seat/inventory locks, and idempotency keys for atomic DB transactions (`SELECT ... FOR UPDATE` or unique constraints).
- **Webhooks:** Require constant-time HMAC signature verification (`hmac.compare_digest` / `crypto.timingSafeEqual`) + timestamp replay window.

### 6. AI, LLM & MCP Agent Security (`OWASP LLM Top 10`)
- See [references/ai-agent-security-checklist.md](references/ai-agent-security-checklist.md) for full checks covering prompt injection, tool/MCP poisoning, secret leakage into LLM context/logs, excessive agency, and unsafe code/output execution.

---

## Phase 4: Non-Destructive Verification (PoC)

1. Confirm exploitability safely:
   - **IDOR:** Two test accounts (`User A`, `User B`) proving cross-tenant read/write.
   - **XSS:** Benign inert canary (`" data-canary="1` or harmless script check in local browser) proving unescaped context.
   - **SQLi:** Code trace showing unparameterized sink or benign boolean/error differential on test instance.
   - **SSRF:** Local listener / allowlist check proving internal IP resolution is accepted.
2. Any theoretical concern without a verified path or PoC must be downgraded to **Informational / Needs Verification**.

---

## Phase 5: CVSS v3.1 Impact Assessment

Always run `python scripts/cvss_calc.py "<CVSS:3.1/...>"` to compute exact scores:

| Severity | CVSS v3.1 Base Score | Typical Findings |
| :--- | :--- | :--- |
| **CRITICAL** | 9.0 – 10.0 | RCE, unauthenticated SQLi, auth bypass, exposed admin/root keys |
| **HIGH** | 7.0 – 8.9 | Cross-tenant IDOR with PII, stored XSS, SSRF to cloud metadata, BFLA |
| **MEDIUM** | 4.0 – 6.9 | Reflected XSS, CSRF on sensitive flow, permissive CORS with credentials, race condition |
| **LOW** | 0.1 – 3.9 | Missing non-critical headers, version banner leak, verbose non-secret errors |
| **INFO** | 0.0 | Defense-in-depth hardening recommendations |

---

## Phase 6: Remediation & Regression Testing

1. **Pinpoint Root Cause:** Exact file, line, and broken trust boundary.
2. **Apply Defense-in-Depth Patch:** Input schema validation + core security control (parameterized query / ownership check / HMAC verify) + secure defaults.
3. **Add Regression Security Test:** Automated unit/integration test asserting tampered input/cross-tenant access returns `400`, `401`, or `403`.

---

## Phase 7: Retesting & Report Generation

1. Re-run `scripts/recon_audit.py` and the security regression test suite after patching.
2. Generate the deliverable using [assets/templates/penetration-test-report.md](assets/templates/penetration-test-report.md), verifying every finding ID, CWE, CVSS vector/score, PoC, patch, and retest status.
