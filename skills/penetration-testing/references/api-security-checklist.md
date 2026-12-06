# OWASP API Security Top 10 (2023) & Webhook Checklist

Comprehensive checklist for auditing REST, GraphQL, Server Actions, and Webhook endpoints.

| Category | Description & Attack Scenario | Verification Check |
| :--- | :--- | :--- |
| **API1:2023 Broken Object Level Authorization (BOLA)** | Manipulate IDs (`/api/users/{id}`, `/api/orders/{id}`) across tenants or users. | Send User A's token with User B's object ID. Assert `403 Forbidden` or `404 Not Found`. |
| **API2:2023 Broken Authentication** | Missing/weak JWT verification, `alg: none`, unverified OAuth state, brute-forceable OTPs. | Tamper JWT signature/algorithm; test expired/revoked refresh tokens; test rate limits. |
| **API3:2023 Broken Object Property Level Authorization** | Mass assignment (`{"role":"admin"}`) or excessive response data (password hashes, internal flags). | Send unexpected privileged fields on POST/PUT/PATCH; inspect response JSON for hidden DB fields. |
| **API4:2023 Unrestricted Resource Consumption** | Missing rate limits, unbounded pagination (`limit=999999`), GraphQL depth/batch abuse, large uploads. | Test large `limit`, oversized JSON payloads, deep nested GraphQL queries, and rapid bursts. |
| **API5:2023 Broken Function Level Authorization (BFLA)** | Standard user invoking admin endpoints or alternate HTTP methods (`DELETE`, `PATCH`). | Replay admin routes and method variants with a standard user session token. |
| **API6:2023 Unrestricted Access to Sensitive Business Flows** | Automated abuse or race conditions on checkout, coupons, refunds, or AI credit usage. | Run concurrent identical requests (TOCTOU test) and verify atomic locks/idempotency keys. |
| **API7:2023 Server-Side Request Forgery (SSRF)** | Server fetches user-supplied URLs without blocking private IPs, metadata, or redirects. | Test `http://127.0.0.1`, `http://169.254.169.254`, DNS-resolved private IPs, and `302` redirects. |
| **API8:2023 Security Misconfiguration** | Stack traces, exposed `/swagger`, `/openapi.json`, GraphQL introspection, permissive CORS. | Probe error payloads, `/docs`, `/graphql`, and test `Origin: https://evil.example` with credentials. |
| **API9:2023 Improper Inventory Management** | Forgotten `/api/v1/` or `/internal/` endpoints missing new auth/rate-limit patches. | Compare legacy versions, staging hosts, and deprecated routes against current auth middleware. |
| **API10:2023 Unsafe Consumption of APIs** | Trusting third-party APIs/webhooks without HMAC signature, timestamp, or output sanitization. | Test forged webhook payloads without valid HMAC or with replayed old timestamps; check SSRF/SQLi sinks. |
