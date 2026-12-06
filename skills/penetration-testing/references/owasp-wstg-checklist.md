# OWASP Web Security Testing Guide (WSTG v4.2) Checklist

Use this checklist during penetration tests and security audits to verify complete coverage across web applications and APIs.

## 1. Information Gathering (`WSTG-INFO`)
- [ ] `INFO-01`: Conduct Search Engine & Public Metadata Reconnaissance
- [ ] `INFO-02`: Fingerprint Web Server & Reverse Proxy Headers
- [ ] `INFO-03`: Review Webserver Metafiles (`robots.txt`, `sitemap.xml`, `security.txt`, `llms.txt`)
- [ ] `INFO-04`: Enumerate Applications, Subdomains, and Admin Routes
- [ ] `INFO-05`: Review Webpage & JS Bundle Content for Information Leakage (comments, debug flags, source maps, `NEXT_PUBLIC_*`)
- [ ] `INFO-06`: Identify Application Entry Points & Server Actions
- [ ] `INFO-07`: Map Execution Paths Through Application
- [ ] `INFO-08`: Fingerprint Web Application Framework
- [ ] `INFO-09`: Fingerprint Web Application & Dependencies
- [ ] `INFO-10`: Map Application Architecture & Trust Boundaries

## 2. Configuration & Deployment Management (`WSTG-CONF`)
- [ ] `CONF-01`: Test Network & Infrastructure Configuration
- [ ] `CONF-02`: Test Application Platform Configuration (debug mode, verbose errors)
- [ ] `CONF-03`: Test File Extensions & Static Asset Handling
- [ ] `CONF-04`: Review Old, Backup, `.env`, `.git`, and Unreferenced Files for Sensitive Information
- [ ] `CONF-05`: Enumerate Infrastructure and Admin Interfaces
- [ ] `CONF-06`: Test HTTP Methods (`OPTIONS`, `PUT`, `DELETE`, `TRACE`)
- [ ] `CONF-07`: Test HTTP Strict Transport Security (HSTS) & Security Headers
- [ ] `CONF-08`: Test Cross-Domain Policies (`crossdomain.xml`, CORS)
- [ ] `CONF-09`: Test File & Directory Permissions
- [ ] `CONF-10`: Test for Subdomain Takeover
- [ ] `CONF-11`: Test Cloud Storage Configuration (S3/R2/GCS bucket ACLs, presigned URLs)

## 3. Identity Management (`WSTG-IDNT`)
- [ ] `IDNT-01`: Test Role Definitions & RBAC Matrix
- [ ] `IDNT-02`: Test User Registration & Invite Process
- [ ] `IDNT-03`: Test Account Provisioning & Tenant Onboarding
- [ ] `IDNT-04`: Testing for Account Enumeration & Guessable Accounts
- [ ] `IDNT-05`: Testing for Weak or Unenforced Username/Email Policies

## 4. Authentication Testing (`WSTG-ATHN`)
- [ ] `ATHN-01`: Testing for Credentials Transported over Encrypted Channels
- [ ] `ATHN-02`: Testing for Default or Seeded Credentials
- [ ] `ATHN-03`: Testing for Weak Lockout / Rate-Limiting Mechanisms
- [ ] `ATHN-04`: Testing for Bypassing Authentication Schema (Middleware/JWT/OAuth)
- [ ] `ATHN-05`: Test Remember-Me & Refresh Token Functionality
- [ ] `ATHN-06`: Testing for Browser Cache Weaknesses on Sensitive Pages
- [ ] `ATHN-07`: Testing for Weak Password Policy & Breach Checks
- [ ] `ATHN-08`: Testing for Weak MFA / OTP Verification & Replay
- [ ] `ATHN-09`: Testing for Weak Password Change or Reset Functionalities
- [ ] `ATHN-10`: Testing for Weaker Authentication in Alternative Channels (Mobile/Magic Links)

## 5. Authorization Testing (`WSTG-ATHZ`)
- [ ] `ATHZ-01`: Testing Directory / Path Traversal & File Inclusion
- [ ] `ATHZ-02`: Testing for Bypassing Authorization Schema (Method/Header/Path Tampering)
- [ ] `ATHZ-03`: Testing for Privilege Escalation (Vertical & Horizontal)
- [ ] `ATHZ-04`: Testing for Insecure Direct Object References (IDOR / BOLA)

## 6. Session Management Testing (`WSTG-SESS`)
- [ ] `SESS-01`: Testing for Session Management Schema & Token Entropy
- [ ] `SESS-02`: Testing for Cookie Attributes (`HttpOnly`, `Secure`, `SameSite`)
- [ ] `SESS-03`: Testing for Session Fixation on Login / Privilege Change
- [ ] `SESS-04`: Testing for Exposed Session Variables in URLs / Logs
- [ ] `SESS-05`: Testing for Cross-Site Request Forgery (CSRF)
- [ ] `SESS-06`: Testing for Logout & Token Revocation Functionality
- [ ] `SESS-07`: Testing Session Timeout & Idle Expiration
- [ ] `SESS-08`: Testing for Session Puzzling / Session Hijacking
- [ ] `SESS-09`: Testing Cross-Site WebSocket Hijacking (CSWSH)

## 7. Input Validation Testing (`WSTG-INPV`)
- [ ] `INPV-01`: Testing for Reflected Cross-Site Scripting (XSS)
- [ ] `INPV-02`: Testing for Stored Cross-Site Scripting (XSS)
- [ ] `INPV-03`: Testing for HTTP Parameter Pollution (HPP)
- [ ] `INPV-04`: Testing for SQL / NoSQL Injection
- [ ] `INPV-05`: Testing for LDAP Injection
- [ ] `INPV-06`: Testing for XML Injection & XXE
- [ ] `INPV-07`: Testing for SSI / ESI Injection
- [ ] `INPV-08`: Testing for XPath Injection
- [ ] `INPV-09`: Testing for IMAP / SMTP Header Injection
- [ ] `INPV-10`: Testing for Code Injection / Unsafe Deserialization
- [ ] `INPV-11`: Testing for OS Command Injection
- [ ] `INPV-12`: Testing for Format String / Log Injection
- [ ] `INPV-13`: Testing for Prototype Pollution (Node.js / JS)
- [ ] `INPV-14`: Testing for HTTP Request Smuggling / Splitting
- [ ] `INPV-15`: Testing for Server-Side Request Forgery (SSRF)
- [ ] `INPV-16`: Testing for Server-Side Template Injection (SSTI)

## 8. Error Handling (`WSTG-ERRH`)
- [ ] `ERRH-01`: Testing for Improper Error Handling & Inconsistent Status Codes
- [ ] `ERRH-02`: Testing for Stack Traces, SQL Errors & Verbose Diagnostics

## 9. Cryptography (`WSTG-CRYP`)
- [ ] `CRYP-01`: Testing for Weak TLS Protocols / Ciphers
- [ ] `CRYP-02`: Testing for Padding Oracle / Malleable Ciphertexts
- [ ] `CRYP-03`: Testing for Sensitive Information Sent via Unencrypted Channels
- [ ] `CRYP-04`: Testing for Weak Encryption / Hash Functions (MD5, SHA-1, ECB, hardcoded IVs)

## 10. Business Logic Testing (`WSTG-BUSL`)
- [ ] `BUSL-01`: Test Business Logic Data Validation (negative prices, quantity tampering)
- [ ] `BUSL-02`: Test Ability to Forge Requests & Webhook HMACs
- [ ] `BUSL-03`: Test Workflow Integrity Checks & Step Skipping
- [ ] `BUSL-04`: Test for Process Timing & Race Conditions (TOCTOU)
- [ ] `BUSL-05`: Test Rate Limits & Abuse Caps on Sensitive Flows
- [ ] `BUSL-06`: Testing for Circumvention of Approval / Payment Workflows
- [ ] `BUSL-07`: Test Defenses Against Application Misuse & Automation
- [ ] `BUSL-08`: Test Upload of Unexpected File Types & Magic Byte Spoofing
- [ ] `BUSL-09`: Test Upload of Malicious Files (SVG XSS, Path Traversal filenames, Zip Slip)

## 11. Client-Side Testing (`WSTG-CLNT`)
- [ ] `CLNT-01`: Testing for DOM-Based Cross-Site Scripting
- [ ] `CLNT-02`: Testing for Unsafe JavaScript Execution (`eval`, `new Function`)
- [ ] `CLNT-03`: Testing for HTML Injection
- [ ] `CLNT-04`: Testing for Client-Side URL Redirect (Open Redirect)
- [ ] `CLNT-05`: Testing for CSS Injection
- [ ] `CLNT-06`: Testing for Client-Side Resource Manipulation
- [ ] `CLNT-07`: Testing Cross-Origin Resource Sharing (CORS)
- [ ] `CLNT-09`: Testing Clickjacking (`X-Frame-Options` / CSP `frame-ancestors`)
- [ ] `CLNT-10`: Testing WebSockets Origin & Auth Enforcement
- [ ] `CLNT-11`: Testing Web Messaging (`postMessage` targetOrigin & origin checks)
- [ ] `CLNT-12`: Testing Browser Storage (`localStorage`, `sessionStorage`, `IndexedDB` secret storage)
- [ ] `CLNT-13`: Testing for Cross-Site Script Inclusion (XSSI)

## 12. API Testing (`WSTG-APIT`)
- [ ] `APIT-01`: Testing GraphQL Introspection, Batching & Depth Limits
- [ ] `APIT-02`: Testing REST / RPC Schema Validation, Mass Assignment & Content-Type Enforcement
- [ ] `APIT-03`: Testing Webhook Signature Verification & Replay Prevention
