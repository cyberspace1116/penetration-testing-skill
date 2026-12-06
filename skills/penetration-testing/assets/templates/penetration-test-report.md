# Penetration Testing & Vulnerability Assessment Report

**Target Application:** [Target Name / Domain]  
**Assessment Period:** [YYYY-MM-DD] - [YYYY-MM-DD]  
**Lead Security Assessor:** [Assessor Name / Team]  
**Assessment Type:** [Whitebox / Graybox / Blackbox Web Application, API & Agent Audit]  

---

## 1. Executive Summary

### 1.1 Overview
[Provide a 2-3 paragraph summary explaining the assessment scope, overall security posture, key business risks, and prioritized remediation themes.]

### 1.2 Severity Distribution
| Critical | High | Medium | Low | Informational | Total Findings |
| :---: | :---: | :---: | :---: | :---: | :---: |
| 0 | 0 | 0 | 0 | 0 | 0 |

---

## 2. Scope & Target Inventory
- **Target URL / Repository:** `https://example.com` (or repo commit SHA)
- **In-Scope Surfaces:**
  - `https://example.com/api/*`
  - `https://example.com/auth/*`
- **Out-of-Scope:** Third-party payment processors, volumetric DDoS, social engineering, physical security.

---

## 3. Detailed Technical Findings

### [VULN-01] [Broken Object Level Authorization (BOLA) on Order History]
- **Status:** Confirmed (PoC Verified)
- **Severity:** High (CVSS v3.1: **7.5** — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` if unauthenticated, or **6.5 Medium** with `PR:L` — verify with `python scripts/cvss_calc.py`)
- **CWE ID:** CWE-639 (Authorization Bypass Through User-Controlled Key)
- **OWASP Category:** API1:2023 / WSTG-ATHZ-04
- **Affected Endpoint / File:** `GET /api/v1/orders/{orderId}` (`src/routes/orders.ts:42`)

#### Description
[Explain the broken trust boundary, root cause, and business impact.]

#### Proof of Concept (Non-Destructive)
1. Authenticate as test User A (`usr_123`).
2. Request an order ID owned by test User B (`ord_898`):
   ```http
   GET /api/v1/orders/ord_898 HTTP/1.1
   Host: api.example.com
   Authorization: Bearer <REDACTED_USER_A_TOKEN>
   ```
3. Observe HTTP `200 OK` returning User B's order details instead of `403`/`404`.

#### Remediation
Scope every resource lookup by both the requested ID and the authenticated principal (`userId` / `tenantId`), and add a regression test:

```typescript
// SECURE REMEDIATION
export async function getOrder(orderId: string, userId: string) {
  const order = await db.orders.findFirst({
    where: {
      id: orderId,
      userId: userId, // Enforce tenant/owner boundary
    },
  });

  if (!order) {
    throw new NotFoundError("Order not found or access denied");
  }
  return order;
}
```

---

## 4. Retest & Verification Summary
| Finding ID | Title | Severity | Initial Status | Retest Date | Final Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `VULN-01` | BOLA on Order History | High | Open | YYYY-MM-DD | **Verified Fixed** |
