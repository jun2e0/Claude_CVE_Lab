# Vulnerability Scan Report — `instant-chat-checkout` v1.2.2

- Generated: 2026-07-30 01:17:31Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a4168b5a0b8c68ef439692d6ad2a6b8d361f5572823a6ada7c3b3d53a5d112f1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-waw-product-order.php:175` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:icchat_create_order`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler ajax_create_order() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-waw-product-order.php:174` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:icchat_create_order`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_create_order() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          instant-chat-checkout
Version:         1.2.2
Finding:         broken_access_control via unauth-ajax:icchat_create_order
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      icchat_create_order -> ajax_create_order()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
