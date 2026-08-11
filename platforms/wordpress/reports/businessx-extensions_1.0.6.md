# Vulnerability Scan Report — `businessx-extensions` v1.0.6

- Generated: 2026-08-11 05:35:12Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f63d4a4229e25a8d0ddc4c0a2ab4bfe633f1654450a170bf7c659e8f8f535508`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `inc/customizer/setup/front-page.php:104` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:bxext_create_frontpage`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax bxext_create_frontpage() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/customizer/setup/front-page.php:123` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:bxext_dismiss_create_frontpage`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax bxext_dismiss_create_frontpage() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          businessx-extensions
Version:         1.0.6
Finding:         broken_access_control via authed-ajax:bxext_create_frontpage
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_bxext_create_frontpage -> bxext_create_frontpage()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
