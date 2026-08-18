# Vulnerability Scan Report — `acumbamail-signup-forms` v2.0.27

- Generated: 2026-08-18 00:27:01Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1aaded16c493ad8bf6ee0fb9b33f361db71af43d844254e21fc07f395c92fc1a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `acumbamail.php:60` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:action_update_state_cart`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax acumbamail_update_state_cart() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          acumbamail-signup-forms
Version:         2.0.27
Finding:         broken_access_control via authed-ajax:action_update_state_cart
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_action_update_state_cart -> acumbamail_update_state_cart()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
