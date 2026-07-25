# Vulnerability Scan Report — `order-auto-complete-for-woocommerce` v1.2.4

- Generated: 2026-07-25 02:18:11Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `51e6b58c632c249b7da936f441992628e026b4cc256d4805cf1baab7d2dfadfb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `index.php:286` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:woodecor_dismiss_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax woodecor_dismiss_notice_handler() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `trunk/index.php:286` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:woodecor_dismiss_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax woodecor_dismiss_notice_handler() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          order-auto-complete-for-woocommerce
Version:         1.2.4
Finding:         broken_access_control via authed-ajax:woodecor_dismiss_notice
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_woodecor_dismiss_notice -> woodecor_dismiss_notice_handler()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
