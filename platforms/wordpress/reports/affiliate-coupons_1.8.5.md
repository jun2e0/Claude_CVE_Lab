# Vulnerability Scan Report — `affiliate-coupons` v1.8.5

- Generated: 2026-07-28 04:41:12Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b52f28f95ff875716f7c234f43594663cb876c2a5d52dd5e4269cb981cd4092a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/hooks.php:211` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:affcoups_remove_review_request`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax affcoups_review_request_action() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/hooks.php:212` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:affcoups_hide_review_request`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax affcoups_review_request_action() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          affiliate-coupons
Version:         1.8.5
Finding:         broken_access_control via authed-ajax:affcoups_remove_review_request
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_affcoups_remove_review_request -> affcoups_review_request_action()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
