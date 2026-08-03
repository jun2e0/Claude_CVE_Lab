# Vulnerability Scan Report — `cf7-multi-step` v2.8.0

- Generated: 2026-08-03 03:55:29Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ca2be45e5cf1cee678050144657977f60245a00af4fc7d5654eaf733acbfdbc8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `inc/admin/review.php:10` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:cf7mls_save_review`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax cf7mls_save_review() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          cf7-multi-step
Version:         2.8.0
Finding:         broken_access_control via authed-ajax:cf7mls_save_review
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_cf7mls_save_review -> cf7mls_save_review()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
