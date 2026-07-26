# Vulnerability Scan Report — `magazine-blocks` v1.8.5

- Generated: 2026-07-26 08:27:38Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9d9dae5edc61c29661b44ca064f1d87c0d95e69753aca4d1d554c60b2bd2df7f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Review.php:40` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:magazine_blocks_review_notice_dismiss`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax review_notice_dismiss() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          magazine-blocks
Version:         1.8.5
Finding:         broken_access_control via authed-ajax:magazine_blocks_review_notice_dismiss
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_magazine_blocks_review_notice_dismiss -> review_notice_dismiss()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
