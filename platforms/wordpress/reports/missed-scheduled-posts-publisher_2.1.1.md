# Vulnerability Scan Report — `missed-scheduled-posts-publisher` v2.1.1

- Generated: 2026-07-27 06:40:02Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `81df527b588920c19b5e8882bfe2a82efa9017f6f455d5feeaa50fde32a561ca`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `inc/Review.php:27` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mspp_dismiss_review_prompt`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_review_prompt() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          missed-scheduled-posts-publisher
Version:         2.1.1
Finding:         broken_access_control via authed-ajax:mspp_dismiss_review_prompt
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_mspp_dismiss_review_prompt -> dismiss_review_prompt()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
