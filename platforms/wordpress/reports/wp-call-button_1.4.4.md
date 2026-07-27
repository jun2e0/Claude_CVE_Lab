# Vulnerability Scan Report — `wp-call-button` v1.4.4

- Generated: 2026-07-27 01:43:10Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `985f239cfdd634d72d77926a68b4c28fafaed9dfafd09dc76ef18cc8716d87f2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `src/Notices/Review.php:27` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpcb_dismiss_review_prompt`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_review_prompt() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wp-call-button
Version:         1.4.4
Finding:         broken_access_control via authed-ajax:wpcb_dismiss_review_prompt
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_wpcb_dismiss_review_prompt -> dismiss_review_prompt()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
