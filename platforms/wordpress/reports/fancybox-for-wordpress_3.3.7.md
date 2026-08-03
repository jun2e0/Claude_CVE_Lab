# Vulnerability Scan Report — `fancybox-for-wordpress` v3.3.7

- Generated: 2026-08-03 02:39:31Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5e1ad1d1ecd9be794ae28332cfafe4af3a460b4f47d634cbbafe1f254da6d985`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `class-fancybox-review.php:36` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:epsilon_mfbfw_review`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          fancybox-for-wordpress
Version:         3.3.7
Finding:         broken_access_control via authed-ajax:epsilon_mfbfw_review
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_epsilon_mfbfw_review -> ajax()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
