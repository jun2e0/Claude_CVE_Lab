# Vulnerability Scan Report — `media-sweep` v1.0.7

- Generated: 2026-07-27 06:58:15Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `16a5fb57cd8147ab347a6fb127beca0258cfa8addae63702a25558dfe43a657a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/class-review-notice.php:30` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mswp_dismiss_review_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_dismiss_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          media-sweep
Version:         1.0.7
Finding:         broken_access_control via authed-ajax:mswp_dismiss_review_notice
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_mswp_dismiss_review_notice -> ajax_dismiss_notice()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
