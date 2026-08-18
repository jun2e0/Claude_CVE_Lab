# Vulnerability Scan Report — `ns-featured-posts` v3.0.1

- Generated: 2026-08-18 05:32:02Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5900ed67183c698ab80435f6b55845252eac38c105f54a4e0c94b3516d6ecbc0`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/classes/class-ns-featured-posts-admin.php:85` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:nsfeatured_posts`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_handler_featured_toggle() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          ns-featured-posts
Version:         3.0.1
Finding:         broken_access_control via authed-ajax:nsfeatured_posts
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_nsfeatured_posts -> ajax_handler_featured_toggle()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
