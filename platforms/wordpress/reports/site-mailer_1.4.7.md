# Vulnerability Scan Report — `site-mailer` v1.4.7

- Generated: 2026-07-29 08:12:28Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f586d08beed1dd8b42f5a02f6ce0071ab346777ea6945dcfd10bc54ce67d35ce`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `modules/core/components/pointers.php:47` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:site_mailer_pointer_dismissed`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_pointers() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          site-mailer
Version:         1.4.7
Finding:         broken_access_control via authed-ajax:site_mailer_pointer_dismissed
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_site_mailer_pointer_dismissed -> dismiss_pointers()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
