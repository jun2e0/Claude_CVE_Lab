# Vulnerability Scan Report — `wikipedia-preview` v1.17.0

- Generated: 2026-08-05 10:22:44Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `672b9ab30b2f4c37e9097d8305578e540a7f45c3905fa5d1e31ed221dfab828c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `banner.php:120` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dismiss_review_banner`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_review_banner() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wikipedia-preview
Version:         1.17.0
Finding:         broken_access_control via authed-ajax:dismiss_review_banner
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_dismiss_review_banner -> dismiss_review_banner()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
