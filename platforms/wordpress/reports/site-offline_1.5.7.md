# Vulnerability Scan Report — `site-offline` v1.5.7

- Generated: 2026-08-12 02:43:30Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `de2400c477008fad275239a03f803e83b5fee1125a0c6e3a0ceeb57f78871ded`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `functions/script.php:116` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sahu_siteoff_line_dismiss_review`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax sahu_siteoff_line_dismiss_review() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          site-offline
Version:         1.5.7
Finding:         broken_access_control via authed-ajax:sahu_siteoff_line_dismiss_review
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_sahu_siteoff_line_dismiss_review -> sahu_siteoff_line_dismiss_review()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
