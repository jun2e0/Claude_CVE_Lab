# Vulnerability Scan Report — `wp-duplicate-page` v1.8.4

- Generated: 2026-07-24 11:04:24Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f7aff49004cf7321500ea22ddb7ebf433ae1f1052373cfa5708c8aca9d547852`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `recommended-modules/yaymail-wc-settings-banner/main.php:39` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:yaymail_banner_dismiss`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_dismiss_plugin() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wp-duplicate-page
Version:         1.8.4
Finding:         broken_access_control via authed-ajax:yaymail_banner_dismiss
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_yaymail_banner_dismiss -> ajax_dismiss_plugin()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
