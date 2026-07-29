# Vulnerability Scan Report — `html-sitemap` v2.2

- Generated: 2026-07-29 06:10:56Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6f27d39b9ee2f13a5b4c0bbf9b117f2b2d7072c9a33b754d335baa1c127eb1ae`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `html-sitemap-admin.class.php:30` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:html_sitemap_dismiss_review`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_review_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          html-sitemap
Version:         2.2
Finding:         broken_access_control via authed-ajax:html_sitemap_dismiss_review
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_html_sitemap_dismiss_review -> dismiss_review_notice()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
