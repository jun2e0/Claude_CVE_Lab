# Vulnerability Scan Report — `attachment-importer` v0.6.0

- Generated: 2026-08-11 07:48:33Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `64c6236ac9057e531068f84cd82eec90337441706008687cdf21369e70ff7d28`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `index.php:84` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:attachment_importer_upload`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax attachment_importer_uploader() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          attachment-importer
Version:         0.6.0
Finding:         broken_access_control via authed-ajax:attachment_importer_upload
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_attachment_importer_upload -> attachment_importer_uploader()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
