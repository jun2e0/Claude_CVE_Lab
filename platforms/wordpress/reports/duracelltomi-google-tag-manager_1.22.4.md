# Vulnerability Scan Report — `duracelltomi-google-tag-manager` v1.22.4

- Generated: 2026-07-23 00:30:57Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `6cbe3ab1ce565b59facf8e4253fccec914e748320cc727566fb5a663bc60d787`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `admin/admin.php:1465` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gtm4wp_dismiss_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax gtm4wp_dismiss_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          duracelltomi-google-tag-manager
Version:         1.22.4
Finding:         broken_access_control via authed-ajax:gtm4wp_dismiss_notice
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_gtm4wp_dismiss_notice -> gtm4wp_dismiss_notice()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
