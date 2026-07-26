# Vulnerability Scan Report — `wapppress-builds-android-app-for-website` v8.0.6

- Generated: 2026-07-26 09:15:33Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1e5134e21b120957b21e05371577cc17759d08d8ea89e4a6efd877d5e8b7de13`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/wappPress_admin_setting.php:13` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:create_app`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax create_app() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wapppress-builds-android-app-for-website
Version:         8.0.6
Finding:         broken_access_control via authed-ajax:create_app
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_create_app -> create_app()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
