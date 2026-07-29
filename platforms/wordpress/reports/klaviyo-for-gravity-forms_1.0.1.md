# Vulnerability Scan Report — `klaviyo-for-gravity-forms` v1.0.1

- Generated: 2026-07-29 23:16:37Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1c8507111ae9f7d9b81fc7072d0b44a332c8d58e81e07782af2996d866675db8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/dashboard.php:23` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:klaviyo_save_integrations`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax klaviyo_save_integrations() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/dashboard.php:24` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:klaviyo_api_connection`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax klaviyo_api_connection() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          klaviyo-for-gravity-forms
Version:         1.0.1
Finding:         broken_access_control via authed-ajax:klaviyo_save_integrations
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_klaviyo_save_integrations -> klaviyo_save_integrations()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
