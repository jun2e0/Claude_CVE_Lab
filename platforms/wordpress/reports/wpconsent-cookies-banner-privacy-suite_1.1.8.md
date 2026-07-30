# Vulnerability Scan Report — `wpconsent-cookies-banner-privacy-suite` v1.1.8

- Generated: 2026-07-30 05:30:21Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7f63114dcc7734aa3eb7199356f18f54bfc22d0085d0803caa0037a1f4f7a6e7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/class-wpconsent-notifications.php:57` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpconsent_notification_dismiss`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/lite/admin/class-wpconsent-connect.php:34` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpconsent_connect_process`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler process() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wpconsent-cookies-banner-privacy-suite
Version:         1.1.8
Finding:         broken_access_control via authed-ajax:wpconsent_notification_dismiss
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_wpconsent_notification_dismiss -> dismiss()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
