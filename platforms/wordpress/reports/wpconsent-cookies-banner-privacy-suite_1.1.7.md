# Vulnerability Scan Report — `wpconsent-cookies-banner-privacy-suite` v1.1.7

- Generated: 2026-07-17 08:26:14Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d62deddf25d00e19b4eb6b7f035e26dbd56a180e594aea9b7df683aa5a90c6b0`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/lite/admin/class-wpconsent-connect.php:34` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpconsent_connect_process`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler process() writes option/meta/user/post with NO authorization guard (no current_user_can/nonce/post_password_required). Possible broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wpconsent-cookies-banner-privacy-suite
Version:         1.1.7
Finding:         broken_access_control via unauth-ajax:wpconsent_connect_process
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wpconsent_connect_process -> process()
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
