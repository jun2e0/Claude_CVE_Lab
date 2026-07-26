# Vulnerability Scan Report — `power-captcha-recaptcha` v1.2.0

- Generated: 2026-07-26 04:38:52Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5e308f26b2808c7375c21e116d5ff36907b1b7e8dc180a956e4d569ff1eee87c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `inc/admin.php:606` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:pwrcap_dismiss_notice_not_configured`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax pwrcap_dismiss_notice_not_configured() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          power-captcha-recaptcha
Version:         1.2.0
Finding:         broken_access_control via authed-ajax:pwrcap_dismiss_notice_not_configured
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_pwrcap_dismiss_notice_not_configured -> pwrcap_dismiss_notice_not_config
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
