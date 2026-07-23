# Vulnerability Scan Report — `contact-form-7-multi-step-module` v4.6.2

- Generated: 2026-07-23 03:25:24Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5157c2679e0014e16ea9584c71bcc794e15794fa924694007cee42db92472b14`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `cf7msm-admin.php:312` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:cf7msm-notice-response`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax cf7msm_notice_response() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `cf7msm-admin.php:341` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:cf7msm-notice-response-big-cookie`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax cf7msm_notice_response_big_cookie() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          contact-form-7-multi-step-module
Version:         4.6.2
Finding:         broken_access_control via authed-ajax:cf7msm-notice-response
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_cf7msm-notice-response -> cf7msm_notice_response()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
