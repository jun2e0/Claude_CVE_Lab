# Vulnerability Scan Report — `aryo-activity-log` v2.14.0

- Generated: 2026-09-01 22:52:24Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9faf0ac8a177486f759bcfa7ca34cb0161229775db41635936029f9c90662368`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

> Knowledge base has 7 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `classes/class-aal-admin-ui.php:109` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:aal_promotion_dismiss`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_aal_promotion_dismiss() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          aryo-activity-log
Version:         2.14.0
Finding:         broken_access_control via authed-ajax:aal_promotion_dismiss
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_aal_promotion_dismiss -> ajax_aal_promotion_dismiss()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
