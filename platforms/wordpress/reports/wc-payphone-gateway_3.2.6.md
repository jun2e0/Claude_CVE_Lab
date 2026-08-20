# Vulnerability Scan Report — `wc-payphone-gateway` v3.2.6

- Generated: 2026-08-20 23:19:13Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `eaa8e086fc9a4153df3b1e866b234ef22471b0988a2ceb16adb7383a59a89301`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/payphone-gateway-btn-plugin.php:125` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:payphone_g_btn_dismiss_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax payphone_g_btn_ajax_dismiss_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wc-payphone-gateway
Version:         3.2.6
Finding:         broken_access_control via authed-ajax:payphone_g_btn_dismiss_notice
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_payphone_g_btn_dismiss_notice -> payphone_g_btn_ajax_dismiss_notice()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
