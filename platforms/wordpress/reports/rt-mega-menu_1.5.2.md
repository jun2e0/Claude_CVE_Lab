# Vulnerability Scan Report — `rt-mega-menu` v1.5.2

- Generated: 2026-07-22 07:11:31Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `715729e68e7a3f0f3641edce064c5f99af145dbd72da095ef8205b1a1868b3dd`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/notice.php:19` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:rtmega_ignore_plugin_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax rtmega_ignore_plugin_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/NoticeDashboard/NoticeDashboard.php:63` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:RTMEGA_notice_ignore_plugin_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax RTMEGA_notice_ignore_plugin_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          rt-mega-menu
Version:         1.5.2
Finding:         broken_access_control via authed-ajax:rtmega_ignore_plugin_notice
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_rtmega_ignore_plugin_notice -> rtmega_ignore_plugin_notice()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
