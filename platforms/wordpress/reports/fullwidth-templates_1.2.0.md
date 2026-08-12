# Vulnerability Scan Report — `fullwidth-templates` v1.2.0

- Generated: 2026-08-12 02:42:37Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f50092f16379fb2d62f576cb73105e504209c0eb64044230ff61d02381ace85b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `admin/notices/class-astra-notices.php:79` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:astra-notice-dismiss`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `admin/notices/class-astra-notices.php:119` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler dismiss_notice is [ANY-LOGGED-IN? | HIGH] with guard=astra-notices and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          fullwidth-templates
Version:         1.2.0
Finding:         broken_access_control via authed-ajax:astra-notice-dismiss
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_astra-notice-dismiss -> dismiss_notice()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
