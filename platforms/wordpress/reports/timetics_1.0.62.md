# Vulnerability Scan Report — `timetics` v1.0.62

- Generated: 2026-09-01 06:17:18Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d7b8010feb802293e10b3dac5ed0a2a5883cdc5ce670ddd887a7e4c2483c460c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |
| 🟣 authz_review | 2 |
| 🟣 authz_review | 2 |

> Knowledge base has 2 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `core/admin/hooks.php:26` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dismiss_woocommerce_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_woocommerce_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `core/staffs/hooks.php:36` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:timetics_staff_onboard_skip`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax timetics_staff_onboard_skip() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `core/admin/hooks.php:106` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler dismiss_woocommerce_notice is [ANY-LOGGED-IN? | HIGH] with guard=timetics_dismiss_wc_notice and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `utils/notice/notice.php:372` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler dismiss_ajax_call is [ANY-LOGGED-IN? | HIGH] with guard=wpmet_notice_dismiss and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          timetics
Version:         1.0.62
Finding:         broken_access_control via authed-ajax:dismiss_woocommerce_notice
Status:          authz_review
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_dismiss_woocommerce_notice -> dismiss_woocommerce_notice()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
