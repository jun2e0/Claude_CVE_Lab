# Vulnerability Scan Report — `advanced-twenty-seventeen` v1.3.1

- Generated: 2026-08-17 02:57:22Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8c1fe243648878b39af8fb41e5a44f72b14c61b0bf138b9ebdd1601fac844ffb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `inc/admin/class-ats-admin.php:15` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ats_dismiss_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax dismiss_notice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `inc/admin/class-ats-admin-child-theme.php:21` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `privilege / auth / code`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler create_child_theme is [NO-GUARD | CRITICAL] with guard=admin_post_ats_create_child_theme and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          advanced-twenty-seventeen
Version:         1.3.1
Finding:         broken_access_control via authed-ajax:ats_dismiss_notice
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_ats_dismiss_notice -> dismiss_notice()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
