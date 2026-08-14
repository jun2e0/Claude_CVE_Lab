# Vulnerability Scan Report — `constant-contact-woocommerce` v2.4.3

- Generated: 2026-08-14 04:45:20Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b557adf8d880ca1dfea33d0daf042cf228d936fa68f5114c19f6cf9d6e0e95c9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |
| 🟣 authz_review | 2 |
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `src/Utility/AdminNotifications.php:24` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:cc_woo_increment_dismissed_count`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax increment_dismissed_count() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Utility/AdminNotifications.php:25` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:cc_woo_set_already_reviewed`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax set_reviewed_status() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `src/Utility/AdminNotifications.php:123` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `arbitrary option NAME`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler increment_dismissed_count is [ANY-LOGGED-IN? | CRITICAL] with guard=cc-woo-review-admin-notice and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `src/Utility/AdminNotifications.php:156` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `arbitrary option NAME`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler set_reviewed_status is [ANY-LOGGED-IN? | CRITICAL] with guard=cc-woo-review-admin-notice and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          constant-contact-woocommerce
Version:         2.4.3
Finding:         broken_access_control via authed-ajax:cc_woo_increment_dismissed_count
Status:          authz_review
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_cc_woo_increment_dismissed_count -> increment_dismissed_count()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
