# Vulnerability Scan Report — `peppol-plugged` v1.2.6

- Generated: 2026-08-27 23:39:03Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `093a39128cedc61e696674cc08c3e3ecc88862a236149ae30f87f1139768940a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |
| 🟣 authz_review | 2 |
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `inc/admin/admin-notices.php:8` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:peppolplugged_dismiss_missing_info_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax peppolplugged_handle_dismiss_missing_info() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/admin/admin-notices.php:9` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:peppolplugged_dismiss_upgrade_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax peppolplugged_handle_dismiss_upgrade_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `inc/admin/admin-notices.php:100` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler peppolplugged_handle_dismiss_missing_info is [ANY-LOGGED-IN? | HIGH] with guard=peppol_dismiss_notice and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `inc/admin/admin-notices.php:119` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler peppolplugged_handle_dismiss_upgrade_notice is [ANY-LOGGED-IN? | HIGH] with guard=peppol_dismiss_upgrade_notice and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          peppol-plugged
Version:         1.2.6
Finding:         broken_access_control via authed-ajax:peppolplugged_dismiss_missing_info_notice
Status:          authz_review
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_peppolplugged_dismiss_missing_info_notice -> peppolplugged_handle_dismis
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
