# Vulnerability Scan Report — `bd-courier-order-ratio-checker` v3.0.3

- Generated: 2026-08-12 02:26:41Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `18f4e74b3313a123fd966f852b3edb1694e42644d3153ecff65ffa1a5ff6053b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |
| 🟣 authz_review | 2 |
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `lib/class.CourierAdmin.php:17` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:refresh_courier_data_edit`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax refresh_courier_data_edit() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `lib/class.CourierAdmin.php:18` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:refresh_courier_data_list`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax refresh_courier_data_list() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `lib/class.CourierAdmin.php:175` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:MED+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler refresh_courier_data_edit is [ANY-LOGGED-IN? | MED+SENSITIVE] with guard=refresh_courier_data_nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `lib/class.CourierAdmin.php:210` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:MED+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler refresh_courier_data_list is [ANY-LOGGED-IN? | MED+SENSITIVE] with guard=refresh_courier_data_nonce and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          bd-courier-order-ratio-checker
Version:         3.0.3
Finding:         broken_access_control via authed-ajax:refresh_courier_data_edit
Status:          authz_review
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_refresh_courier_data_edit -> refresh_courier_data_edit()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
