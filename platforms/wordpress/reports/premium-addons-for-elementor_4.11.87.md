# Vulnerability Scan Report — `premium-addons-for-elementor` v4.11.87

- Generated: 2026-07-23 00:33:59Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `0682fd97cfa967da8b9fe31a334f84c2f68ff1379426232afdfb722dc33ccfd2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 5 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/extras/cf7-inserter.php:33` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:insert_cf_form`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax insert_cf_form() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/extras/live-editor.php:41` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:handle_live_editor`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax handle_live_editor() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/helpers/ajax-helper.php:28` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:premium_update_filter`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax get_posts_list() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/admin-helper.php:118` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:pa_check_unused_widgets`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax pa_check_unused_widgets() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/admin-helper.php:119` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:pa_hide_unused_widgets_dialog`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax pa_hide_unused_widgets_dialog() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          premium-addons-for-elementor
Version:         4.11.87
Finding:         broken_access_control via authed-ajax:insert_cf_form
Status:          authz_review
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_insert_cf_form -> insert_cf_form()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
