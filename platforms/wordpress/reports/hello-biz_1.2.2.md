# Vulnerability Scan Report — `hello-biz` v1.2.2

- Generated: 2026-08-28 06:46:35Z
- Target type: theme
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `647e15baeb6ed1f85222824f71279201c478e25002328db593011435e066ff9b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🟣 authz_review | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `modules/admin-home/rest/theme-settings.php:60` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/modules/admin-home/rest/theme-settings.php
+++ b/modules/admin-home/rest/theme-settings.php
@@ -60 +60 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( Settings_Controller::SETTINGS_META_KEY, $new_settings );
```

### 🟣 BROKEN_ACCESS_CONTROL — `modules/conversion-banner/components/conversion-banner.php:115` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ehp_dismiss_theme_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_theme_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `modules/conversion-banner/components/ajax-handler.php:17` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `privilege / auth / code`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler install_hello_plus is [NO-GUARD | CRITICAL] with guard=wp_ajax_hello_biz_install_hp and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          hello-biz
Version:         1.2.2
Finding:         options_write via update_option
Status:          likely_true_positive_dataflow
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      update_option( Settings_Controller::SETTINGS_META_KEY, $new_settings );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
