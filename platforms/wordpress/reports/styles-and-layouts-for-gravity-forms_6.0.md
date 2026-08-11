# Vulnerability Scan Report — `styles-and-layouts-for-gravity-forms` v6.0

- Generated: 2026-08-11 05:52:51Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `eaa2b802d99521163c1e1da3e762587064c8e2c19c9c4121f21906583a3aa728`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🔵 inconclusive_authgated | 5 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `includes/admin/fetch/stla-admin-fetch-anispam.php:128` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/admin/fetch/stla-admin-fetch-anispam.php
+++ b/includes/admin/fetch/stla-admin-fetch-anispam.php
@@ -128 +128 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		$has_uploaded = update_option( 'gf_stla_antispam_settings_' . $form_id, $antispam_settings );
```

### 🔵 OPTIONS_WRITE — `includes/admin/fetch/stla-admin-fetch-content-area.php:357` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/admin/fetch/stla-admin-fetch-content-area.php
+++ b/includes/admin/fetch/stla-admin-fetch-content-area.php
@@ -357 +357 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( 'gf_stla_form_id_' . $form_id, $styler_settings );
```

### 🔵 OPTIONS_WRITE — `includes/admin/fetch/stla-admin-fetch-content-area.php:358` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/admin/fetch/stla-admin-fetch-content-area.php
+++ b/includes/admin/fetch/stla-admin-fetch-content-area.php
@@ -358 +358 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( 'gf_stla_general_settings' . $form_id, $general_settings );
```

### 🔵 OPTIONS_WRITE — `includes/admin/fetch/stla-admin-fetch-content-area.php:359` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/admin/fetch/stla-admin-fetch-content-area.php
+++ b/includes/admin/fetch/stla-admin-fetch-content-area.php
@@ -359 +359 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( 'gf_stla_field_id_' . $form_id, $styler_fields_settings );
```

### 🔵 OPTIONS_WRITE — `includes/admin/fetch/stla-admin-fetch-content-area.php:408` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/admin/fetch/stla-admin-fetch-content-area.php
+++ b/includes/admin/fetch/stla-admin-fetch-content-area.php
@@ -408 +408 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( 'gf_stla_booster_settings', $booster_settings );
```

### 🔶 BROKEN_ACCESS_CONTROL — `helpers/utils/class-gf-stla-review.php:68` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ajax_handler is [ANY-LOGGED-IN? | HIGH] with guard=gf_stla_review_action and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          styles-and-layouts-for-gravity-forms
Version:         6.0
Finding:         options_write via update_option
Status:          inconclusive_authgated
Candidates:      6  FalsePositives(x-verified): 0
Root Cause:      $has_uploaded = update_option( 'gf_stla_antispam_settings_' . $form_id, $antispa
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
