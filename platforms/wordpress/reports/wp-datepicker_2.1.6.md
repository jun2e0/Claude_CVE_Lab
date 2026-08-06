# Vulnerability Scan Report — `wp-datepicker` v2.1.6

- Generated: 2026-08-06 02:33:20Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ebf13d968d3d08b84a38e5ce247fd31420cecc9697a8f1be473feb3ced858e64`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔶 axis_review | 5 |
| 🟣 authz_review | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 10 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `inc/functions.php:976` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/inc/functions.php
+++ b/inc/functions.php
@@ -976 +976 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option('wpdp_options', sanitize_wpdp_data($_POST['wpdp_options']));
```

### 🟢 OPTIONS_WRITE — `inc/functions_inner.php:314` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/inc/functions_inner.php
+++ b/inc/functions_inner.php
@@ -314 +314 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 $status = update_option(wpdp_new_option_name(), $updated_array);
```

### 🔵 OPTIONS_WRITE — `inc/speed_opt_template.php:25` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/speed_opt_template.php
+++ b/inc/speed_opt_template.php
@@ -25 +25 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('wpdp_enqueue_url', $wpdp_enqueue_url);
```

### 🔵 OPTIONS_WRITE — `inc/wpdp_settings.php:11` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/wpdp_settings.php
+++ b/inc/wpdp_settings.php
@@ -11 +11 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         delete_option($_GET['wpdp_delete_option']);
```

### 🔵 OPTIONS_WRITE — `inc/wpdp_settings.php:60` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/wpdp_settings.php
+++ b/inc/wpdp_settings.php
@@ -60 +60 @@
+					// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 					update_option( 'wp_datepicker', sanitize_wpdp_data($_POST['wp_datepicker']));
```

### 🔵 OPTIONS_WRITE — `inc/wpdp_settings.php:61` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/wpdp_settings.php
+++ b/inc/wpdp_settings.php
@@ -61 +61 @@
+					// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 					update_option( 'wp_datepicker_weekends', sanitize_wpdp_data($_POST['wp_datepicker_weekends']));
```

### 🔵 OPTIONS_WRITE — `inc/wpdp_settings.php:62` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/wpdp_settings.php
+++ b/inc/wpdp_settings.php
@@ -62 +62 @@
+					// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 					update_option( 'wp_datepicker_autocomplete', sanitize_wpdp_data($_POST['wp_datepicker_autocomplete']));
```

### 🔵 OPTIONS_WRITE — `inc/wpdp_settings.php:63` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/wpdp_settings.php
+++ b/inc/wpdp_settings.php
@@ -63 +63 @@
+					// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 					update_option( 'wp_datepicker_beforeShowDay', sanitize_wpdp_data($_POST['wp_datepicker_beforeShowDay']));
```

### 🔵 OPTIONS_WRITE — `inc/wpdp_settings.php:65` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/wpdp_settings.php
+++ b/inc/wpdp_settings.php
@@ -65 +65 @@
+					// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 					update_option( 'wp_datepicker_months', sanitize_wpdp_data($_POST['wp_datepicker_months']));
```

### 🔵 OPTIONS_WRITE — `inc/wpdp_settings.php:66` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/wpdp_settings.php
+++ b/inc/wpdp_settings.php
@@ -66 +66 @@
+					// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 					update_option( 'wp_datepicker_wpadmin', sanitize_wpdp_data($_POST['wp_datepicker_wpadmin']));
```

### 🔵 OPTIONS_WRITE — `inc/wpdp_settings.php:69` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/wpdp_settings.php
+++ b/inc/wpdp_settings.php
@@ -69 +69 @@
+					// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 					update_option( 'wp_datepicker_language', sanitize_wpdp_data($_POST['wp_datepicker_language']));
```

### 🔵 OPTIONS_WRITE — `inc/wpdp_settings.php:70` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/wpdp_settings.php
+++ b/inc/wpdp_settings.php
@@ -70 +70 @@
+	 				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	 				update_option( 'wp_datepicker_readonly', sanitize_wpdp_data($_POST['wp_datepicker_readonly']));
```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/functions.php:1098` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpdp_update_developer_options`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpdp_update_developer_options() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `inc/functions.php:626` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,AJAX-AUTH,FRONTEND, key=wpdp_options)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `inc/functions.php:781` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,AJAX-AUTH,FRONTEND, key=date_format)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `inc/functions.php:829` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,AJAX-AUTH,FRONTEND, key=date_format)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `inc/functions.php:919` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,AJAX-AUTH,FRONTEND, key=wpdp_options)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `inc/functions.php:1134` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `file write / delete`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler wpdb_refresh_scripts_ajax is [PUBLIC | HIGH] with guard=wpdp_nonce_action and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `inc/wpdp_settings.php:731` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/wpdp_settings.php
+++ b/inc/wpdp_settings.php
@@ -731 +731 @@
+        // FIX: esc_html( $_GET['t'] )   /* or esc_attr / wp_kses_post depending on context */
         $('.nav-tab-wrapper .nav-tab:nth-child(<?php echo esc_attr($_GET['t'])+1; ?>)').click();
```

---

```
======================================
Round Summary

Target:          wp-datepicker
Version:         2.1.6
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      18  FalsePositives(x-verified): 1
Root Cause:      update_option('wpdp_options', sanitize_wpdp_data($_POST['wpdp_options']));
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
