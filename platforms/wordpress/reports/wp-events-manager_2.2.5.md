# Vulnerability Scan Report — `wp-events-manager` v2.2.5

- Generated: 2026-08-02 07:21:28Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3bc76133ce6d4e3b28aa194e09a98258f855b3aa03b64493757e2ae9af1745b8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `inc/Admin/SettingsManager.php:571` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [interprocedural (param $data)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/inc/Admin/SettingsManager.php
+++ b/inc/Admin/SettingsManager.php
@@ -571 +571 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option( $key, absint( wp_unslash( $data[ $key ] ) ) );
```

### 🟢 AUTH_BYPASS — `inc/class-wpems-user-process.php:196` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_signon`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. AUTH_BYPASS candidate via dataflow [multi-hop]: taint reaches wp_signon

**Suggested fix (diff):**

```diff
--- a/inc/class-wpems-user-process.php
+++ b/inc/class-wpems-user-process.php
@@ -196 +196 @@
+// FIX: compare secrets with hash_equals() (never == / !=), and never call wp_set_auth_cookie() on a path the request itself can choose the user for
 $user = wp_signon( apply_filters( 'event_auth_login_credentials', $creds ), $secure_cookie );
```

## Cross-verified false positives

### ⚫ XSS — `templates/shortcodes/forgot-password.php:30` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/shortcodes/forgot-password.php
+++ b/templates/shortcodes/forgot-password.php
@@ -30 +30 @@
+				// FIX: esc_html( $_POST['user_login'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="text" name="user_login" id="user_login" class="input" value="<?php echo esc_attr( ! empty( $_POST['user_login'] ) ? sanitize_text_field( wp_unslash( $_POST['user_login'] ) ) : '' ); ?>" size="20" /></label>
```

### ⚫ XSS — `templates/shortcodes/form-login.php:25` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/shortcodes/form-login.php
+++ b/templates/shortcodes/form-login.php
@@ -25 +25 @@
+		// FIX: esc_html( $_POST['user_login'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="text" name="user_login" id="user_login" class="input" value="<?php echo esc_attr( ! empty( $_POST['user_login'] ) ? sanitize_text_field( wp_unslash( $_POST['user_login'] ) ) : '' ); ?>" size="20" /></label>
```

### ⚫ XSS — `templates/shortcodes/form-register.php:25` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/shortcodes/form-register.php
+++ b/templates/shortcodes/form-register.php
@@ -25 +25 @@
+		// FIX: esc_html( $_POST['user_login'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="text" name="user_login" id="user_login" class="input" value="<?php echo esc_attr( ! empty( $_POST['user_login'] ) ? sanitize_text_field( wp_unslash( $_POST['user_login'] ) ) : '' ); ?>" size="20" />
```

### ⚫ XSS — `templates/shortcodes/form-register.php:30` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/shortcodes/form-register.php
+++ b/templates/shortcodes/form-register.php
@@ -30 +30 @@
+		// FIX: esc_html( $_POST['user_email'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="email" name="user_email" id="user_email" class="input" value="<?php echo esc_attr( ! empty( $_POST['user_email'] ) ? sanitize_email( wp_unslash( $_POST['user_email'] ) ) : '' ); ?>" size="25" />
```

---

```
======================================
Round Summary

Target:          wp-events-manager
Version:         2.2.5
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 4
Root Cause:      update_option( $key, absint( wp_unslash( $data[ $key ] ) ) );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
