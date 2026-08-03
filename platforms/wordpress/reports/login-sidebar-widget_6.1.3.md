# Vulnerability Scan Report — `login-sidebar-widget` v6.1.3

- Generated: 2026-08-03 10:15:50Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `40cca648404f212eedf7bbe12e04230f0d531de6a5cc73cf6e65da7d67ce47bd`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 5 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 XSS — `includes/class-login-form.php:133` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-login-form.php
+++ b/includes/class-login-form.php
@@ -133 +133 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo stripslashes(get_option('custom_style_ap'));
```

### 🟢 AUTH_BYPASS — `process.php:29` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_signon`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. AUTH_BYPASS candidate via dataflow [multi-hop]: taint reaches wp_signon

**Suggested fix (diff):**

```diff
--- a/process.php
+++ b/process.php
@@ -29 +29 @@
+// FIX: compare secrets with hash_equals() (never == / !=), and never call wp_set_auth_cookie() on a path the request itself can choose the user for
 $user = wp_signon($creds, true);
```

### 🔵 OPTIONS_WRITE — `includes/class-settings.php:24` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-settings.php
+++ b/includes/class-settings.php
@@ -24 +24 @@
+							// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 							update_option( $key, sanitize_text_field($_REQUEST[$key]) );
```

### 🔵 OPTIONS_WRITE — `includes/class-settings.php:26` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-settings.php
+++ b/includes/class-settings.php
@@ -26 +26 @@
+							// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 							update_option( $key, esc_html($_REQUEST[$key]) );
```

### 🔵 OPTIONS_WRITE — `includes/class-settings.php:28` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-settings.php
+++ b/includes/class-settings.php
@@ -28 +28 @@
+							// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 							update_option( $key, esc_textarea($_REQUEST[$key]) );
```

### 🔵 OPTIONS_WRITE — `includes/class-settings.php:30` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-settings.php
+++ b/includes/class-settings.php
@@ -30 +30 @@
+							// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 							update_option( $key, sanitize_text_field($_REQUEST[$key]) );
```

### 🔵 OPTIONS_WRITE — `includes/class-settings.php:38` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-settings.php
+++ b/includes/class-settings.php
@@ -38 +38 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'custom_style_ap',  sanitize_text_field($_POST['custom_style_ap']) );
```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `process.php:33` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/process.php
+++ b/process.php
@@ -33 +33 @@
+                // FIX: wp_safe_redirect( wp_validate_redirect( $_POST['redirect'], home_url() ) )
                 wp_redirect(apply_filters('lwws_login_redirect', sanitize_text_field($_POST['redirect']), $user->ID));
```

---

```
======================================
Round Summary

Target:          login-sidebar-widget
Version:         6.1.3
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      7  FalsePositives(x-verified): 1
Root Cause:      echo stripslashes(get_option('custom_style_ap'));
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
