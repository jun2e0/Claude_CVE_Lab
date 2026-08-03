# Vulnerability Scan Report — `customize-my-account-for-woocommerce` v4.5.0

- Generated: 2026-08-03 10:12:30Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7b9ea5f149271f86385655db65b939bb217accbfcbc00e8322973d4f442d430e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 2 |
| 🟣 authz_review | 3 |
| ⚫ likely_false_positive | 9 |

## Findings (candidates / confirmed)

### 🟢 AUTH_BYPASS — `include/wcmamtx_extra_functions.php:106` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_set_current_user`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. AUTH_BYPASS candidate via dataflow [multi-hop]: taint reaches wp_set_current_user

**Suggested fix (diff):**

```diff
--- a/include/wcmamtx_extra_functions.php
+++ b/include/wcmamtx_extra_functions.php
@@ -106 +106 @@
+// FIX: compare secrets with hash_equals() (never == / !=), and never call wp_set_auth_cookie() on a path the request itself can choose the user for
 wp_set_current_user( $user_id );
```

### 🔵 OPTIONS_WRITE — `include/admin/admin_settings.php:20` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/include/admin/admin_settings.php
+++ b/include/admin/admin_settings.php
@@ -20 +20 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option( $option_name, $new_value );
```

### 🔵 FILE_UPLOAD — `include/sysbasics-avatar-upload.php:354` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches wp_handle_upload, but the code path is guarded (auth, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/include/sysbasics-avatar-upload.php
+++ b/include/sysbasics-avatar-upload.php
@@ -354 +354 @@
-			$movefile = wp_handle_upload( $uploaded_file, array( 
+			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
+			$movefile = wp_handle_upload( $uploaded_file, array(
```

### 🟣 BROKEN_ACCESS_CONTROL — `include/sysbasics-avatar-upload.php:18` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:handle_ajax_file_upload`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax backend_ajax_file_uploader() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `include/sysbasics-avatar-upload.php:25` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wcmam_save_avatar`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax wcmam_save_avatar() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `include/wcmamtx_extra_functions.php:112` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wcmamtx_ajax_register`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler wcmamtx_ajax_register_handler() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['woocommerce-register'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `include/wcmamtx-customizer.php:350` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/include/wcmamtx-customizer.php
+++ b/include/wcmamtx-customizer.php
@@ -350 +350 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( 'https://sysbasics.com/wp-json/wcmamtx/v1/quick-help', [
```

### ⚫ XSS — `templates/myaccount/form-login-popup.php:54` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/myaccount/form-login-popup.php
+++ b/templates/myaccount/form-login-popup.php
@@ -54 +54 @@
+                    // FIX: esc_html( $_POST['username'] )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="text" class="woocommerce-Input woocommerce-Input--text input-text" name="username" id="username" autocomplete="username" value="<?php echo ( ! empty( $_POST['username'] ) && is_string( $_POST['username'] ) ) ? esc_attr( wp_unslash( $_POST['username'] ) ) : ''; ?>" required aria-required="true" /><?php // @codingStandardsIgnoreLine ?>
```

### ⚫ XSS — `templates/myaccount/form-login-popup.php:154` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/myaccount/form-login-popup.php
+++ b/templates/myaccount/form-login-popup.php
@@ -154 +154 @@
+                            // FIX: esc_html( $_POST['username'] )   /* or esc_attr / wp_kses_post depending on context */
                             <input type="text" class="woocommerce-Input woocommerce-Input--text input-text" name="username" id="reg_username" autocomplete="username" value="<?php echo ( ! empty( $_POST['username'] ) ) ? esc_attr( wp_unslash( $_POST['username'] ) ) : ''; ?>" required aria-required="true" /><?php // @codingStandardsIgnoreLine ?>
```

### ⚫ XSS — `templates/myaccount/form-login-popup.php:161` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/myaccount/form-login-popup.php
+++ b/templates/myaccount/form-login-popup.php
@@ -161 +161 @@
+                        // FIX: esc_html( $_POST['email'] )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="email" class="woocommerce-Input woocommerce-Input--text input-text" name="email" id="reg_email" autocomplete="email" value="<?php echo ( ! empty( $_POST['email'] ) ) ? esc_attr( wp_unslash( $_POST['email'] ) ) : ''; ?>" required aria-required="true" /><?php // @codingStandardsIgnoreLine ?>
```

### ⚫ XSS — `templates/myaccount/form-login.php:75` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/myaccount/form-login.php
+++ b/templates/myaccount/form-login.php
@@ -75 +75 @@
+                                // FIX: esc_html( $_POST['username'] )   /* or esc_attr / wp_kses_post depending on context */
                                 <input type="text" class="woocommerce-Input woocommerce-Input--text input-text" name="username" id="username" autocomplete="username" value="<?php echo ( ! empty( $_POST['username'] ) && is_string( $_POST['username'] ) ) ? esc_attr( wp_unslash( $_POST['username'] ) ) : ''; ?>" required aria-required="true" /><?php // @codingStandardsIgnoreLine ?>
```

### ⚫ XSS — `templates/myaccount/form-login.php:93` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/myaccount/form-login.php
+++ b/templates/myaccount/form-login.php
@@ -93 +93 @@
+                            // FIX: esc_html( $_skip_guest )   /* or esc_attr / wp_kses_post depending on context */
                             <?php if ( $_skip_guest ) : ?><input type="hidden" name="redirect" value="<?php echo esc_url( $frontend_url ); ?>"><?php endif; ?>
```

### ⚫ XSS — `templates/myaccount/form-login.php:161` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/myaccount/form-login.php
+++ b/templates/myaccount/form-login.php
@@ -161 +161 @@
+                                        // FIX: esc_html( $_POST['username'] )   /* or esc_attr / wp_kses_post depending on context */
                                         <input type="text" class="woocommerce-Input woocommerce-Input--text input-text" name="username" id="reg_username" autocomplete="username" value="<?php echo ( ! empty( $_POST['username'] ) ) ? esc_attr( wp_unslash( $_POST['username'] ) ) : ''; ?>" required aria-required="true" /><?php // @codingStandardsIgnoreLine ?>
```

### ⚫ XSS — `templates/myaccount/form-login.php:170` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/myaccount/form-login.php
+++ b/templates/myaccount/form-login.php
@@ -170 +170 @@
+                                    // FIX: esc_html( $_POST['email'] )   /* or esc_attr / wp_kses_post depending on context */
                                     <input type="email" class="woocommerce-Input woocommerce-Input--text input-text" name="email" id="reg_email" autocomplete="email" value="<?php echo ( ! empty( $_POST['email'] ) ) ? esc_attr( wp_unslash( $_POST['email'] ) ) : ''; ?>" required aria-required="true" /><?php // @codingStandardsIgnoreLine ?>
```

### ⚫ XSS — `templates/myaccount/form-login.php:190` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/myaccount/form-login.php
+++ b/templates/myaccount/form-login.php
@@ -190 +190 @@
+                                // FIX: esc_html( $_skip_guest )   /* or esc_attr / wp_kses_post depending on context */
                                 <?php if ( $_skip_guest ) : ?><input type="hidden" name="redirect" value="<?php echo esc_url( $frontend_url ); ?>"><?php endif; ?>
```

---

```
======================================
Round Summary

Target:          customize-my-account-for-woocommerce
Version:         4.5.0
Finding:         auth_bypass via wp_set_current_user
Status:          likely_true_positive_dataflow
Candidates:      6  FalsePositives(x-verified): 9
Root Cause:      wp_set_current_user( $user_id );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
