# Vulnerability Scan Report — `wholesalex` v2.4.5

- Generated: 2026-07-26 08:25:13Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2e5fafa2c9f2507495703c338ce8b8f102218304482d318343453996ba5e7a57`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 5 |
| 🔵 inconclusive_authgated | 3 |
| 🟣 authz_review | 3 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/menu/class-wholesalex-registration.php:775` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/menu/class-wholesalex-registration.php
+++ b/includes/menu/class-wholesalex-registration.php
@@ -775 +775 @@
+							// FIX: esc_html( $_POST[ $field['name'] )   /* or esc_attr / wp_kses_post depending on context */
 							<option value="" disabled <?php echo empty( $_POST[ $field['name'] ] ) ? 'selected' : ''; ?>>Please select</option>
```

### 🟡 SSRF — `addons/recaptcha/class-recaptcha.php:331` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/addons/recaptcha/class-recaptcha.php
+++ b/addons/recaptcha/class-recaptcha.php
@@ -331 +331 @@
+// FIX: wp_http_validate_url( $verify_response ) + host allowlist before the request
 $verify_response = wp_remote_post(
```

### 🟡 SSRF — `addons/recaptcha/class-recaptcha.php:413` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/addons/recaptcha/class-recaptcha.php
+++ b/addons/recaptcha/class-recaptcha.php
@@ -413 +413 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

### 🟡 SSRF — `addons/recaptcha/class-recaptcha.php:582` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/addons/recaptcha/class-recaptcha.php
+++ b/addons/recaptcha/class-recaptcha.php
@@ -582 +582 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

### 🟡 SSRF — `includes/durbin/class-durbin-client.php:58` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/durbin/class-durbin-client.php
+++ b/includes/durbin/class-durbin-client.php
@@ -58 +58 @@
+// FIX: wp_http_validate_url( $input ) + host allowlist before the request
 wp_remote_post(
```

### 🟡 SSRF — `includes/menu/class-wholesalex-setup-wizard.php:604` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/menu/class-wholesalex-setup-wizard.php
+++ b/includes/menu/class-wholesalex-setup-wizard.php
@@ -604 +604 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

### 🔵 FILE_UPLOAD — `includes/class-wholesalex-import-export.php:374` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/class-wholesalex-import-export.php
+++ b/includes/class-wholesalex-import-export.php
@@ -374 +374 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		$upload_success = wp_handle_upload( $file, $overrides );
```

### 🔵 FILE_UPLOAD — `includes/import/class-wholesalex-dynamic-rule-csv-importer-controller.php:183` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_handle_upload, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/import/class-wholesalex-dynamic-rule-csv-importer-controller.php
+++ b/includes/import/class-wholesalex-dynamic-rule-csv-importer-controller.php
@@ -183 +183 @@
+			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 			$upload    = wp_handle_upload( $import, $overrides );
```

### 🔵 FILE_UPLOAD — `includes/import/class-wholesalex-role-csv-importer-controller.php:184` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_handle_upload, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/import/class-wholesalex-role-csv-importer-controller.php
+++ b/includes/import/class-wholesalex-role-csv-importer-controller.php
@@ -184 +184 @@
+			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 			$upload    = wp_handle_upload( $import, $overrides );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/menu/class-wholesalex-registration.php:61` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wholesalex_process_registration`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. unauth-ajax handler process_registration() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wholesalex-registration'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/menu/class-wholesalex-registration.php:62` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wholesalex_process_registration`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Authenticated ajax process_registration() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/menu/class-wholesalex-setup-wizard.php:57` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wsx_wizard_update`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax wsx_wizard_update() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/menu/class-wholesalex-registration.php:668` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/menu/class-wholesalex-registration.php
+++ b/includes/menu/class-wholesalex-registration.php
@@ -668 +668 @@
+						// FIX: esc_html( $field['type'] )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="<?php echo esc_attr($field['type']);?>" class="wsx-input woocommerce-Input woocommerce-Input--text input-text <?php echo esc_attr(isset($field['required']) && $field['required']?'wsx-field-required':'');  ?>" name="<?php echo esc_attr($field['name']); ?>" id="<?php echo esc_attr($field['name']); ?>"  value="<?php echo ( isset($_POST[$field['name']]) && ! empty( $_POST[$field['name']] ) ) ? esc_attr( wp_unslash( $_POST[$field['name']] ) ) : ''; ?>" <?php if (!empty($is_required)) echo 'required'; ?> /><?php // @codingStandardsIgnoreLine ?>
```

### ⚫ XSS — `includes/menu/class-wholesalex-registration.php:703` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/menu/class-wholesalex-registration.php
+++ b/includes/menu/class-wholesalex-registration.php
@@ -703 +703 @@
+						// FIX: esc_html( $field['type'] )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="<?php echo esc_attr($field['type']);?>" class="wsx-input woocommerce-Input woocommerce-Input--text input-text <?php echo esc_attr(isset($field['required']) && $field['required']?'wsx-field-required':'');  ?>" name="<?php echo esc_attr($field['name']); ?>" id="<?php echo esc_attr($field['name']); ?>"  value="<?php echo ( isset($_POST[$field['name']]) && ! empty( $_POST[$field['name']] ) ) ? esc_attr( wp_unslash( $_POST[$field['name']] ) ) : ''; ?>" <?php if (!empty($is_required)) echo 'required'; ?> /><?php // @codingStandardsIgnoreLine ?>
```

### ⚫ XSS — `includes/menu/class-wholesalex-registration.php:735` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/menu/class-wholesalex-registration.php
+++ b/includes/menu/class-wholesalex-registration.php
@@ -735 +735 @@
+						// FIX: esc_html( $field['type'] )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="<?php echo esc_attr($field['type']);?>" class="wsx-input woocommerce-Input  <?php echo esc_attr(isset($field['required']) && $field['required']?'wsx-field-required':'');  ?>" name="<?php echo esc_attr($field['name']); ?>" id="<?php echo esc_attr($field['name']); ?>"  value="<?php echo ( ! empty( $_POST[$field['name']] ) ) ? esc_attr( wp_unslash( $_POST[$field['name']] ) ) : ''; ?>" <?php if (!empty($is_required)) echo 'required'; ?> /><?php // @codingStandardsIgnoreLine ?>
```

### ⚫ XSS — `includes/menu/class-wholesalex-registration.php:781` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/menu/class-wholesalex-registration.php
+++ b/includes/menu/class-wholesalex-registration.php
@@ -781 +781 @@
+								// FIX: esc_html( $option['value'] )   /* or esc_attr / wp_kses_post depending on context */
 								<option value="<?php echo esc_attr( $option['value'] ); ?>" <?php echo $selected; ?>>
```

---

```
======================================
Round Summary

Target:          wholesalex
Version:         2.4.5
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      12  FalsePositives(x-verified): 4
Root Cause:      <option value="" disabled <?php echo empty( $_POST[ $field['name'] ] ) ? 'select
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
