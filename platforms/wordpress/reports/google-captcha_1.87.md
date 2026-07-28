# Vulnerability Scan Report — `google-captcha` v1.87

- Generated: 2026-07-28 14:39:30Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d37b3bb35f443ef1ab463168e1a971fedd5610e8fda4690d096602bdfd381ae7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 5 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 3 |
| ⚫ likely_false_positive | 14 |

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `bws_menu/bws_menu.php:149` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/bws_menu/bws_menu.php
+++ b/bws_menu/bws_menu.php
@@ -149 +149 @@
+// FIX: json_decode($response) OR unserialize($response, ['allowed_classes' => false])
 $response = maybe_unserialize( wp_remote_retrieve_body( $raw_response ) );
```

### 🟡 SSRF — `bws_menu/class-bws-settings.php:1442` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/bws_menu/class-bws-settings.php
+++ b/bws_menu/class-bws-settings.php
@@ -1442 +1442 @@
+// FIX: wp_http_validate_url( $raw_response ) + host allowlist before the request
 $raw_response = wp_remote_post(
```

### 🟡 DESERIALIZE — `bws_menu/class-bws-settings.php:1453` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/bws_menu/class-bws-settings.php
+++ b/bws_menu/class-bws-settings.php
@@ -1453 +1453 @@
+// FIX: json_decode($response) OR unserialize($response, ['allowed_classes' => false])
 $response = maybe_unserialize( wp_remote_retrieve_body( $raw_response ) );
```

### 🟡 SSRF — `bws_menu/deactivation-form.php:400` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/bws_menu/deactivation-form.php
+++ b/bws_menu/deactivation-form.php
@@ -400 +400 @@
+// FIX: wp_http_validate_url( $raw_response ) + host allowlist before the request
 $raw_response = wp_remote_post(
```

### 🟡 DESERIALIZE — `bws_menu/deactivation-form.php:411` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/bws_menu/deactivation-form.php
+++ b/bws_menu/deactivation-form.php
@@ -411 +411 @@
+// FIX: json_decode($response) OR unserialize($response, ['allowed_classes' => false])
 $response = maybe_unserialize( wp_remote_retrieve_body( $raw_response ) );
```

### 🔵 SQLI — `includes/allowlist.php:390` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 3 engines agree input reaches wpdb->query, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/allowlist.php
+++ b/includes/allowlist.php
@@ -390 +390 @@
+					// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 					$result = $wpdb->query( 'DELETE FROM `' . $wpdb->prefix . 'gglcptch_allowlist` WHERE `id` IN (' . $list . ');' );
```

### 🟣 BROKEN_ACCESS_CONTROL — `google-captcha.php:1628` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gglcptch_test_keys_verification`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax gglcptch_test_keys_verification() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `bws_menu/class-bws-settings.php:1475` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:bws_submit_request_feature_action`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax bws_submit_request_feature_action() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `bws_menu/deactivation-form.php:433` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:bws_submit_uninstall_reason_action`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax bws_submit_uninstall_reason_action() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `bws_menu/bws_menu.php:144` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/bws_menu/bws_menu.php
+++ b/bws_menu/bws_menu.php
@@ -144 +144 @@
+// FIX: wp_http_validate_url( $raw_response ) + host allowlist before the request
 $raw_response = wp_remote_post( 'https://bestwebsoft.com/wp-content/plugins/paid-products/plugins/pro-license-check/1.0/', $options );
```

### ⚫ SSRF — `google-captcha.php:1045` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/google-captcha.php
+++ b/google-captcha.php
@@ -1045 +1045 @@
+// FIX: wp_http_validate_url( $resp ) + host allowlist before the request
 $resp = wp_remote_post( 'https://www.google.com/recaptcha/api/siteverify', $args );
```

### ⚫ XSS — `bws_menu/bws_menu.php:328` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/bws_menu/bws_menu.php
+++ b/bws_menu/bws_menu.php
@@ -328 +328 @@
+					// FIX: esc_html( $is_main_page )   /* or esc_attr / wp_kses_post depending on context */
 					<a href="<?php echo esc_url( ( $is_main_page ) ? self_admin_url( 'admin.php?page=bws_panel' ) : self_admin_url( 'admin.php?page=' . $page ) ); ?>">
```

### ⚫ XSS — `bws_menu/bws_menu.php:534` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/bws_menu/bws_menu.php
+++ b/bws_menu/bws_menu.php
@@ -534 +534 @@
+						// FIX: esc_html( $current_page )   /* or esc_attr / wp_kses_post depending on context */
 						<p><a href="<?php echo esc_url( self_admin_url( $current_page ) ); ?>" target="_parent"><?php esc_html_e( 'Return to BestWebSoft Panel', 'bestwebsoft' ); ?></a></p>
```

### ⚫ XSS — `bws_menu/bws_menu.php:588` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/bws_menu/bws_menu.php
+++ b/bws_menu/bws_menu.php
@@ -588 +588 @@
+											// FIX: esc_html( $current_page )   /* or esc_attr / wp_kses_post depending on context */
 											href="<?php echo esc_url( self_admin_url( $current_page . $sub_in_url ) ); ?>"><?php esc_html_e( 'All', 'bestwebsoft' ); ?>
```

### ⚫ XSS — `bws_menu/bws_menu.php:600` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/bws_menu/bws_menu.php
+++ b/bws_menu/bws_menu.php
@@ -600 +600 @@
+												// FIX: esc_html( $current_page )   /* or esc_attr / wp_kses_post depending on context */
 												href="<?php echo esc_url( self_admin_url( $current_page . $sub_in_url . '&category=' . $category_key ) ); ?>"><?php echo esc_html( $category_value['name'] ); ?>
```

### ⚫ XSS — `bws_menu/bws_menu.php:722` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/bws_menu/bws_menu.php
+++ b/bws_menu/bws_menu.php
@@ -722 +722 @@
+														// FIX: esc_html( $current_page )   /* or esc_attr / wp_kses_post depending on context */
 														<a class="button button-secondary" href="<?php echo esc_url( wp_nonce_url( self_admin_url( $current_page . '&bws_activate_plugin=' . $value_plugin['pro_version'] ), 'bws_activate_plugin' . $value_plugin['pro_version'] ) ); ?>" title="<?php esc_html_e( 'Activate this plugin', 'bestwebsoft' ); ?>"><?php esc_html_e( 'Activate', 'bestwebsoft' ); ?></a>
```

### ⚫ XSS — `bws_menu/bws_menu.php:731` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/bws_menu/bws_menu.php
+++ b/bws_menu/bws_menu.php
@@ -731 +731 @@
+														// FIX: esc_html( $current_page )   /* or esc_attr / wp_kses_post depending on context */
 														<a class="button button-secondary" href="<?php echo esc_url( wp_nonce_url( self_admin_url( $current_page . '&bws_activate_plugin=' . $key_plugin ), 'bws_activate_plugin' . $key_plugin ) ); ?>" title="<?php esc_html_e( 'Activate this plugin', 'bestwebsoft' ); ?>"><?php esc_html_e( 'Activate', 'bestwebsoft' ); ?></a>
```

### ⚫ XSS — `bws_menu/bws_menu.php:764` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/bws_menu/bws_menu.php
+++ b/bws_menu/bws_menu.php
@@ -764 +764 @@
+											// FIX: esc_html( $current_page )   /* or esc_attr / wp_kses_post depending on context */
 											href="<?php echo esc_url( self_admin_url( $current_page . $sub_in_url ) ); ?>"><?php esc_html_e( 'All', 'bestwebsoft' ); ?>
```

### ⚫ XSS — `bws_menu/bws_menu.php:776` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/bws_menu/bws_menu.php
+++ b/bws_menu/bws_menu.php
@@ -776 +776 @@
+												// FIX: esc_html( $current_page )   /* or esc_attr / wp_kses_post depending on context */
 												href="<?php echo esc_url( self_admin_url( $current_page . $sub_in_url . '&category=' . $category_key ) ); ?>"><?php echo esc_html( $category_value['name'] ); ?>
```

### ⚫ XSS — `bws_menu/class-bws-settings.php:301` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/bws_menu/class-bws-settings.php
+++ b/bws_menu/class-bws-settings.php
@@ -301 +301 @@
+					// FIX: esc_html( $_REQUEST['bws_active_tab'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo esc_attr( sanitize_text_field( wp_unslash( $_REQUEST['bws_active_tab'] ) ) );
```

### ⚫ XSS — `includes/allowlist.php:54` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/allowlist.php
+++ b/includes/allowlist.php
@@ -54 +54 @@
+					// FIX: esc_html( $_POST['gglcptch_add_to_allowlist'] )   /* or esc_attr / wp_kses_post depending on context */
 					<button class="page-title-action" name="gglcptch_show_allowlist_form" value="on"<?php echo ( isset( $_POST['gglcptch_add_to_allowlist'] ) ) ? ' style="display: none;"' : ''; ?> /><?php esc_html_e( 'Add New', 'google-captcha' ); ?></button>
```

### ⚫ XSS — `includes/allowlist.php:184` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/allowlist.php
+++ b/includes/allowlist.php
@@ -184 +184 @@
+			// FIX: esc_html( $label )   /* or esc_attr / wp_kses_post depending on context */
 			<p><?php echo esc_html( $label ); ?></p>
```

### ⚫ LFI — `includes/class-gglcptch-settings-tabs.php:142` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-gglcptch-settings-tabs.php
+++ b/includes/class-gglcptch-settings-tabs.php
@@ -142 +142 @@
+				// FIX: use an allowlist; validate_file($this) and restrict to a known base dir
 				$this->options['fsp_error_message'] = isset( $_POST['gglcptch_fsp_error_message'] ) ? sanitize_text_field( wp_unslash( $_POST['gglcptch_fsp_error_message'] ) ) : __( 'Password must be at least {min_length} characters long and include uppercase and lowercase letters and numbers.', 'google-captcha' );
```

---

```
======================================
Round Summary

Target:          google-captcha
Version:         1.87
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      9  FalsePositives(x-verified): 14
Root Cause:      $response = maybe_unserialize( wp_remote_retrieve_body( $raw_response ) );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
