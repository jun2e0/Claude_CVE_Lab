# Vulnerability Scan Report — `multilanguage` v1.5.2

- Generated: 2026-08-13 22:27:08Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5f198c2d77921805a664d5e3c3cac8cb2a0d49c09b7e65a02e5d8812a0f1c594`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 5 |
| 🔶 axis_review | 1 |
| 🟣 authz_review | 3 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 3 |
| ⚫ likely_false_positive | 9 |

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

### 🟡 SSRF — `bws_menu/class-bws-settings.php:1433` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/bws_menu/class-bws-settings.php
+++ b/bws_menu/class-bws-settings.php
@@ -1433 +1433 @@
+// FIX: wp_http_validate_url( $raw_response ) + host allowlist before the request
 $raw_response = wp_remote_post(
```

### 🟡 DESERIALIZE — `bws_menu/class-bws-settings.php:1444` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/bws_menu/class-bws-settings.php
+++ b/bws_menu/class-bws-settings.php
@@ -1444 +1444 @@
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

### 🟢 HEADER_INJECTION — `multilanguage.php:685` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [interprocedural (param $new_cookie)]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/multilanguage.php
+++ b/multilanguage.php
@@ -685 +685 @@
+// FIX: strip CR/LF and sanitize before header( $new_cookie )
 setcookie( 'mltlngg_language', $new_cookie, time() + 30 * DAY_IN_SECONDS, '/', '.' . $host, is_ssl() );
```

### 🔵 FILE_UPLOAD — `includes/table.php:399` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches move_uploaded_file, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/table.php
+++ b/includes/table.php
@@ -399 +399 @@
+								// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 								if ( move_uploaded_file( sanitize_text_field( $_FILES['mltlngg_upload_flag']['tmp_name'] ), $uploadfile ) ) {
```

### 🟣 BROKEN_ACCESS_CONTROL — `multilanguage.php:3928` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mltlngg_ajax_callback`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax mltlngg_ajax_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `bws_menu/class-bws-settings.php:1466` (medium confidence)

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

### 🔶 BROKEN_ACCESS_CONTROL — `multilanguage.php:2171` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler mltlngg_ajax_callback is [PUBLIC | HIGH] with guard=mltlngg-ajax-nonce and no capability check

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

---

```
======================================
Round Summary

Target:          multilanguage
Version:         1.5.2
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      11  FalsePositives(x-verified): 9
Root Cause:      $response = maybe_unserialize( wp_remote_retrieve_body( $raw_response ) );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
