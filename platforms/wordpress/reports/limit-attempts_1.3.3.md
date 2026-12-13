# Vulnerability Scan Report — `limit-attempts` v1.3.3

- Generated: 2026-12-13 10:38:55Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7b53b1406d2e742d2aeb804ed489d6e8bb1159f5b78b62946d19361258e9dec7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| 🟡 likely_true_positive_semgrep | 11 |
| 🟣 authz_review | 2 |
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 19 |

## Findings (candidates / confirmed)

### 🟠 LFI — `includes/edit-list-form.php:28` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/edit-list-form.php
+++ b/includes/edit-list-form.php
@@ -28 +28 @@
+			// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 			require_once( dirname( __FILE__ ) . '/' . $file . '.php' );
```

### 🟠 XSS — `includes/edit-list-form.php:98` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/edit-list-form.php
+++ b/includes/edit-list-form.php
@@ -98 +98 @@
+			// FIX: esc_html( $_GET['action'] )   /* or esc_attr / wp_kses_post depending on context */
 			href="admin.php?page=limit-attempts-deny-and-allowlist.php&amp;list=allowlist <?php echo ( isset( $_GET['action'] ) && 'edit' == $_GET['action'] ) || isset( $_GET['edit_action'] ) ? '&amp;action=edit' : ''; ?>">
```

### 🟠 LFI — `includes/edit-list-form.php:186` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/edit-list-form.php
+++ b/includes/edit-list-form.php
@@ -186 +186 @@
+		// FIX: use an allowlist; validate_file($list) and restrict to a known base dir
 		require_once( dirname( __FILE__ ) . '/' . $list . '.php' );
```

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

### 🟡 SQLI — `includes/allowlist.php:115` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/allowlist.php
+++ b/includes/allowlist.php
@@ -115 +115 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $whitelisted_items )   /* never interpolate raw */
 $whitelisted_items = $wpdb->get_results( $query, ARRAY_A );
```

### 🟡 SQLI — `includes/blocked-email.php:142` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/blocked-email.php
+++ b/includes/blocked-email.php
@@ -142 +142 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $blocked_items )   /* never interpolate raw */
 $blocked_items = $wpdb->get_results( $query, ARRAY_A );
```

### 🟡 SQLI — `includes/blocked.php:149` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/blocked.php
+++ b/includes/blocked.php
@@ -149 +149 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $blocked_items )   /* never interpolate raw */
 $blocked_items = $wpdb->get_results( $query, ARRAY_A );
```

### 🟡 SQLI — `includes/denylist-email.php:141` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/denylist-email.php
+++ b/includes/denylist-email.php
@@ -141 +141 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $blacklisted_items )   /* never interpolate raw */
 $blacklisted_items = $wpdb->get_results( $query, ARRAY_A );
```

### 🟡 SQLI — `includes/denylist.php:119` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/denylist.php
+++ b/includes/denylist.php
@@ -119 +119 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $blacklisted_items )   /* never interpolate raw */
 $blacklisted_items = $wpdb->get_results( $query, ARRAY_A );
```

### 🟡 SQLI — `includes/statistics.php:157` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/statistics.php
+++ b/includes/statistics.php
@@ -157 +157 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $statistics )   /* never interpolate raw */
 $statistics = $wpdb->get_results( $query, ARRAY_A );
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

### ⚫ XSS — `includes/edit-list-form.php:71` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/edit-list-form.php
+++ b/includes/edit-list-form.php
@@ -71 +71 @@
-			<a style="<?php echo esc_html( ( ( 'denylist' !== $file && 'allowlist' !== $file ) ? 'background: #f2eccc;' : '' ) . ( ( bws_hide_premium_options_check( $lmtttmpts_options ) && 'denylist-email' === $file ) ? 'display:none;' : '' ) ); ?>" href="<?php echo 'admin.php?page=lmtttmpts-create-new-item.php&type=' . esc_attr( $file ); ?>" class="add-new-h2"><?php esc_html_e( 'Add New', 'limit-attempts' ); ?></a>		
+			// FIX: esc_html( $file )   /* or esc_attr / wp_kses_post depending on context */
+			<a style="<?php echo esc_html( ( ( 'denylist' !== $file && 'allowlist' !== $file ) ? 'background: #f2eccc;' : '' ) . ( ( bws_hide_premium_options_check( $lmtttmpts_options ) && 'denylist-email' === $file ) ? 'display:none;' : '' ) ); ?>" href="<?php echo 'admin.php?page=lmtttmpts-create-new-item.php&type=' . esc_attr( $file ); ?>" class="add-new-h2"><?php esc_html_e( 'Add New', 'limit-attempts' ); ?></a>
```

### ⚫ XSS — `includes/edit-list-form.php:108` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/edit-list-form.php
+++ b/includes/edit-list-form.php
@@ -108 +108 @@
+		// FIX: esc_html( $list )   /* or esc_attr / wp_kses_post depending on context */
 		<div id="lmtttmpts_<?php echo esc_attr( $list ); ?>" class="lmtttmpts_list">
```

### ⚫ XSS — `includes/edit-list-form.php:128` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/edit-list-form.php
+++ b/includes/edit-list-form.php
@@ -128 +128 @@
+					// FIX: esc_html( $list )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="hidden" name="list" value="<?php echo esc_attr( $list ); ?>" />
```

### ⚫ XSS — `includes/edit-list-form.php:130` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/edit-list-form.php
+++ b/includes/edit-list-form.php
@@ -130 +130 @@
+				// FIX: esc_html( $list )   /* or esc_attr / wp_kses_post depending on context */
 				<form method="post" action="admin.php?page=limit-attempts-deny-and-allowlist.php&list=<?php echo esc_attr( $list ); ?>">
```

### ⚫ XSS — `includes/edit-list-form.php:158` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/edit-list-form.php
+++ b/includes/edit-list-form.php
@@ -158 +158 @@
+				   // FIX: esc_html( $lmtttmpts_table )   /* or esc_attr / wp_kses_post depending on context */
 				   href="admin.php?page=limit-attempts-deny-and-allowlist.php&list=<?php echo esc_attr( $lmtttmpts_table ); ?>"><?php esc_html_e( 'IP Address', 'limit-attempts' ); ?>
```

### ⚫ XSS — `includes/edit-list-form.php:172` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/edit-list-form.php
+++ b/includes/edit-list-form.php
@@ -172 +172 @@
+				   // FIX: esc_html( $lmtttmpts_table )   /* or esc_attr / wp_kses_post depending on context */
 				   href="admin.php?page=limit-attempts-deny-and-allowlist.php&amp;list=<?php echo esc_attr( $lmtttmpts_table ); ?>&amp;tab-action=<?php echo esc_attr( $lmtttmpts_table ); ?>_email"><?php esc_html_e( 'Email', 'limit-attempts' ); ?>
```

### ⚫ XSS — `includes/edit-list-form.php:223` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/edit-list-form.php
+++ b/includes/edit-list-form.php
@@ -223 +223 @@
+				// FIX: esc_html( $list )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" name="list" value="<?php echo esc_attr( $list ); ?>" />
```

### ⚫ XSS — `limit-attempts.php:1076` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/limit-attempts.php
+++ b/limit-attempts.php
@@ -1076 +1076 @@
+					// FIX: esc_html( $lmtttmpts_table )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="text" maxlength="31" name="lmtttmpts_add_to_<?php echo esc_attr( $lmtttmpts_table ); ?>"/>
```

### ⚫ XSS — `limit-attempts.php:1096` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/limit-attempts.php
+++ b/limit-attempts.php
@@ -1096 +1096 @@
+					// FIX: esc_html( $lmtttmpts_table )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="hidden" name="lmtttmpts_table" value="<?php echo esc_html( $lmtttmpts_table ); ?>" />
```

### ⚫ XSS — `limit-attempts.php:1097` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/limit-attempts.php
+++ b/limit-attempts.php
@@ -1097 +1097 @@
+					// FIX: esc_html( $_REQUEST['type'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="hidden" name="type" value="<?php echo esc_attr( sanitize_text_field( wp_unslash( $_REQUEST['type'] ) ) ); ?>" />
```

---

```
======================================
Round Summary

Target:          limit-attempts
Version:         1.3.3
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      16  FalsePositives(x-verified): 19
Root Cause:      require_once( dirname( __FILE__ ) . '/' . $file . '.php' );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
