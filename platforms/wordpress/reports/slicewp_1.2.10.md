# Vulnerability Scan Report — `slicewp` v1.2.10

- Generated: 2026-07-26 23:56:16Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `451605339a1680000c2f5734b6efc8a677018488454ef2467e1ca338a1a28268`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 12 |
| 🟡 likely_true_positive_semgrep | 11 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 3 |
| 🟣 authz_review | 6 |
| ⚪ needs_review | 5 |
| ⚫ likely_false_positive | 95 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/admin/affiliates/views/view-review-affiliate.php:182` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/includes/admin/affiliates/views/view-review-affiliate.php
+++ b/includes/admin/affiliates/views/view-review-affiliate.php
@@ -182 +182 @@
+						// FIX: esc_html( $_POST['application_status'] )   /* or esc_attr / wp_kses_post depending on context */
 						<option value="application_approved" <?php echo ( ! empty( $_POST['application_status'] ) ? selected( $_POST['application_status'], 'application_approved', false ) : '' ); ?>><?php echo __('Approved', 'slicewp'); ?></option>
```

### 🟠 XSS — `includes/admin/affiliates/views/view-review-affiliate.php:183` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/includes/admin/affiliates/views/view-review-affiliate.php
+++ b/includes/admin/affiliates/views/view-review-affiliate.php
@@ -183 +183 @@
+						// FIX: esc_html( $_POST['application_status'] )   /* or esc_attr / wp_kses_post depending on context */
 						<option value="application_rejected" <?php echo ( ! empty( $_POST['application_status'] ) ? selected( $_POST['application_status'], 'application_rejected', false ) : '' ); ?>><?php echo __('Rejected', 'slicewp'); ?></option>
```

### 🟠 XSS — `includes/admin/settings/functions-actions-settings.php:315` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/functions-actions-settings.php
+++ b/includes/admin/settings/functions-actions-settings.php
@@ -315 +315 @@
+// FIX: esc_html( $email_content )   /* or esc_attr / wp_kses_post depending on context */
 echo $email_content;
```

### 🟠 XSS — `includes/admin/settings/views/view-settings-tab-general.php:112` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/views/view-settings-tab-general.php
+++ b/includes/admin/settings/views/view-settings-tab-general.php
@@ -112 +112 @@
+				// FIX: esc_html( $_POST['settings'] )   /* or esc_attr / wp_kses_post depending on context */
 				<option value="first" <?php echo selected( ( ! empty( $_POST['settings']['affiliate_credit'] ) ? $_POST['settings']['affiliate_credit'] : ( empty( $_POST ) ? slicewp_get_setting( 'affiliate_credit' ) : '' ) ) , 'first' ); ?>><?php echo __( 'First Affiliate', 'slicewp' ); ?></option>
```

### 🟠 XSS — `includes/admin/settings/views/view-settings-tab-general.php:113` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/views/view-settings-tab-general.php
+++ b/includes/admin/settings/views/view-settings-tab-general.php
@@ -113 +113 @@
+				// FIX: esc_html( $_POST['settings'] )   /* or esc_attr / wp_kses_post depending on context */
 				<option value="last" <?php echo selected( ( ! empty( $_POST['settings']['affiliate_credit'] ) ? $_POST['settings']['affiliate_credit'] : ( empty( $_POST ) ? slicewp_get_setting( 'affiliate_credit' ) : '' ) ) , 'last' ); ?>><?php echo __( 'Last Affiliate', 'slicewp' ); ?></option>
```

### 🟠 XSS — `includes/admin/settings/views/view-settings-tab-general.php:304` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/views/view-settings-tab-general.php
+++ b/includes/admin/settings/views/view-settings-tab-general.php
@@ -304 +304 @@
+				// FIX: esc_html( $_POST['settings'] )   /* or esc_attr / wp_kses_post depending on context */
 				<option value="before" <?php echo selected( ( ! empty( $_POST['settings']['currency_symbol_position'] ) ? $_POST['settings']['currency_symbol_position'] : ( empty( $_POST ) ? slicewp_get_setting( 'currency_symbol_position' ) : '' ) ) , 'before' ); ?>><?php echo __( 'Before amount', 'slicewp' ); ?></option>
```

### 🟠 XSS — `includes/admin/settings/views/view-settings-tab-general.php:305` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/views/view-settings-tab-general.php
+++ b/includes/admin/settings/views/view-settings-tab-general.php
@@ -305 +305 @@
+				// FIX: esc_html( $_POST['settings'] )   /* or esc_attr / wp_kses_post depending on context */
 				<option value="after" <?php echo selected( ( ! empty( $_POST['settings']['currency_symbol_position'] ) ? $_POST['settings']['currency_symbol_position'] : ( empty( $_POST ) ? slicewp_get_setting( 'currency_symbol_position' ) : '' ) ) , 'after' ); ?>><?php echo __( 'After amount', 'slicewp' ); ?></option>
```

### 🟠 XSS — `includes/admin/settings/views/view-settings-tab-general.php:306` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/views/view-settings-tab-general.php
+++ b/includes/admin/settings/views/view-settings-tab-general.php
@@ -306 +306 @@
+				// FIX: esc_html( $_POST['settings'] )   /* or esc_attr / wp_kses_post depending on context */
 				<option value="before_space" <?php echo selected( ( ! empty( $_POST['settings']['currency_symbol_position'] ) ? $_POST['settings']['currency_symbol_position'] : ( empty( $_POST ) ? slicewp_get_setting( 'currency_symbol_position' ) : '' ) ) , 'before_space' ); ?>><?php echo __( 'Before amount with space', 'slicewp' ); ?></option>
```

### 🟠 XSS — `includes/admin/settings/views/view-settings-tab-general.php:307` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/views/view-settings-tab-general.php
+++ b/includes/admin/settings/views/view-settings-tab-general.php
@@ -307 +307 @@
+				// FIX: esc_html( $_POST['settings'] )   /* or esc_attr / wp_kses_post depending on context */
 				<option value="after_space" <?php echo selected( ( ! empty( $_POST['settings']['currency_symbol_position'] ) ? $_POST['settings']['currency_symbol_position'] : ( empty( $_POST ) ? slicewp_get_setting( 'currency_symbol_position' ) : '' ) ) , 'after_space' ); ?>><?php echo __( 'After amount with space', 'slicewp' ); ?></option>
```

### 🟠 LFI — `includes/base/notes/class-outputter-notes.php:67` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/base/notes/class-outputter-notes.php
+++ b/includes/base/notes/class-outputter-notes.php
@@ -67 +67 @@
+			// FIX: use an allowlist; validate_file($notes) and restrict to a known base dir
 			$notes = ( ! empty( $_POST['note_ids'] ) ? slicewp_get_notes( array( 'include' => array_map( 'absint', explode( ',', $_POST['note_ids'] ) ) ) ) : array() );
```

### 🟠 HEADER_INJECTION — `includes/users/shortcodes/functions.php:72` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/includes/users/shortcodes/functions.php
+++ b/includes/users/shortcodes/functions.php
@@ -72 +72 @@
+	// FIX: strip CR/LF and sanitize before header( $reset_password_cookie )
 	setcookie( $reset_password_cookie, sprintf( '%d:%s', $user_id, wp_unslash( $_GET['key'] ) ), 0, $reset_password_path, COOKIE_DOMAIN, is_ssl(), true );
```

### 🟠 XSS — `templates/affiliate-area/affiliate-account-tab-commissions.php:33` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/templates/affiliate-area/affiliate-account-tab-commissions.php
+++ b/templates/affiliate-area/affiliate-account-tab-commissions.php
@@ -33 +33 @@
+        // FIX: esc_html( $payment_id )   /* or esc_attr / wp_kses_post depending on context */
         echo sprintf( __( 'Showing all the commissions from Payout #%d.<br><a href="%s">View all commissions.</a><br><br>', 'slicewp' ), $payment_id, $redirect_url );
```

### 🟡 XSS — `includes/admin/payouts/views/view-create-payout.php:144` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/payouts/views/view-create-payout.php
+++ b/includes/admin/payouts/views/view-create-payout.php
@@ -144 +144 @@
+// FIX: esc_html( $affiliate_id )   /* or esc_attr / wp_kses_post depending on context */
 echo '<option value="' . $affiliate_id . '" selected="selected">' . $user->first_name . ' ' . $user->last_name . ' (' . $user->user_email . ')' . '</option>';
```

### 🟡 XSS — `includes/base/abstracts/abstract-class-list-table.php:615` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/base/abstracts/abstract-class-list-table.php
+++ b/includes/base/abstracts/abstract-class-list-table.php
@@ -615 +615 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 printf( "<option %s value='%s'>%s</option>\n",
```

### 🟡 SSRF — `includes/base/functions-actions-ajax.php:119` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/base/functions-actions-ajax.php
+++ b/includes/base/functions-actions-ajax.php
@@ -119 +119 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( add_query_arg( array( 'edde_api_action' => 'register_website', 'license_key' => $license_key, 'url' => $website_url ), 'https://slicewp.com/' ), array( 'timeout' => 30, 'sslverify' => false, 'headers' => array( 'Cache-Control' => 'no-cache' ) ) );
```

### 🟡 SSRF — `includes/base/functions-actions-ajax.php:123` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/base/functions-actions-ajax.php
+++ b/includes/base/functions-actions-ajax.php
@@ -123 +123 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( add_query_arg( array( 'edde_api_action' => 'register_website', 'license_key' => $license_key, 'url' => $website_url ), 'https://license.slicewp.com/' ), array( 'timeout' => 30, 'sslverify' => false, 'headers' => array( 'Cache-Control' => 'no-cache' ) ) );
```

### 🟡 SSRF — `includes/base/functions-actions-ajax.php:190` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/base/functions-actions-ajax.php
+++ b/includes/base/functions-actions-ajax.php
@@ -190 +190 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( add_query_arg( array( 'edde_api_action' => 'deregister_website', 'license_key' => $license_key, 'url' => $website_url ), 'https://slicewp.com/' ), array( 'timeout' => 30, 'sslverify' => false, 'headers' => array( 'Cache-Control' => 'no-cache' ) ) );
```

### 🟡 SSRF — `includes/base/functions-actions-ajax.php:194` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/base/functions-actions-ajax.php
+++ b/includes/base/functions-actions-ajax.php
@@ -194 +194 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( add_query_arg( array( 'edde_api_action' => 'deregister_website', 'license_key' => $license_key, 'url' => $website_url ), 'https://license.slicewp.com/' ), array( 'timeout' => 30, 'sslverify' => false, 'headers' => array( 'Cache-Control' => 'no-cache' ) ) );
```

### 🟡 XSS — `includes/base/notes/class-outputter-notes.php:75` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/base/notes/class-outputter-notes.php
+++ b/includes/base/notes/class-outputter-notes.php
@@ -75 +75 @@
+// FIX: esc_html( $notes )   /* or esc_attr / wp_kses_post depending on context */
 echo '<span class="slicewp-card-title">' . sprintf( __( 'Notes', 'slicewp' ) . '</span>' . ' <div class="slicewp-notes-count-wrapper">(<span class="slicewp-notes-count">%d</span>)</div>', count( $notes ) );
```

### 🟡 XSS — `includes/base/notes/class-outputter-notes.php:96` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/base/notes/class-outputter-notes.php
+++ b/includes/base/notes/class-outputter-notes.php
@@ -96 +96 @@
+// FIX: esc_html( $notes )   /* or esc_attr / wp_kses_post depending on context */
 echo '<a href="#">' . sprintf( __( 'View all %s notes', 'slicewp' ), '<span class="slicewp-notes-count">' . count( $notes ) . '</span>' ) . '</a>';
```

### 🟡 XSS — `includes/users/class-list-table-affiliate-account-commissions.php:206` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/users/class-list-table-affiliate-account-commissions.php
+++ b/includes/users/class-list-table-affiliate-account-commissions.php
@@ -206 +206 @@
+// FIX: esc_html( $args )   /* or esc_attr / wp_kses_post depending on context */
 echo slicewp_element_date_range_picker( $args );
```

### 🟡 XSS — `includes/users/class-list-table-affiliate-account-payments.php:197` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/users/class-list-table-affiliate-account-payments.php
+++ b/includes/users/class-list-table-affiliate-account-payments.php
@@ -197 +197 @@
+// FIX: esc_html( $args )   /* or esc_attr / wp_kses_post depending on context */
 echo slicewp_element_date_range_picker( $args );
```

### 🟡 XSS — `includes/users/class-list-table-affiliate-account-visits.php:138` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/users/class-list-table-affiliate-account-visits.php
+++ b/includes/users/class-list-table-affiliate-account-visits.php
@@ -138 +138 @@
+// FIX: esc_html( $args )   /* or esc_attr / wp_kses_post depending on context */
 echo slicewp_element_date_range_picker( $args );
```

### 🟢 LFI — `includes/admin/functions.php:218` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $args)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/admin/functions.php
+++ b/includes/admin/functions.php
@@ -218 +218 @@
+// FIX: use an allowlist; validate_file($output) and restrict to a known base dir
 $output = '<select id="' . esc_attr( $args['id'] ) . '" name="' . esc_attr( $args['name'] ) . ( $args['is_multiple'] ? '[]' : '' ) .  '" class="slicewp-select2 slicewp-select2-users-autocomplete" data-affiliates="' . ( $args['user_type'] == 'affiliate' ? 'include' : ( $args['user_type'] == 'non_affiliate' ? 'exclude' : '' ) ) . '" data-return-value="' . ( $args['user_type'] == 'affiliate' ? 'affiliate_id' : 'user_id' ) . '" ' . ( $args['is_multiple'] ? 'multiple' : '' ) . ' ' . ( $args['is_disabled'] ? 'disabled' : '' ) . ' data-user-role="' . esc_attr( $args['user_role'] ) . '"' . ' placeholder="' . esc_attr( $args['placeholder'] ) . '"' . $data_attributes . ' data-nonce="' . wp_create_nonce( 'slicewp_user_search' ) . '">';
```

### 🔵 XSS — `includes/admin/affiliates/views/view-add-affiliate.php:131` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/admin/affiliates/views/view-add-affiliate.php
+++ b/includes/admin/affiliates/views/view-add-affiliate.php
@@ -131 +131 @@
+								// FIX: esc_html( $_POST['welcome_email'] )   /* or esc_attr / wp_kses_post depending on context */
 								<input id="slicewp-affiliate-welcome-email" class="slicewp-toggle slicewp-toggle-round" name="welcome_email" type="checkbox" value="1" <?php echo ( ! empty( $_POST['welcome_email'] ) ? 'checked="checked"' : '' ); ?> />
```

### 🔵 LFI — `includes/base/functions-actions-ajax.php:42` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches include/require, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/base/functions-actions-ajax.php
+++ b/includes/base/functions-actions-ajax.php
@@ -42 +42 @@
+	// FIX: use an allowlist; validate_file($affiliates) and restrict to a known base dir
 	if ( $affiliates == 'include' ) {
```

### 🔵 HEADER_INJECTION — `includes/users/shortcodes/functions-actions-shortcodes.php:727` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches setcookie, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/users/shortcodes/functions-actions-shortcodes.php
+++ b/includes/users/shortcodes/functions-actions-shortcodes.php
@@ -727 +727 @@
+    // FIX: strip CR/LF and sanitize before header( $reset_password_cookie )
     setcookie( $reset_password_cookie, ' ', time() - YEAR_IN_SECONDS, $reset_password_path, COOKIE_DOMAIN, is_ssl(), true );
```

### ⚪ XSS — `includes/admin/payouts/views/view-create-payout.php:44` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin/payouts/views/view-create-payout.php
+++ b/includes/admin/payouts/views/view-create-payout.php
@@ -44 +44 @@
+						// FIX: esc_html( $request['date_range'] )   /* or esc_attr / wp_kses_post depending on context */
 						<option value="up_to" <?php echo ( ( ! empty( $request['date_range'] ) && $request['date_range'] == 'up_to' ) ? 'selected="selected"' : '' ); ?>><?php echo __( 'Unpaid commissions up to...', 'slicewp' ); ?></option>
```

### ⚪ XSS — `includes/admin/payouts/views/view-create-payout.php:45` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin/payouts/views/view-create-payout.php
+++ b/includes/admin/payouts/views/view-create-payout.php
@@ -45 +45 @@
+						// FIX: esc_html( $request['date_range'] )   /* or esc_attr / wp_kses_post depending on context */
 						<option value="custom_range" <?php echo ( ( ! empty( $request['date_range'] ) && $request['date_range'] == 'custom_range' ) ? 'selected="selected"' : '' ); ?>><?php echo __( 'Unpaid commission from custom range...', 'slicewp' ); ?></option>
```

### ⚪ LFI — `includes/admin/payouts/views/view-create-payout.php:87` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin/payouts/views/view-create-payout.php
+++ b/includes/admin/payouts/views/view-create-payout.php
@@ -87 +87 @@
+							// FIX: use an allowlist; validate_file($request['include_grace_period']) and restrict to a known base dir
 							<input id="slicewp-include-grace-period" class="slicewp-toggle slicewp-toggle-round" name="include_grace_period" type="checkbox" value="1" <?php checked( ! empty( $request['include_grace_period'] ) ? '1' : '' ); ?> />
```

### ⚪ XSS — `includes/admin/payouts/views/view-create-payout.php:118` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin/payouts/views/view-create-payout.php
+++ b/includes/admin/payouts/views/view-create-payout.php
@@ -118 +118 @@
+						// FIX: esc_html( $request['included_affiliates'] )   /* or esc_attr / wp_kses_post depending on context */
 						<option value="all" <?php echo ( ( ! empty( $request['included_affiliates'] ) && $request['included_affiliates'] == 'all' ) ? 'selected="selected"' : '' ); ?>><?php echo __( 'All eligible affiliates', 'slicewp' ); ?></option>
```

### ⚪ XSS — `includes/admin/payouts/views/view-create-payout.php:119` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin/payouts/views/view-create-payout.php
+++ b/includes/admin/payouts/views/view-create-payout.php
@@ -119 +119 @@
+						// FIX: esc_html( $request['included_affiliates'] )   /* or esc_attr / wp_kses_post depending on context */
 						<option value="selected" <?php echo ( ( ! empty( $request['included_affiliates'] ) && $request['included_affiliates'] == 'selected' ) ? 'selected="selected"' : '' ); ?>><?php echo __( 'Only selected affiliates...', 'slicewp' ); ?></option>
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/setup-wizard/functions-actions-ajax-setup-wizard.php:45` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:slicewp_action_ajax_process_setup_wizard_step_integrations`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax slicewp_action_ajax_process_setup_wizard_step_integrations() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/setup-wizard/functions-actions-ajax-setup-wizard.php:107` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:slicewp_action_ajax_process_setup_wizard_step_setup`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax slicewp_action_ajax_process_setup_wizard_step_setup() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/setup-wizard/functions-actions-ajax-setup-wizard.php:210` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:slicewp_action_ajax_process_setup_wizard_step_pages`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax slicewp_action_ajax_process_setup_wizard_step_pages() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/setup-wizard/functions-actions-ajax-setup-wizard.php:255` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:slicewp_action_ajax_process_setup_wizard_step_emails`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax slicewp_action_ajax_process_setup_wizard_step_emails() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/base/functions-actions-ajax.php:169` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:slicewp_action_ajax_register_website`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax slicewp_action_ajax_register_website() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/base/functions-actions-ajax.php:236` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:slicewp_action_ajax_deregister_website`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax slicewp_action_ajax_deregister_website() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/admin/settings/views/view-settings-tab-general.php:207` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/views/view-settings-tab-general.php
+++ b/includes/admin/settings/views/view-settings-tab-general.php
@@ -207 +207 @@
+						// FIX: esc_html( $method_slug )   /* or esc_attr / wp_kses_post depending on context */
 						<option value="<?php echo esc_attr( $method_slug ); ?>" <?php echo selected( ( ! empty( $_POST['settings']['default_payout_method'] ) ? $_POST['settings']['default_payout_method'] : ( empty( $_POST ) ? slicewp_get_setting( 'default_payout_method' ) : '' ) ) , $method_slug ); ?>><?php echo $method_data['label']; ?></option>
```

### ⚫ XSS — `includes/admin/settings/views/view-settings-tab-general.php:287` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/views/view-settings-tab-general.php
+++ b/includes/admin/settings/views/view-settings-tab-general.php
@@ -287 +287 @@
+					// FIX: esc_html( $currency_code )   /* or esc_attr / wp_kses_post depending on context */
 					<option value="<?php echo esc_attr( $currency_code ); ?>" <?php echo selected( ! empty( $_POST['settings']['active_currency'] ) ? $_POST['settings']['active_currency'] : ( empty( $_POST ) ? slicewp_get_setting( 'active_currency' ) : '' ), $currency_code ); ?>><?php echo esc_attr( $currency_name ) . ( ! empty( $currency_symbol ) ? ( ' (' . $currency_symbol . ')' ) : '' ); ?></option>
```

### ⚫ OPEN_REDIRECT — `includes/admin/payouts/functions-actions-payments.php:245` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/payouts/functions-actions-payments.php
+++ b/includes/admin/payouts/functions-actions-payments.php
@@ -245 +245 @@
+	// FIX: wp_safe_redirect( wp_validate_redirect( $_GET, home_url() ) )
 	wp_redirect( add_query_arg( array_merge( $_GET, array( 'slicewp_message' => 'payment_update_success', 'updated' => '1' ) ), admin_url( 'admin.php' ) ) );
```

### ⚫ OPEN_REDIRECT — `includes/admin/payouts/functions-actions-payouts.php:146` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches wp_redirect, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/payouts/functions-actions-payouts.php
+++ b/includes/admin/payouts/functions-actions-payouts.php
@@ -146 +146 @@
+	// FIX: wp_safe_redirect( wp_validate_redirect( $payout_id, home_url() ) )
 	wp_redirect( add_query_arg( array( 'page' => 'slicewp-payouts', 'subpage' => 'view-payout', 'payout_id' => $payout_id, 'slicewp_message' => 'payout_insert_success', 'payments_count' => count( $payments_preview ) ), admin_url( 'admin.php' ) ) );
```

### ⚫ OPEN_REDIRECT — `includes/admin/settings/functions-actions-settings.php:164` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/functions-actions-settings.php
+++ b/includes/admin/settings/functions-actions-settings.php
@@ -164 +164 @@
+	// FIX: wp_safe_redirect( wp_validate_redirect( $_POST['active_tab'], home_url() ) )
 	wp_redirect( add_query_arg( array( 'page' => 'slicewp-settings', 'slicewp_message' => 'save_settings_success', 'tab' => ( ! empty( $_POST['active_tab'] ) ? $_POST['active_tab'] : 'general' ), 'email_notification' => ( ! empty( $_POST['email_notification'] ) ? $_POST['email_notification'] : '' ) ), admin_url( 'admin.php' ) ) );
```

### ⚫ OPEN_REDIRECT — `includes/admin/settings/functions-actions-settings.php:276` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/functions-actions-settings.php
+++ b/includes/admin/settings/functions-actions-settings.php
@@ -276 +276 @@
+		// FIX: wp_safe_redirect( wp_validate_redirect( $_GET['email_notification'], home_url() ) )
 		wp_redirect( add_query_arg( array( 'page' => 'slicewp-settings', 'slicewp_message' => 'send_test_email_success', 'tab' => 'emails', 'email_notification' => ( ! empty( $_GET['email_notification'] ) ? sanitize_text_field( $_GET['email_notification'] ) : '' ) ), admin_url( 'admin.php' ) ) );
```

### ⚫ OPEN_REDIRECT — `includes/admin/settings/functions-actions-settings.php:278` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/functions-actions-settings.php
+++ b/includes/admin/settings/functions-actions-settings.php
@@ -278 +278 @@
+		// FIX: wp_safe_redirect( wp_validate_redirect( $_GET['email_notification'], home_url() ) )
 		wp_redirect( add_query_arg( array( 'page' => 'slicewp-settings', 'slicewp_message' => 'send_test_email_fail', 'tab' => 'emails', 'email_notification' => ( ! empty( $_GET['email_notification'] ) ? sanitize_text_field( $_GET['email_notification'] ) : '' ) ), admin_url( 'admin.php' ) ) );
```

### ⚫ OPEN_REDIRECT — `includes/users/functions-actions-list-table.php:53` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (auth, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/users/functions-actions-list-table.php
+++ b/includes/users/functions-actions-list-table.php
@@ -53 +53 @@
+    // FIX: wp_safe_redirect( wp_validate_redirect( $removable_query_args, home_url() ) )
     wp_redirect( remove_query_arg( $removable_query_args, add_query_arg( $_GET ) ) );
```

### ⚫ OPEN_REDIRECT — `includes/users/shortcodes/functions-actions-shortcodes.php:303` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (auth, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/users/shortcodes/functions-actions-shortcodes.php
+++ b/includes/users/shortcodes/functions-actions-shortcodes.php
@@ -303 +303 @@
+        // FIX: wp_safe_redirect( wp_validate_redirect( $_POST['redirect_url'], home_url() ) )
         wp_redirect( $_POST['redirect_url'] );
```

### ⚫ OPEN_REDIRECT — `includes/users/shortcodes/functions-actions-shortcodes.php:430` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/users/shortcodes/functions-actions-shortcodes.php
+++ b/includes/users/shortcodes/functions-actions-shortcodes.php
@@ -430 +430 @@
+        // FIX: wp_safe_redirect( wp_validate_redirect( $_POST['redirect_url'], home_url() ) )
         wp_redirect( $_POST['redirect_url'] );
```

### ⚫ XSS — `includes/admin/affiliates/class-list-table-affiliates.php:541` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/affiliates/class-list-table-affiliates.php
+++ b/includes/admin/affiliates/class-list-table-affiliates.php
@@ -541 +541 @@
+					// FIX: esc_html( $_GET['affiliate_status'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<input type="hidden" name="affiliate_status" value="' . esc_attr( ! empty( $_GET['affiliate_status'] ) ? $_GET['affiliate_status'] : '' ) . '" />';
```

### ⚫ XSS — `includes/admin/affiliates/views/view-add-affiliate.php:39` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/affiliates/views/view-add-affiliate.php
+++ b/includes/admin/affiliates/views/view-add-affiliate.php
@@ -39 +39 @@
+							// FIX: esc_html( $_POST['user_search'] )   /* or esc_attr / wp_kses_post depending on context */
 							<input id="slicewp-affiliate-user-id" class="slicewp-field-users-autocomplete" data-affiliates="exclude" autocomplete="off" name="user_search" type="text" placeholder="<?php echo __( "Type the user's email or name...", 'slicewp' ); ?>" value="<?php echo ( ! empty( $_POST['user_search'] ) ? esc_attr( $_POST['user_search'] ) : '' ); ?>" />
```

### ⚫ XSS — `includes/admin/affiliates/views/view-add-affiliate.php:40` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/affiliates/views/view-add-affiliate.php
+++ b/includes/admin/affiliates/views/view-add-affiliate.php
@@ -40 +40 @@
+							// FIX: esc_html( $_POST['user_id'] )   /* or esc_attr / wp_kses_post depending on context */
 							<input type="hidden" name="user_id" value="<?php echo ( ! empty( $_POST['user_id'] ) ? esc_attr( $_POST['user_id'] ) : '' ); ?>" />
```

### ⚫ XSS — `includes/admin/commissions/class-list-table-commissions.php:510` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/commissions/class-list-table-commissions.php
+++ b/includes/admin/commissions/class-list-table-commissions.php
@@ -510 +510 @@
+					// FIX: esc_html( $_GET['date_min'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="text" name="date_min" class="slicewp-datepicker" autocomplete="off" placeholder="<?php echo __( 'From', 'slicewp' ); ?>" value="<?php echo ( ! empty( $_GET['date_min'] ) ? esc_attr( $_GET['date_min'] ) : '' )?>" />
```

### ⚫ XSS — `includes/admin/commissions/class-list-table-commissions.php:517` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/commissions/class-list-table-commissions.php
+++ b/includes/admin/commissions/class-list-table-commissions.php
@@ -517 +517 @@
+					// FIX: esc_html( $_GET['date_max'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="text" name="date_max" class="slicewp-datepicker" autocomplete="off" placeholder="<?php echo __( 'To', 'slicewp' ); ?>" value="<?php echo ( ! empty( $_GET['date_max'] ) ? esc_attr( $_GET['date_max'] ) : '' )?>" />
```

### ⚫ XSS — `includes/admin/commissions/class-list-table-commissions.php:539` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/commissions/class-list-table-commissions.php
+++ b/includes/admin/commissions/class-list-table-commissions.php
@@ -539 +539 @@
+					// FIX: esc_html( $_GET['commission_status'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<input type="hidden" name="commission_status" value="' . esc_attr( ! empty( $_GET['commission_status'] ) ? $_GET['commission_status'] : '' ) . '" />';
```

### ⚫ XSS — `includes/admin/commissions/views/view-add-commission.php:52` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/commissions/views/view-add-commission.php
+++ b/includes/admin/commissions/views/view-add-commission.php
@@ -52 +52 @@
+								// FIX: esc_html( $_POST['amount'] )   /* or esc_attr / wp_kses_post depending on context */
 								<input id="slicewp-commission-amount" name="amount" type="number" step="any" min="0" value="<?php echo ( ! empty( $_POST['amount'] ) ? esc_attr( $_POST['amount'] ) : '' ); ?>" />
```

### ⚫ XSS — `includes/admin/commissions/views/view-add-commission.php:65` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/commissions/views/view-add-commission.php
+++ b/includes/admin/commissions/views/view-add-commission.php
@@ -65 +65 @@
+							// FIX: esc_html( $_POST['reference'] )   /* or esc_attr / wp_kses_post depending on context */
 							<input id="slicewp-commission-reference" name="reference" type="text" value="<?php echo ( ! empty( $_POST['reference'] ) ? esc_attr( $_POST['reference'] ) : '' ); ?>" />
```

### ⚫ XSS — `includes/admin/commissions/views/view-add-commission.php:79` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/commissions/views/view-add-commission.php
+++ b/includes/admin/commissions/views/view-add-commission.php
@@ -79 +79 @@
+								// FIX: esc_html( $_POST['reference_amount'] )   /* or esc_attr / wp_kses_post depending on context */
 								<input id="slicewp-commission-reference-amount" name="reference_amount" type="number" step="any" min="0" value="<?php echo ( ! empty( $_POST['reference_amount'] ) ? esc_attr( $_POST['reference_amount'] ) : '' ); ?>" />
```

### ⚫ XSS — `includes/admin/commissions/views/view-add-commission.php:110` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/commissions/views/view-add-commission.php
+++ b/includes/admin/commissions/views/view-add-commission.php
@@ -110 +110 @@
+							// FIX: esc_html( $_POST['date_created'] )   /* or esc_attr / wp_kses_post depending on context */
 							<input id="slicewp-commission-date-created" name="date_created" required type="text" class="slicewp-dtpicker" autocomplete="off" value="<?php echo ( ! empty( $_POST['date_created'] ) ? esc_attr( $_POST['date_created'] ) : '' ); ?>" />
```

### ⚫ XSS — `includes/admin/commissions/views/view-add-commission.php:159` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/commissions/views/view-add-commission.php
+++ b/includes/admin/commissions/views/view-add-commission.php
@@ -159 +159 @@
+							// FIX: esc_html( $_POST['rejection_reason'] )   /* or esc_attr / wp_kses_post depending on context */
 							<textarea id="slicewp-commission-rejection-reason" name="rejection_reason"><?php echo ( ! empty( $_POST['rejection_reason'] ) ? esc_textarea( $_POST['rejection_reason'] ) : '' ); ?></textarea>
```

### ⚫ XSS — `includes/admin/commissions/views/view-edit-commission.php:82` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/commissions/views/view-edit-commission.php
+++ b/includes/admin/commissions/views/view-edit-commission.php
@@ -82 +82 @@
+								// FIX: esc_html( $_POST['amount'] )   /* or esc_attr / wp_kses_post depending on context */
 								<input id="slicewp-commission-amount" name="amount" type="number" step="any" min="0" value="<?php echo esc_attr( ! empty( $_POST['amount'] ) ? $_POST['amount'] : $commission->get('amount') ); ?>" />
```

### ⚫ XSS — `includes/admin/commissions/views/view-edit-commission.php:95` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/commissions/views/view-edit-commission.php
+++ b/includes/admin/commissions/views/view-edit-commission.php
@@ -95 +95 @@
+							// FIX: esc_html( $_POST['reference'] )   /* or esc_attr / wp_kses_post depending on context */
 							<input id="slicewp-commission-reference" name="reference" type="text" value="<?php echo esc_attr( ! empty( $_POST['reference'] ) ? $_POST['reference'] : $commission->get( 'reference' ) ); ?>" />
```

### ⚫ XSS — `includes/admin/commissions/views/view-edit-commission.php:109` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/commissions/views/view-edit-commission.php
+++ b/includes/admin/commissions/views/view-edit-commission.php
@@ -109 +109 @@
+								// FIX: esc_html( $_POST['reference_amount'] )   /* or esc_attr / wp_kses_post depending on context */
 								<input id="slicewp-commission-reference-amount" name="reference_amount" type="number" step="any" min="0" value="<?php echo esc_attr( ! empty( $_POST['reference_amount'] ) ? $_POST['reference_amount'] : $commission->get( 'reference_amount' ) ); ?>" />
```

### ⚫ XSS — `includes/admin/creatives/views/view-add-creative.php:39` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/creatives/views/view-add-creative.php
+++ b/includes/admin/creatives/views/view-add-creative.php
@@ -39 +39 @@
+							// FIX: esc_html( $_POST['name'] )   /* or esc_attr / wp_kses_post depending on context */
 							<input id="slicewp-creative-name" name="name" type="text" value="<?php echo ( ! empty( $_POST['name'] ) ? esc_attr( $_POST['name'] ) : '' ); ?>" />
```

### ⚫ XSS — `includes/admin/creatives/views/view-add-creative.php:50` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/creatives/views/view-add-creative.php
+++ b/includes/admin/creatives/views/view-add-creative.php
@@ -50 +50 @@
+							// FIX: esc_html( $_POST['description'] )   /* or esc_attr / wp_kses_post depending on context */
 							<textarea id="slicewp-creative-description" name="description"><?php echo ( ! empty( $_POST['description'] ) ? esc_attr( $_POST['description'] ) : '' ); ?></textarea>
```

### ⚫ XSS — `includes/admin/creatives/views/view-add-creative.php:65` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/creatives/views/view-add-creative.php
+++ b/includes/admin/creatives/views/view-add-creative.php
@@ -65 +65 @@
+										// FIX: esc_html( $type_slug )   /* or esc_attr / wp_kses_post depending on context */
 										echo '<option value="' . esc_attr( $type_slug ) . '" ' . selected( $type_slug, ( ! empty( $_POST['type'] ) ? sanitize_text_field( $_POST['type'] ) : '' ) ) . '>' . esc_html( $type_name ) . '</option>';
```

### ⚫ XSS — `includes/admin/creatives/views/view-add-creative.php:81` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/creatives/views/view-add-creative.php
+++ b/includes/admin/creatives/views/view-add-creative.php
@@ -81 +81 @@
+							// FIX: esc_html( $_POST['image_url'] )   /* or esc_attr / wp_kses_post depending on context */
 							<input id="slicewp-creative-image" name="image_url" type="text" value="<?php echo ( ! empty( $_POST['image_url'] ) ? esc_attr( $_POST['image_url'] ) : '' ); ?>" />
```

### ⚫ XSS — `includes/admin/creatives/views/view-add-creative.php:94` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/creatives/views/view-add-creative.php
+++ b/includes/admin/creatives/views/view-add-creative.php
@@ -94 +94 @@
+							// FIX: esc_html( $_POST['alt_text'] )   /* or esc_attr / wp_kses_post depending on context */
 							<input id="slicewp-creative-alt-text" name="alt_text" type="text" value="<?php echo ( ! empty( $_POST['alt_text'] ) ? esc_attr( $_POST['alt_text'] ) : '' ); ?>" />
```

### ⚫ XSS — `includes/admin/creatives/views/view-add-creative.php:106` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/creatives/views/view-add-creative.php
+++ b/includes/admin/creatives/views/view-add-creative.php
@@ -106 +106 @@
+							// FIX: esc_html( $_POST['text'] )   /* or esc_attr / wp_kses_post depending on context */
 							<input id="slicewp-creative-text" name="text" type="text" value="<?php echo ( ! empty( $_POST['text'] ) ? esc_attr( $_POST['text'] ) : '' ); ?>" />
```

### ⚫ XSS — `includes/admin/creatives/views/view-add-creative.php:107` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/creatives/views/view-add-creative.php
+++ b/includes/admin/creatives/views/view-add-creative.php
@@ -107 +107 @@
+							// FIX: esc_html( $_POST['text'] )   /* or esc_attr / wp_kses_post depending on context */
 							<textarea><?php echo ( ! empty( $_POST['text'] ) ? esc_textarea( $_POST['text'] ) : '' ); ?></textarea>
```

### ⚫ XSS — `includes/admin/creatives/views/view-add-creative.php:119` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/creatives/views/view-add-creative.php
+++ b/includes/admin/creatives/views/view-add-creative.php
@@ -119 +119 @@
+							// FIX: esc_html( $_POST['landing_url'] )   /* or esc_attr / wp_kses_post depending on context */
 							<input id="slicewp-creative-landing-url" name="landing_url" type="text" value="<?php echo ( ! empty( $_POST['landing_url'] ) ? esc_attr( $_POST['landing_url'] ) : '' ); ?>" />
```

### ⚫ XSS — `includes/admin/creatives/views/view-add-creative.php:135` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/creatives/views/view-add-creative.php
+++ b/includes/admin/creatives/views/view-add-creative.php
@@ -135 +135 @@
+										// FIX: esc_html( $status_slug )   /* or esc_attr / wp_kses_post depending on context */
 										echo '<option value="' . esc_attr( $status_slug ) . '" ' . selected( $status_slug, ( ! empty( $_POST['status'] ) ? sanitize_text_field( $_POST['status'] ) : '' ) ) . '>' . esc_html( $status_name ) . '</option>';
```

### ⚫ XSS — `includes/admin/creatives/views/view-edit-creative.php:62` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/creatives/views/view-edit-creative.php
+++ b/includes/admin/creatives/views/view-edit-creative.php
@@ -62 +62 @@
+							// FIX: esc_html( $_POST['name'] )   /* or esc_attr / wp_kses_post depending on context */
 							<input id="slicewp-creative-name" name="name" type="text" value="<?php echo esc_attr( ! empty( $_POST['name'] ) ? $_POST['name'] : $creative->get( 'name' ) ); ?>" />
```

### ⚫ XSS — `includes/admin/creatives/views/view-edit-creative.php:74` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/creatives/views/view-edit-creative.php
+++ b/includes/admin/creatives/views/view-edit-creative.php
@@ -74 +74 @@
+							// FIX: esc_html( $_POST['description'] )   /* or esc_attr / wp_kses_post depending on context */
 							<textarea id="slicewp-creative-description" name="description"><?php echo esc_textarea( ! empty( $_POST['description'] ) ? $_POST['description'] : $creative->get( 'description' ) ); ?></textarea>
```

### ⚫ XSS — `includes/admin/creatives/views/view-edit-creative.php:105` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/creatives/views/view-edit-creative.php
+++ b/includes/admin/creatives/views/view-edit-creative.php
@@ -105 +105 @@
+							// FIX: esc_html( $_POST['image_url'] )   /* or esc_attr / wp_kses_post depending on context */
 							<input id="slicewp-creative-image" name="image_url" type="text" value="<?php echo esc_attr( ! empty( $_POST['image_url'] ) ? $_POST['image_url'] : $creative->get( 'image_url' ) ); ?>" />
```

### ⚫ XSS — `includes/admin/creatives/views/view-edit-creative.php:118` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/creatives/views/view-edit-creative.php
+++ b/includes/admin/creatives/views/view-edit-creative.php
@@ -118 +118 @@
+							// FIX: esc_html( $_POST['alt_text'] )   /* or esc_attr / wp_kses_post depending on context */
 							<input id="slicewp-creative-alt-text" name="alt_text" type="text" value="<?php echo esc_attr( ! empty( $_POST['alt_text'] ) ? $_POST['alt_text'] : $creative->get( 'alt_text' ) ); ?>" />
```

### ⚫ XSS — `includes/admin/creatives/views/view-edit-creative.php:130` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/creatives/views/view-edit-creative.php
+++ b/includes/admin/creatives/views/view-edit-creative.php
@@ -130 +130 @@
+							// FIX: esc_html( $_POST['text'] )   /* or esc_attr / wp_kses_post depending on context */
 							<input id="slicewp-creative-text" name="text" type="text" value="<?php echo esc_attr( ! empty( $_POST['text'] ) ? $_POST['text'] : $creative->get( 'text' ) ); ?>" />
```

### ⚫ XSS — `includes/admin/creatives/views/view-edit-creative.php:131` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/creatives/views/view-edit-creative.php
+++ b/includes/admin/creatives/views/view-edit-creative.php
@@ -131 +131 @@
+							// FIX: esc_html( $_POST['text'] )   /* or esc_attr / wp_kses_post depending on context */
 							<textarea><?php echo esc_textarea( ! empty( $_POST['text'] ) ? $_POST['text'] : $creative->get('text') ); ?></textarea>
```

### ⚫ XSS — `includes/admin/creatives/views/view-edit-creative.php:143` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/creatives/views/view-edit-creative.php
+++ b/includes/admin/creatives/views/view-edit-creative.php
@@ -143 +143 @@
+							// FIX: esc_html( $_POST['landing_url'] )   /* or esc_attr / wp_kses_post depending on context */
 							<input id="slicewp-creative-landing-url" name="landing_url" type="text" value="<?php echo esc_attr( ! empty( $_POST['landing_url'] ) ? $_POST['landing_url'] : $creative->get( 'landing_url' ) ); ?>" />
```

### ⚫ XSS — `includes/admin/payouts/class-list-table-payments.php:455` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/payouts/class-list-table-payments.php
+++ b/includes/admin/payouts/class-list-table-payments.php
@@ -455 +455 @@
+					// FIX: esc_html( $_GET['date_min'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="text" name="date_min" class="slicewp-datepicker" autocomplete="off" placeholder="<?php echo __( 'From', 'slicewp' ); ?>" value="<?php echo ( ! empty( $_GET['date_min'] ) ? esc_attr( $_GET['date_min'] ) : '' )?>" />
```

### ⚫ XSS — `includes/admin/payouts/class-list-table-payments.php:462` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/payouts/class-list-table-payments.php
+++ b/includes/admin/payouts/class-list-table-payments.php
@@ -462 +462 @@
+					// FIX: esc_html( $_GET['date_max'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="text" name="date_max" class="slicewp-datepicker" autocomplete="off" placeholder="<?php echo __( 'To', 'slicewp' ); ?>" value="<?php echo ( ! empty( $_GET['date_max'] ) ? esc_attr( $_GET['date_max'] ) : '' )?>" />
```

### ⚫ XSS — `includes/admin/payouts/class-list-table-payments.php:484` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/payouts/class-list-table-payments.php
+++ b/includes/admin/payouts/class-list-table-payments.php
@@ -484 +484 @@
+					// FIX: esc_html( $_GET['payment_status'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<input type="hidden" name="payment_status" value="' . esc_attr( ! empty( $_GET['payment_status'] ) ? $_GET['payment_status'] : '' ) . '" />';
```

### ⚫ XSS — `includes/admin/payouts/views/view-create-payout.php:55` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/payouts/views/view-create-payout.php
+++ b/includes/admin/payouts/views/view-create-payout.php
@@ -55 +55 @@
+						// FIX: esc_html( $request['date_up_to'] )   /* or esc_attr / wp_kses_post depending on context */
 						<input id="slicewp-date-up-to" type="text" name="date_up_to" class="slicewp-datepicker" autocomplete="off" placeholder="<?php echo __( 'Today', 'slicewp' ); ?>" value="<?php echo ( ! empty( $request['date_up_to'] ) ? esc_attr( $request['date_up_to'] ) : '' )?>"/>
```

### ⚫ XSS — `includes/admin/payouts/views/view-create-payout.php:65` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/payouts/views/view-create-payout.php
+++ b/includes/admin/payouts/views/view-create-payout.php
@@ -65 +65 @@
+						// FIX: esc_html( $request['date_min'] )   /* or esc_attr / wp_kses_post depending on context */
 						<input id="slicewp-date-min" type="text" name="date_min" class="slicewp-datepicker" autocomplete="off" placeholder="<?php echo __( 'From', 'slicewp' ); ?>" value="<?php echo ( ! empty( $request['date_min'] ) ? esc_attr( $request['date_min'] ) : '' )?>"/>
```

### ⚫ XSS — `includes/admin/payouts/views/view-create-payout.php:70` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/payouts/views/view-create-payout.php
+++ b/includes/admin/payouts/views/view-create-payout.php
@@ -70 +70 @@
+						// FIX: esc_html( $request['date_max'] )   /* or esc_attr / wp_kses_post depending on context */
 						<input id="slicewp-date-max" type="text" name="date_max" class="slicewp-datepicker" autocomplete="off" placeholder="<?php echo __( 'To', 'slicewp' ); ?>" value="<?php echo ( ! empty( $request['date_max'] ) ? esc_attr( $request['date_max'] ) : '' )?>"/>
```

### ⚫ XSS — `includes/admin/payouts/views/view-create-payout.php:106` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/payouts/views/view-create-payout.php
+++ b/includes/admin/payouts/views/view-create-payout.php
@@ -106 +106 @@
+					// FIX: esc_html( $request['payments_minimum_amount'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input id="slicewp-payments-minimum-amount" name="payments_minimum_amount" type="number" step="any" min="0" value="<?php echo ( isset( $request['payments_minimum_amount'] ) ? esc_attr( $request['payments_minimum_amount'] ) : ( ! empty( slicewp_get_setting( 'payments_minimum_amount' ) ) ? slicewp_get_setting( 'payments_minimum_amount' ) : 0 ) ); ?>" />
```

### ⚫ XSS — `includes/admin/payouts/views/view-preview-payout.php:19` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/payouts/views/view-preview-payout.php
+++ b/includes/admin/payouts/views/view-preview-payout.php
@@ -19 +19 @@
+		// FIX: esc_html( $_GET )   /* or esc_attr / wp_kses_post depending on context */
 		<a href="<?php echo esc_url( add_query_arg( array_diff_key( array_merge( $_GET, array( 'subpage' => 'create-payout' ) ), array_flip( array( 'payments_count', 'payout_amount' ) ) ), $this->admin_url ) ); ?>" class="page-title-action"><?php echo '&#x2190; ' . __( 'Back to Payout Details', 'slicewp' ); ?></a>
```

### ⚫ XSS — `includes/admin/payouts/views/view-review-payment.php:32` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/payouts/views/view-review-payment.php
+++ b/includes/admin/payouts/views/view-review-payment.php
@@ -32 +32 @@
+			// FIX: esc_html( $_GET['payout_id'] )   /* or esc_attr / wp_kses_post depending on context */
 			<a href="<?php echo add_query_arg( array( 'subpage' => 'view-payout', 'payout_id' => absint( $_GET['payout_id'] ) ), $this->admin_url ); ?>" class="page-title-action"><?php echo '&#x2190; ' . __( 'Back to Payout', 'slicewp' ); ?></a>
```

### ⚫ XSS — `includes/admin/settings/views/view-settings-tab-affiliate-area.php:165` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/views/view-settings-tab-affiliate-area.php
+++ b/includes/admin/settings/views/view-settings-tab-affiliate-area.php
@@ -165 +165 @@
+						// FIX: esc_html( $page )   /* or esc_attr / wp_kses_post depending on context */
 						echo '<option value="' . absint( $page->ID ) . '"' . selected( ! empty( $_POST['settings']['page_affiliate_account'] ) ? absint( $_POST['settings']['page_affiliate_account'] ) : ( empty( $_POST ) ? slicewp_get_setting( 'page_affiliate_account' ) : '' ), $page->ID, false ) . '>' . esc_html( $page->post_title ) . '</option>';
```

### ⚫ XSS — `includes/admin/settings/views/view-settings-tab-affiliate-area.php:191` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/views/view-settings-tab-affiliate-area.php
+++ b/includes/admin/settings/views/view-settings-tab-affiliate-area.php
@@ -191 +191 @@
+						// FIX: esc_html( $page )   /* or esc_attr / wp_kses_post depending on context */
 						echo '<option value="' . absint( $page->ID ) . '"' . selected( ! empty( $_POST['settings']['page_affiliate_register'] ) ? absint( $_POST['settings']['page_affiliate_register'] ) : ( empty( $_POST ) ? slicewp_get_setting( 'page_affiliate_register' ) : '' ), $page->ID, false ) . '>' . esc_html( $page->post_title ) . '</option>';
```

### ⚫ XSS — `includes/admin/settings/views/view-settings-tab-affiliate-area.php:217` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/views/view-settings-tab-affiliate-area.php
+++ b/includes/admin/settings/views/view-settings-tab-affiliate-area.php
@@ -217 +217 @@
+						// FIX: esc_html( $page )   /* or esc_attr / wp_kses_post depending on context */
 						echo '<option value="' . absint( $page->ID ) . '"' . selected( ! empty( $_POST['settings']['page_affiliate_reset_password'] ) ? absint( $_POST['settings']['page_affiliate_reset_password'] ) : ( empty( $_POST ) ? slicewp_get_setting( 'page_affiliate_reset_password' ) : '' ), $page->ID, false ) . '>' . esc_html( $page->post_title ) . '</option>';
```

### ⚫ XSS — `includes/admin/settings/views/view-settings-tab-affiliate-area.php:242` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/views/view-settings-tab-affiliate-area.php
+++ b/includes/admin/settings/views/view-settings-tab-affiliate-area.php
@@ -242 +242 @@
+						// FIX: esc_html( $page )   /* or esc_attr / wp_kses_post depending on context */
 						echo '<option value="' . absint( $page->ID ) . '"' . selected( ! empty( $_POST['settings']['page_terms_conditions'] ) ? absint( $_POST['settings']['page_terms_conditions'] ) : ( empty( $_POST ) ? slicewp_get_setting( 'page_terms_conditions' ) : '' ), $page->ID, false ) . '>' . esc_html( $page->post_title ) . '</option>';
```

### ⚫ XSS — `includes/admin/settings/views/view-settings-tab-affiliate-area.php:260` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/views/view-settings-tab-affiliate-area.php
+++ b/includes/admin/settings/views/view-settings-tab-affiliate-area.php
@@ -260 +260 @@
+			// FIX: esc_html( $_POST['settings'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input id="slicewp-terms-label" name="settings[terms_label]" type="text" value="<?php echo esc_attr( ! empty( $_POST['settings']['terms_label'] ) ? $_POST['settings']['terms_label'] : ( empty( $_POST ) ? slicewp_get_setting( 'terms_label' ) : '' ) ); ?>">
```

### ⚫ XSS — `includes/admin/settings/views/view-settings-tab-affiliate-area.php:329` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/views/view-settings-tab-affiliate-area.php
+++ b/includes/admin/settings/views/view-settings-tab-affiliate-area.php
@@ -329 +329 @@
+						// FIX: esc_html( $status_slug )   /* or esc_attr / wp_kses_post depending on context */
 						<input id="slicewp-commission-status-<?php echo esc_attr( $status_slug ); ?>" class="slicewp-toggle slicewp-toggle-round" name="settings[affiliate_account_commission_statuses][]" type="checkbox" value="<?php echo esc_attr( $status_slug ); ?>" <?php echo ( $is_checked ? 'checked' : '' ); ?> <?php echo ( $is_disabled ? 'disabled' : '' ); ?> />
```

### ⚫ XSS — `includes/admin/settings/views/view-settings-tab-commissions.php:43` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/views/view-settings-tab-commissions.php
+++ b/includes/admin/settings/views/view-settings-tab-commissions.php
@@ -43 +43 @@
-				<input id="slicewp-commission-rate-<?php echo str_replace( '_', '-', $type ); ?>" name="settings[commission_rate_<?php echo $type; ?>]" type="number" step="any" min="0" value="<?php echo ( ! empty( $_POST['settings']['commission_rate_' . $type] ) ? esc_attr( $_POST['settings']['commission_rate_' . $type] ) : $rate) ?>" />					
+				// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
+				<input id="slicewp-commission-rate-<?php echo str_replace( '_', '-', $type ); ?>" name="settings[commission_rate_<?php echo $type; ?>]" type="number" step="any" min="0" value="<?php echo ( ! empty( $_POST['settings']['commission_rate_' . $type] ) ? esc_attr( $_POST['settings']['commission_rate_' . $type] ) : $rate) ?>" />
```

### ⚫ XSS — `includes/admin/settings/views/view-settings-tab-emails.php:27` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/views/view-settings-tab-emails.php
+++ b/includes/admin/settings/views/view-settings-tab-emails.php
@@ -27 +27 @@
+			// FIX: esc_html( $_POST['settings'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input id="slicewp-from-email" name="settings[from_email]" type="text" value="<?php echo esc_attr( ! empty( $_POST['settings']['from_email'] ) ? $_POST['settings']['from_email'] : ( slicewp_get_setting( 'from_email' ) ) ); ?>">
```

### ⚫ XSS — `includes/admin/settings/views/view-settings-tab-emails.php:41` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/views/view-settings-tab-emails.php
+++ b/includes/admin/settings/views/view-settings-tab-emails.php
@@ -41 +41 @@
+			// FIX: esc_html( $_POST['settings'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input id="slicewp-from-name" name="settings[from_name]" type="text" value="<?php echo esc_attr( ! empty( $_POST['settings']['from_name'] ) ? $_POST['settings']['from_name'] : ( slicewp_get_setting( 'from_name' ) ) ); ?>">
```

### ⚫ XSS — `includes/admin/settings/views/view-settings-tab-emails.php:76` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/views/view-settings-tab-emails.php
+++ b/includes/admin/settings/views/view-settings-tab-emails.php
@@ -76 +76 @@
+			// FIX: esc_html( $_POST['settings'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input id="slicewp-email-logo" name="settings[email_logo]" type="text" value="<?php echo esc_attr( ! empty( $_POST['settings']['email_logo'] ) ? $_POST['settings']['email_logo'] : slicewp_get_setting( 'email_logo' ) ); ?>" />
```

### ⚫ XSS — `includes/admin/settings/views/view-settings-tab-emails.php:92` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/views/view-settings-tab-emails.php
+++ b/includes/admin/settings/views/view-settings-tab-emails.php
@@ -92 +92 @@
+			// FIX: esc_html( $_POST['settings'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input id="slicewp-admin-emails" name="settings[admin_emails]" type="text" value="<?php echo esc_attr( ! empty( $_POST['settings']['admin_emails'] ) ? $_POST['settings']['admin_emails'] : ( slicewp_get_setting( 'admin_emails' ) ) ); ?>">
```

### ⚫ XSS — `includes/admin/settings/views/view-settings-tab-emails.php:141` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/views/view-settings-tab-emails.php
+++ b/includes/admin/settings/views/view-settings-tab-emails.php
@@ -141 +141 @@
+								// FIX: esc_html( $email_notification_slug )   /* or esc_attr / wp_kses_post depending on context */
 								<input id="slicewp-<?php echo str_replace( '_','-', $email_notification_slug ); ?>-enabled" class="slicewp-toggle slicewp-toggle-round" name="settings[email_notifications][<?php echo esc_attr( $email_notification_slug ); ?>][enabled]" type="checkbox" value="1" <?php checked( ! empty( $_POST['settings']['email_notifications'][$email_notification_slug]['enabled'] ) ? '1' : ( empty( $_POST ) ? $email_notification_enabled : '' ), '1' ); ?> />
```

### ⚫ XSS — `includes/admin/settings/views/view-settings-tab-emails.php:196` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/views/view-settings-tab-emails.php
+++ b/includes/admin/settings/views/view-settings-tab-emails.php
@@ -196 +196 @@
+						// FIX: esc_html( $email_notification_slug )   /* or esc_attr / wp_kses_post depending on context */
 						<input id="slicewp-<?php echo str_replace( '_','-', $email_notification_slug ); ?>-subject" name="settings[email_notifications][<?php echo $email_notification_slug; ?>][subject]" type="text" value="<?php echo ( ! empty( $_POST['settings']['email_notifications'][$email_notification_slug]['subject'] ) ? esc_attr( $_POST['settings']['email_notifications'][$email_notification_slug]['subject'] ) : ( $email_notification_subject ) ); ?>">
```

### ⚫ XSS — `includes/admin/settings/views/view-settings-tab-general.php:77` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/views/view-settings-tab-general.php
+++ b/includes/admin/settings/views/view-settings-tab-general.php
@@ -77 +77 @@
+					// FIX: esc_html( $affiliate_keyword )   /* or esc_attr / wp_kses_post depending on context */
 					<?php echo slicewp_output_tooltip( '<p>' . __( 'The URL query parameter name used for affiliate identification.', 'slicewp' ) . '</p><p>' . sprintf( __( 'Example: %s', 'slicewp' ), '<code style="font-family: inherit;">' . trailingslashit( site_url() ) . '?' . '<strong>' . esc_html( $affiliate_keyword ) . '</strong>' . '=' . $affiliate_id ) . '</code>' . '</p>' . '<hr />' . '<a href="https://slicewp.com/docs/affiliate-links/" target="_blank">' . __( 'Click here to learn more', 'slicewp' ) . '</a>' ); ?>
```

### ⚫ XSS — `includes/admin/settings/views/view-settings-tab-general.php:81` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/views/view-settings-tab-general.php
+++ b/includes/admin/settings/views/view-settings-tab-general.php
@@ -81 +81 @@
+			// FIX: esc_html( $_POST['settings'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input id="slicewp-affiliate-keyword" name="settings[affiliate_keyword]" type="text" value="<?php echo esc_attr( ! empty( $_POST['settings']['affiliate_keyword'] ) ? $_POST['settings']['affiliate_keyword'] : ( empty( $_POST ) ? slicewp_get_setting( 'affiliate_keyword' ) : '' ) ); ?>">
```

### ⚫ XSS — `includes/admin/settings/views/view-settings-tab-general.php:96` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/views/view-settings-tab-general.php
+++ b/includes/admin/settings/views/view-settings-tab-general.php
@@ -96 +96 @@
+				// FIX: esc_html( $_POST['settings'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input id="slicewp-cookie-duration" name="settings[cookie_duration]" type="number" value="<?php echo ( ! empty( $_POST['settings']['cookie_duration'] ) ? esc_attr( $_POST['settings']['cookie_duration'] ) : ( slicewp_get_setting( 'cookie_duration' ) ) ); ?>">
```

### ⚫ XSS — `includes/admin/settings/views/view-settings-tab-general.php:124` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/views/view-settings-tab-general.php
+++ b/includes/admin/settings/views/view-settings-tab-general.php
@@ -124 +124 @@
+					// FIX: esc_html( $affiliate_keyword )   /* or esc_attr / wp_kses_post depending on context */
 					<?php echo slicewp_output_tooltip( '<p>' . __( 'When enabled, the affiliate referral links will look like this:', 'slicewp' ) . '<br />' . '<code style="display: inline-block; margin-top: 3px; font-family: inherit;">' . untrailingslashit( site_url() ) . '<strong>' . '/' . '<span>' . esc_html( $affiliate_keyword ) . '</span>' . '/' . $affiliate_id . '/' . '</strong>' . '</code>' . '</p><p>' . __( 'Instead of this:', 'slicewp' ) . '<br />' . '<code style="display: inline-block; margin-top: 3px; font-family: inherit;">' . untrailingslashit( site_url() ) . '<strong>' . '/?' . '<span>' . esc_html( $affiliate_keyword ) . '</span>' . '=' . $affiliate_id . '</strong>' . '</code>' . '</p>' . '<hr />' . '<a href="https://slicewp.com/docs/affiliate-links/" target="_blank">' . __( 'Click here to learn more', 'slicewp' ) . '</a>' ); ?>
```

### ⚫ XSS — `includes/admin/settings/views/view-settings-tab-general.php:170` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/views/view-settings-tab-general.php
+++ b/includes/admin/settings/views/view-settings-tab-general.php
@@ -170 +170 @@
+			// FIX: esc_html( $_POST['settings'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input id="slicewp-affiliate-referral-url" name="settings[affiliate_url_base]" type="url" value="<?php echo esc_attr( ! empty( $_POST['settings']['affiliate_url_base'] ) ? $_POST['settings']['affiliate_url_base'] : ( empty( $_POST ) ? slicewp_get_setting( 'affiliate_url_base' ) : '' ) ); ?>">
```

### ⚫ XSS — `includes/admin/settings/views/view-settings-tab-general.php:216` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/views/view-settings-tab-general.php
+++ b/includes/admin/settings/views/view-settings-tab-general.php
@@ -216 +216 @@
+			// FIX: esc_html( $payout_methods )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="settings[default_payout_method]" value="<?php echo esc_attr( count( $payout_methods ) == 1 && array_key_exists( ( ! empty( $_POST['settings']['default_payout_method'] ) ? $_POST['settings']['default_payout_method'] : ( empty( $_POST ) ? slicewp_get_setting( 'default_payout_method' ) : 'manual' ) ), $payout_methods ) ? : 'manual' ); ?>" />
```

### ⚫ XSS — `includes/admin/settings/views/view-settings-tab-general.php:233` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/views/view-settings-tab-general.php
+++ b/includes/admin/settings/views/view-settings-tab-general.php
@@ -233 +233 @@
+				// FIX: esc_html( $_POST['settings'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input id="slicewp-payments-minimum-amount" name="settings[payments_minimum_amount]" type="number" value="<?php echo( ! empty( $_POST['settings']['payments_minimum_amount'] ) ? esc_attr( $_POST['settings']['payments_minimum_amount'] ) : ( ! empty( slicewp_get_setting( 'payments_minimum_amount' ) ) ? slicewp_get_setting( 'payments_minimum_amount' ) : 0 ) ); ?>">
```

### ⚫ XSS — `includes/admin/settings/views/view-settings-tab-general.php:248` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/views/view-settings-tab-general.php
+++ b/includes/admin/settings/views/view-settings-tab-general.php
@@ -248 +248 @@
+			// FIX: esc_html( $_POST['settings'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input id="slicewp-refund-grace-period" name="settings[commissions_grace_period]" type="number" value="<?php echo( ! empty( $_POST['settings']['commissions_grace_period'] ) ? esc_attr( $_POST['settings']['commissions_grace_period'] ) : ( ! empty( slicewp_get_setting( 'commissions_grace_period' ) ) ? slicewp_get_setting( 'commissions_grace_period' ) : 0 ) ); ?>">
```

### ⚫ XSS — `includes/admin/settings/views/view-settings-tab-general.php:322` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/views/view-settings-tab-general.php
+++ b/includes/admin/settings/views/view-settings-tab-general.php
@@ -322 +322 @@
+			// FIX: esc_html( $_POST['settings'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input id="slicewp-currency-thousands-separator" name="settings[currency_thousands_separator]" type="text" value="<?php echo esc_attr( ! empty( $_POST['settings']['currency_thousands_separator'] ) ? $_POST['settings']['currency_thousands_separator'] : ( empty( $_POST ) ? slicewp_get_setting( 'currency_thousands_separator' ) : '' ) ); ?>">
```

### ⚫ XSS — `includes/admin/settings/views/view-settings-tab-general.php:336` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/views/view-settings-tab-general.php
+++ b/includes/admin/settings/views/view-settings-tab-general.php
@@ -336 +336 @@
+			// FIX: esc_html( $_POST['settings'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input id="slicewp-currency-decimal-separator" name="settings[currency_decimal_separator]" type="text" value="<?php echo esc_attr( ! empty( $_POST['settings']['currency_decimal_separator'] ) ? $_POST['settings']['currency_decimal_separator'] : ( empty( $_POST ) ? slicewp_get_setting( 'currency_decimal_separator' ) : '' ) ); ?>">
```

### ⚫ XSS — `includes/admin/settings/views/view-settings-tab-integrations.php:31` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/views/view-settings-tab-integrations.php
+++ b/includes/admin/settings/views/view-settings-tab-integrations.php
@@ -31 +31 @@
+					// FIX: esc_html( $integration_slug )   /* or esc_attr / wp_kses_post depending on context */
 					<input id="slicewp-integration-switch-<?php echo $integration_slug; ?>" class="slicewp-toggle slicewp-toggle-round" name="settings[active_integrations][]" type="checkbox" value="<?php echo $integration_slug; ?>" <?php checked( ! empty( $_POST['settings']['active_integrations'] ) && in_array( $integration_slug, $_POST['settings']['active_integrations'] ) ? '1' : ( empty( $_POST ) ? ( slicewp_is_integration_active( $integration_slug ) ? '1' : '' ) : '' ), '1' ); ?> data-supports="<?php echo htmlspecialchars( json_encode( $integration->get( 'supports' ) ), ENT_QUOTES, 'UTF-8' ); ?>" />
```

### ⚫ XSS — `includes/admin/settings/views/view-settings-tab-integrations.php:100` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/views/view-settings-tab-integrations.php
+++ b/includes/admin/settings/views/view-settings-tab-integrations.php
@@ -100 +100 @@
+					// FIX: esc_html( $_POST['settings'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input id="slicewp-recaptcha-site-key" name="settings[recaptcha_site_key]" type="text" value="<?php echo esc_attr( ! empty( $_POST['settings']['recaptcha_site_key'] ) ? $_POST['settings']['recaptcha_site_key'] : ( empty( $_POST ) ? slicewp_get_setting( 'recaptcha_site_key' ) : '' ) ); ?>">
```

### ⚫ XSS — `includes/admin/settings/views/view-settings-tab-integrations.php:113` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/views/view-settings-tab-integrations.php
+++ b/includes/admin/settings/views/view-settings-tab-integrations.php
@@ -113 +113 @@
+					// FIX: esc_html( $_POST['settings'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input id="slicewp-recaptcha-secret-key" name="settings[recaptcha_secret_key]" type="password" value="<?php echo esc_attr( ! empty( $_POST['settings']['recaptcha_secret_key'] ) ? $_POST['settings']['recaptcha_secret_key'] : ( empty( $_POST ) ? slicewp_get_setting( 'recaptcha_secret_key' ) : '' ) ); ?>">
```

### ⚫ XSS — `includes/admin/settings/views/view-settings-tab-integrations.php:159` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/views/view-settings-tab-integrations.php
+++ b/includes/admin/settings/views/view-settings-tab-integrations.php
@@ -159 +159 @@
+					// FIX: esc_html( $_POST['settings'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input id="slicewp-turnstile-site-key" name="settings[turnstile_site_key]" type="text" value="<?php echo esc_attr( ! empty( $_POST['settings']['turnstile_site_key'] ) ? $_POST['settings']['turnstile_site_key'] : ( empty( $_POST ) ? slicewp_get_setting( 'turnstile_site_key' ) : '' ) ); ?>">
```

### ⚫ XSS — `includes/admin/settings/views/view-settings-tab-integrations.php:172` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/views/view-settings-tab-integrations.php
+++ b/includes/admin/settings/views/view-settings-tab-integrations.php
@@ -172 +172 @@
+					// FIX: esc_html( $_POST['settings'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input id="slicewp-turnstile-secret-key" name="settings[turnstile_secret_key]" type="password" value="<?php echo esc_attr( ! empty( $_POST['settings']['turnstile_secret_key'] ) ? $_POST['settings']['turnstile_secret_key'] : ( empty( $_POST ) ? slicewp_get_setting( 'turnstile_secret_key' ) : '' ) ); ?>">
```

### ⚫ XSS — `includes/admin/settings/views/view-settings-tab-integrations.php:218` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/views/view-settings-tab-integrations.php
+++ b/includes/admin/settings/views/view-settings-tab-integrations.php
@@ -218 +218 @@
+					// FIX: esc_html( $_POST['settings'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input id="slicewp-hcaptcha-site-key" name="settings[hcaptcha_site_key]" type="text" value="<?php echo esc_attr( ! empty( $_POST['settings']['hcaptcha_site_key'] ) ? $_POST['settings']['hcaptcha_site_key'] : ( empty( $_POST ) ? slicewp_get_setting( 'hcaptcha_site_key' ) : '' ) ); ?>">
```

### ⚫ XSS — `includes/admin/settings/views/view-settings-tab-integrations.php:231` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/views/view-settings-tab-integrations.php
+++ b/includes/admin/settings/views/view-settings-tab-integrations.php
@@ -231 +231 @@
+					// FIX: esc_html( $_POST['settings'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input id="slicewp-hcaptcha-secret-key" name="settings[hcaptcha_secret_key]" type="password" value="<?php echo esc_attr( ! empty( $_POST['settings']['hcaptcha_secret_key'] ) ? $_POST['settings']['hcaptcha_secret_key'] : ( empty( $_POST ) ? slicewp_get_setting( 'hcaptcha_secret_key' ) : '' ) ); ?>">
```

### ⚫ XSS — `includes/admin/settings/views/view-settings-tab-tools.php:36` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/views/view-settings-tab-tools.php
+++ b/includes/admin/settings/views/view-settings-tab-tools.php
@@ -36 +36 @@
+			// FIX: esc_html( $_POST['settings'] )   /* or esc_attr / wp_kses_post depending on context */
 			<textarea id="slicewp-affiliate-registration-blocklist" name="settings[affiliate_registration_blocklist]" rows="5"><?php echo esc_textarea( ! empty( $_POST['settings']['affiliate_registration_blocklist'] ) ? $_POST['settings']['affiliate_registration_blocklist'] : slicewp_get_setting( 'affiliate_registration_blocklist' ) ); ?></textarea>
```

### ⚫ XSS — `includes/admin/setup-wizard/views/view-setup-wizard.php:139` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/setup-wizard/views/view-setup-wizard.php
+++ b/includes/admin/setup-wizard/views/view-setup-wizard.php
@@ -139 +139 @@
-                        <input id="slicewp-commission-rate-<?php echo esc_attr( str_replace( '_', '-', $type ) ); ?>" name="commission_rate_<?php echo esc_attr( $type ); ?>" type="number" step="any" min="0" value="<?php echo esc_attr( ! empty( $_POST['settings']['commission_rate_' . $type] ) ? $_POST['settings']['commission_rate_' . $type] : $rate ); ?>" />					
+                        // FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
+                        <input id="slicewp-commission-rate-<?php echo esc_attr( str_replace( '_', '-', $type ) ); ?>" name="commission_rate_<?php echo esc_attr( $type ); ?>" type="number" step="any" min="0" value="<?php echo esc_attr( ! empty( $_POST['settings']['commission_rate_' . $type] ) ? $_POST['settings']['commission_rate_' . $type] : $rate ); ?>" />
```

### ⚫ XSS — `includes/admin/visits/class-list-table-visits.php:359` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/visits/class-list-table-visits.php
+++ b/includes/admin/visits/class-list-table-visits.php
@@ -359 +359 @@
+					// FIX: esc_html( $_GET['date_min'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="text" name="date_min" class="slicewp-datepicker" autocomplete="off" placeholder="<?php echo __( 'From', 'slicewp' ); ?>" value="<?php echo ( ! empty( $_GET['date_min'] ) ? esc_attr( $_GET['date_min'] ) : '' )?>" />
```

### ⚫ XSS — `includes/admin/visits/class-list-table-visits.php:366` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/visits/class-list-table-visits.php
+++ b/includes/admin/visits/class-list-table-visits.php
@@ -366 +366 @@
+					// FIX: esc_html( $_GET['date_max'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="text" name="date_max" class="slicewp-datepicker" autocomplete="off" placeholder="<?php echo __( 'To', 'slicewp' ); ?>" value="<?php echo ( ! empty( $_GET['date_max'] ) ? esc_attr( $_GET['date_max'] ) : '' )?>" />
```

### ⚫ XSS — `includes/admin/visits/class-list-table-visits.php:389` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/visits/class-list-table-visits.php
+++ b/includes/admin/visits/class-list-table-visits.php
@@ -389 +389 @@
+						// FIX: esc_html( $_GET['converted'] )   /* or esc_attr / wp_kses_post depending on context */
 						echo '<input type="hidden" name="converted" value="' . esc_attr( $_GET['converted'] ) . '" />';
```

### ⚫ XSS — `includes/base/abstracts/abstract-class-list-table.php:371` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/base/abstracts/abstract-class-list-table.php
+++ b/includes/base/abstracts/abstract-class-list-table.php
@@ -371 +371 @@
+			// FIX: esc_html( $_REQUEST['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="orderby" value="' . esc_attr( $_REQUEST['orderby'] ) . '" />';
```

### ⚫ XSS — `includes/base/abstracts/abstract-class-list-table.php:373` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/base/abstracts/abstract-class-list-table.php
+++ b/includes/base/abstracts/abstract-class-list-table.php
@@ -373 +373 @@
+			// FIX: esc_html( $_REQUEST['order'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="order" value="' . esc_attr( $_REQUEST['order'] ) . '" />';
```

### ⚫ XSS — `includes/base/abstracts/abstract-class-list-table.php:375` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/base/abstracts/abstract-class-list-table.php
+++ b/includes/base/abstracts/abstract-class-list-table.php
@@ -375 +375 @@
+			// FIX: esc_html( $_REQUEST['post_mime_type'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="post_mime_type" value="' . esc_attr( $_REQUEST['post_mime_type'] ) . '" />';
```

### ⚫ XSS — `includes/base/abstracts/abstract-class-list-table.php:377` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/base/abstracts/abstract-class-list-table.php
+++ b/includes/base/abstracts/abstract-class-list-table.php
@@ -377 +377 @@
+			// FIX: esc_html( $_REQUEST['detached'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="detached" value="' . esc_attr( $_REQUEST['detached'] ) . '" />';
```

### ⚫ XSS — `includes/base/notes/class-outputter-notes.php:121` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/base/notes/class-outputter-notes.php
+++ b/includes/base/notes/class-outputter-notes.php
@@ -121 +121 @@
+				// FIX: esc_html( $_POST['note_ids'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<input type="hidden" name="note_ids" value="' . ( ! empty( $_POST['note_ids'] ) ? esc_attr( $_POST['note_ids'] ) : '' ) . '" />';
```

### ⚫ XSS — `includes/users/class-list-table.php:664` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/users/class-list-table.php
+++ b/includes/users/class-list-table.php
@@ -664 +664 @@
+                    // FIX: esc_html( $page_number_arg_slug )   /* or esc_attr / wp_kses_post depending on context */
                     echo '<a class="slicewp-pagination-link" href="' . esc_url( add_query_arg( array( $page_number_arg_slug => 1 ), $screen_url ) ) . '" title="' . __( 'First page', 'slicewp' ) . '">' . slicewp_get_svg( 'outline-chevron-double-left' ) . '</a>';
```

### ⚫ XSS — `includes/users/class-list-table.php:670` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/users/class-list-table.php
+++ b/includes/users/class-list-table.php
@@ -670 +670 @@
+                    // FIX: esc_html( $page_number_arg_slug )   /* or esc_attr / wp_kses_post depending on context */
                     echo '<a class="slicewp-pagination-link" href="' . esc_url( add_query_arg( array( $page_number_arg_slug => $this->current_page - 1 ), $screen_url ) ) . '" title="' . __( 'Previous page', 'slicewp' ) . '">' . slicewp_get_svg( 'outline-chevron-left' ) . '</a>';
```

### ⚫ XSS — `includes/users/class-list-table.php:676` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/users/class-list-table.php
+++ b/includes/users/class-list-table.php
@@ -676 +676 @@
+                    // FIX: esc_html( $page_number_arg_slug )   /* or esc_attr / wp_kses_post depending on context */
                     echo '<a class="slicewp-pagination-link" href="' . esc_url( add_query_arg( array( $page_number_arg_slug => $this->current_page + 1 ), $screen_url ) ) . '" title="' . __( 'Next page', 'slicewp' ) . '">' . slicewp_get_svg( 'outline-chevron-right' ) . '</a>';
```

### ⚫ XSS — `includes/users/class-list-table.php:682` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/users/class-list-table.php
+++ b/includes/users/class-list-table.php
@@ -682 +682 @@
+                    // FIX: esc_html( $page_number_arg_slug )   /* or esc_attr / wp_kses_post depending on context */
                     echo '<a class="slicewp-pagination-link" href="' . esc_url( add_query_arg( array( $page_number_arg_slug => $total_pages ), $screen_url ) ) . '" title="' . __( 'Last page', 'slicewp' ) . '">' . slicewp_get_svg( 'outline-chevron-double-right' ) . '</a>';
```

### ⚫ XSS — `includes/users/shortcodes/templates/template-login.php:22` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/users/shortcodes/templates/template-login.php
+++ b/includes/users/shortcodes/templates/template-login.php
@@ -22 +22 @@
+			// FIX: esc_html( $_POST['login'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input id="slicewp-user-login" name="login" type="text" value="<?php echo ( ! empty( $_POST['login'] ) ? esc_attr( $_POST['login'] ) : '' ); ?>" />
```

### ⚫ XSS — `templates/affiliate-area/lost-password-form.php:32` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/affiliate-area/lost-password-form.php
+++ b/templates/affiliate-area/lost-password-form.php
@@ -32 +32 @@
+		// FIX: esc_html( $_POST['email'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input id="slicewp-user-email" required name="email" type="email" value="<?php echo ( ! empty( $_POST['email'] ) ? esc_attr( $_POST['email'] ) : '' ); ?>" />
```

---

```
======================================
Round Summary

Target:          slicewp
Version:         1.2.10
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      38  FalsePositives(x-verified): 95
Root Cause:      <option value="application_approved" <?php echo ( ! empty( $_POST['application_s
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
