# Vulnerability Scan Report — `motors-car-dealership-classified-listings` v1.4.113

- Generated: 2026-07-27 00:23:44Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `edabee8d455ff297876121a44f886604780249b00f08aca027e675c0ffbffaa7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 3 |
| 🔵 inconclusive_authgated | 6 |
| 🟣 authz_review | 22 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 23 |

## Findings (candidates / confirmed)

### 🟠 LFI — `includes/admin/xml-importer.php:47` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches fopen with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/includes/admin/xml-importer.php
+++ b/includes/admin/xml-importer.php
@@ -47 +47 @@
+			// FIX: use an allowlist; validate_file($xml_file) and restrict to a known base dir
 			$xml_file = fopen( $_FILES['import_upload']['tmp_name'], 'r+' ); //phpcs:ignore
```

### 🟠 XSS — `includes/lib/wordpress-importer/class-stm-wp-import-base.php:375` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/lib/wordpress-importer/class-stm-wp-import-base.php
+++ b/includes/lib/wordpress-importer/class-stm-wp-import-base.php
@@ -375 +375 @@
+						// FIX: esc_html( $user_id )   /* or esc_attr / wp_kses_post depending on context */
 						echo ' ' . $user_id->get_error_message();
```

### 🟠 XSS — `includes/starter-theme/dashboard/wizard/includes/wordpress-importer/class-stm-wp-import-base.php:382` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/starter-theme/dashboard/wizard/includes/wordpress-importer/class-stm-wp-import-base.php
+++ b/includes/starter-theme/dashboard/wizard/includes/wordpress-importer/class-stm-wp-import-base.php
@@ -382 +382 @@
+						// FIX: esc_html( $user_id )   /* or esc_attr / wp_kses_post depending on context */
 						echo ' ' . $user_id->get_error_message();
```

### 🟡 FILE_UPLOAD — `nuxy/helpers/file_upload.php:72` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-file-upload`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/nuxy/helpers/file_upload.php
+++ b/nuxy/helpers/file_upload.php
@@ -72 +72 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $upload_file = wp_upload_bits( $filename, null, $file );
```

### 🟢 SSRF — `includes/functions.php:2211` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $token)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -2211 +2211 @@
+// FIX: wp_http_validate_url( $http ) + host allowlist before the request
 $http = wp_remote_get( $query );
```

### 🟢 LFI — `includes/lib/wordpress-importer/parsers/class-wxr-parser-regex.php:323` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $filename)]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/includes/lib/wordpress-importer/parsers/class-wxr-parser-regex.php
+++ b/includes/lib/wordpress-importer/parsers/class-wxr-parser-regex.php
@@ -323 +323 @@
+// FIX: use an allowlist; validate_file($filename) and restrict to a known base dir
 return fopen( $filename, $mode );
```

### 🟢 LFI — `includes/starter-theme/dashboard/wizard/includes/wordpress-importer/parsers/class-wxr-parser-regex.php:324` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $filename)]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/includes/starter-theme/dashboard/wizard/includes/wordpress-importer/parsers/class-wxr-parser-regex.php
+++ b/includes/starter-theme/dashboard/wizard/includes/wordpress-importer/parsers/class-wxr-parser-regex.php
@@ -324 +324 @@
+// FIX: use an allowlist; validate_file($filename) and restrict to a known base dir
 return fopen( $filename, $mode );
```

### 🔵 HEADER_INJECTION — `includes/lib/stm-mailchimp-integration/classes/STMMailChimpBase.php:182` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches header, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/lib/stm-mailchimp-integration/classes/STMMailChimpBase.php
+++ b/includes/lib/stm-mailchimp-integration/classes/STMMailChimpBase.php
@@ -182 +182 @@
+		// FIX: strip CR/LF and sanitize before header( $_SERVER['HTTP_REFERER'] )
 		header( 'Location: ' . $_SERVER['HTTP_REFERER'] );
```

### 🔵 HEADER_INJECTION — `includes/lib/stm-mailchimp-integration/classes/STMMailChimpBase.php:207` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches header, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/lib/stm-mailchimp-integration/classes/STMMailChimpBase.php
+++ b/includes/lib/stm-mailchimp-integration/classes/STMMailChimpBase.php
@@ -207 +207 @@
+		// FIX: strip CR/LF and sanitize before header( $_SERVER['HTTP_REFERER'] )
 		header( 'Location: ' . $_SERVER['HTTP_REFERER'] );
```

### 🔵 HEADER_INJECTION — `includes/lib/stm-mailchimp-integration/classes/STMMailChimpBase.php:228` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches header, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/lib/stm-mailchimp-integration/classes/STMMailChimpBase.php
+++ b/includes/lib/stm-mailchimp-integration/classes/STMMailChimpBase.php
@@ -228 +228 @@
+		// FIX: strip CR/LF and sanitize before header( $_SERVER['HTTP_REFERER'] )
 		header( 'Location: ' . $_SERVER['HTTP_REFERER'] );
```

### 🔵 LFI — `includes/starter-theme/dashboard/wizard/includes/functions.php:100` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=yes. 2 engines agree input reaches include/require, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/starter-theme/dashboard/wizard/includes/functions.php
+++ b/includes/starter-theme/dashboard/wizard/includes/functions.php
@@ -100 +100 @@
+	// FIX: use an allowlist; validate_file($_POST['template']) and restrict to a known base dir
 	require_once STM_LISTINGS_PATH . '/includes/starter-theme/dashboard/wizard/templates/' . sanitize_text_field( $_POST['template'] ) . '.php';
```

### 🔵 XSS — `templates/elementor/Widgets/dealers-list.php:95` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/templates/elementor/Widgets/dealers-list.php
+++ b/templates/elementor/Widgets/dealers-list.php
@@ -95 +95 @@
+									// FIX: esc_html( $_GET['stm_lat'] )   /* or esc_attr / wp_kses_post depending on context */
 									<input type="hidden" name="stm_lat" value="<?php echo ! empty( $_GET['stm_lat'] ) ? floatval( $_GET['stm_lat'] ) : ''; ?>">
```

### 🔵 XSS — `templates/elementor/Widgets/dealers-list.php:96` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/templates/elementor/Widgets/dealers-list.php
+++ b/templates/elementor/Widgets/dealers-list.php
@@ -96 +96 @@
+									// FIX: esc_html( $_GET['stm_lng'] )   /* or esc_attr / wp_kses_post depending on context */
 									<input type="hidden" name="stm_lng" value="<?php echo ! empty( $_GET['stm_lng'] ) ? floatval( $_GET['stm_lng'] ) : ''; ?>">
```

### ⚪ XSS — `templates/filter/horizontal-filter/horizontal-filter.php:99` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/templates/filter/horizontal-filter/horizontal-filter.php
+++ b/templates/filter/horizontal-filter/horizontal-filter.php
@@ -99 +99 @@
+								// FIX: esc_html( $_GET['listing_status'] )   /* or esc_attr / wp_kses_post depending on context */
 								<option value="active" <?php echo ( isset( $_GET['listing_status'] ) && 'active' === $_GET['listing_status'] ) ? 'selected' : ''; ?>>
```

### ⚪ XSS — `templates/filter/horizontal-filter/horizontal-filter.php:102` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/templates/filter/horizontal-filter/horizontal-filter.php
+++ b/templates/filter/horizontal-filter/horizontal-filter.php
@@ -102 +102 @@
+								// FIX: esc_html( $_GET['listing_status'] )   /* or esc_attr / wp_kses_post depending on context */
 								<option value="sold" <?php echo ( isset( $_GET['listing_status'] ) && 'sold' === $_GET['listing_status'] ) ? 'selected' : ''; ?>>
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/actions.php:773` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:stm_ajax_get_car_price`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler stm_ajax_get_car_price() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['stm_car_price_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/actions.php:826` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:stm_ajax_get_compare_list`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler stm_ajax_get_compare_list() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['stm_compare_list_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/actions.php:970` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:stm_ajax_get_seller_phone`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler stm_ajax_get_seller_phone() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['stm_security_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/actions.php:976` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:stm_ajax_buy_car_online`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler stm_ajax_buy_car_online() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['stm_security_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/actions.php:1202` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:stm_trade_in_form`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler handle_stm_trade_in_form() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['stm_trade_in_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/actions.php:1296` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:stm_ajax_add_test_drive`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler stm_ajax_add_test_drive() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['stm_add_test_drive_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/actions.php:1557` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:mvl_restore_password`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler mvl_restore_password() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['stm_security_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/actions.php:644` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:stm_listings_ajax_save_user_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Authenticated ajax stm_listings_ajax_save_user_data() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/actions.php:875` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:stm_ajax_add_to_favourites`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Authenticated ajax stm_ajax_add_to_favourites() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/actions.php:969` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:stm_ajax_get_seller_phone`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Authenticated ajax stm_ajax_get_seller_phone() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/actions.php:975` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:stm_ajax_buy_car_online`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Authenticated ajax stm_ajax_buy_car_online() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/actions.php:1295` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:stm_ajax_add_test_drive`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Authenticated ajax stm_ajax_add_test_drive() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/actions.php:1556` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mvl_restore_password`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Authenticated ajax mvl_restore_password() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/functions.php:1906` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:stm_ajax_add_review`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler stm_ajax_add_review() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['stm_add_review_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/functions.php:1905` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:stm_ajax_add_review`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Authenticated ajax stm_ajax_add_review() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/options.php:944` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:stm_listings_delete_single_option_row`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax stm_listings_delete_single_option_row() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/options.php:1146` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:stm_listings_form_edit_disable_notification`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Authenticated ajax stm_listings_form_edit_disable_notification() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/vehicle_functions.php:667` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:stm_custom_login`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler stm_custom_login() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/vehicle_functions.php:2935` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:stm_ajax_add_trade_offer`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler stm_ajax_add_trade_offer() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['stm_security_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/vehicle_functions.php:666` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:stm_custom_login`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Authenticated ajax stm_custom_login() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/lib/admin-notices/classes/STMHandler.php:8` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:stm_notice_status`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax updateNoticeAction() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class/Plugin/Settings.php:25` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mvl_ajax_add_feedback`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ajax_add_feedback() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `includes/lib/stm-mailchimp-integration/classes/STMMailchimpRequest.php:72` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/lib/stm-mailchimp-integration/classes/STMMailchimpRequest.php
+++ b/includes/lib/stm-mailchimp-integration/classes/STMMailchimpRequest.php
@@ -72 +72 @@
+		// FIX: use an allowlist; validate_file($json) and restrict to a known base dir
 		if ( $json = file_get_contents( 'php://input' ) ) {
```

### ⚫ SSRF — `includes/admin/setup-wizard/includes/ajax_actions.php:131` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/setup-wizard/includes/ajax_actions.php
+++ b/includes/admin/setup-wizard/includes/ajax_actions.php
@@ -131 +131 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( $plugin_api_url );
```

### ⚫ PATH_TRAVERSAL — `includes/actions.php:452` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/includes/actions.php
+++ b/includes/actions.php
@@ -452 +452 @@
+// FIX: sanitize_file_name( basename( $image_user ) ) + base-dir containment check
 unlink( $image_user );
```

### ⚫ FILE_UPLOAD — `includes/actions.php:443` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches wp_handle_upload, but the code path is guarded (auth, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/actions.php
+++ b/includes/actions.php
@@ -443 +443 @@
+					// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 					$original_file = wp_handle_upload( $file, array( 'test_form' => false ) );
```

### ⚫ LFI — `includes/admin/page_generator/api/page_generator.php:9` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/page_generator/api/page_generator.php
+++ b/includes/admin/page_generator/api/page_generator.php
@@ -9 +9 @@
+	// FIX: use an allowlist; validate_file($pages) and restrict to a known base dir
 	$pages = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ OPEN_REDIRECT — `includes/lib/stm-mailchimp-integration/classes/STMMailChimpBase.php:182` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches header_location, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/lib/stm-mailchimp-integration/classes/STMMailChimpBase.php
+++ b/includes/lib/stm-mailchimp-integration/classes/STMMailChimpBase.php
@@ -182 +182 @@
+		// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['HTTP_REFERER'], home_url() ) )
 		header( 'Location: ' . $_SERVER['HTTP_REFERER'] );
```

### ⚫ OPEN_REDIRECT — `includes/lib/stm-mailchimp-integration/classes/STMMailChimpBase.php:207` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches header_location, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/lib/stm-mailchimp-integration/classes/STMMailChimpBase.php
+++ b/includes/lib/stm-mailchimp-integration/classes/STMMailChimpBase.php
@@ -207 +207 @@
+		// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['HTTP_REFERER'], home_url() ) )
 		header( 'Location: ' . $_SERVER['HTTP_REFERER'] );
```

### ⚫ OPEN_REDIRECT — `includes/lib/stm-mailchimp-integration/classes/STMMailChimpBase.php:228` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches header_location, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/lib/stm-mailchimp-integration/classes/STMMailChimpBase.php
+++ b/includes/lib/stm-mailchimp-integration/classes/STMMailChimpBase.php
@@ -228 +228 @@
+		// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['HTTP_REFERER'], home_url() ) )
 		header( 'Location: ' . $_SERVER['HTTP_REFERER'] );
```

### ⚫ LFI — `nuxy/settings/settings.php:197` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/nuxy/settings/settings.php
+++ b/nuxy/settings/settings.php
@@ -197 +197 @@
+		// FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
 		$request_body = file_get_contents( 'php://input' );
```

### ⚫ LFI — `nuxy/settings/settings.php:290` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/nuxy/settings/settings.php
+++ b/nuxy/settings/settings.php
@@ -290 +290 @@
+		// FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
 		$request_body = json_decode( file_get_contents( 'php://input' ) );
```

### ⚫ FILE_UPLOAD — `templates/user/private/become-dealer.php:138` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/templates/user/private/become-dealer.php
+++ b/templates/user/private/become-dealer.php
@@ -138 +138 @@
+							// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 							$original_file = wp_handle_upload( $file, array( 'test_form' => false ) );
```

### ⚫ XSS — `elementor/inc/Helpers/RegisterActions.php:476` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/elementor/inc/Helpers/RegisterActions.php
+++ b/elementor/inc/Helpers/RegisterActions.php
@@ -476 +476 @@
+						// FIX: esc_html( $found_cars_icon )   /* or esc_attr / wp_kses_post depending on context */
 						echo wp_kses( $found_cars_icon, apply_filters( 'stm_ew_kses_svg', array() ) );
```

### ⚫ XSS — `includes/admin/categories/main.php:160` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/categories/main.php
+++ b/includes/admin/categories/main.php
@@ -160 +160 @@
+	// FIX: esc_html( $_GET['post_type'] )   /* or esc_attr / wp_kses_post depending on context */
 	let stm_listings_post_type = '<?php echo esc_js( isset( $_GET['post_type'] ) ? $_GET['post_type'] : 'listings' ); ?>';
```

### ⚫ LFI — `nuxy/helpers/file_upload.php:71` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/nuxy/helpers/file_upload.php
+++ b/nuxy/helpers/file_upload.php
@@ -71 +71 @@
+		// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 		$file        = ( isset( $_FILES['file']['tmp_name'] ) ) ? file_get_contents( sanitize_text_field( $_FILES['file']['tmp_name'] ) ) : '';
```

### ⚫ XSS — `templates/elementor/Widgets/dealers-list.php:92` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/elementor/Widgets/dealers-list.php
+++ b/templates/elementor/Widgets/dealers-list.php
@@ -92 +92 @@
+											// FIX: esc_html( $_GET['ca_location'] )   /* or esc_attr / wp_kses_post depending on context */
 											value="<?php echo ! empty( $_GET['ca_location'] ) ? esc_attr( sanitize_text_field( wp_unslash( $_GET['ca_location'] ) ) ) : ''; ?>"
```

### ⚫ XSS — `templates/filter/results.php:104` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/filter/results.php
+++ b/templates/filter/results.php
@@ -104 +104 @@
+		// FIX: esc_html( $reset_url )   /* or esc_attr / wp_kses_post depending on context */
 		<a href="<?php echo esc_url( $reset_url ); ?>" class="stm-listings-empty__button">
```

### ⚫ XSS — `templates/filter/types/slide.php:95` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/filter/types/slide.php
+++ b/templates/filter/types/slide.php
@@ -95 +95 @@
+			// FIX: esc_html( $_GET['max_search_radius'] )   /* or esc_attr / wp_kses_post depending on context */
 			loadValue		  = parseInt( <?php echo ( isset( $_GET['max_search_radius'] ) ? absint( $_GET['max_search_radius'] ) : 0 ); ?> ),
```

### ⚫ XSS — `templates/listing-manager/parts/modals/option-popup.php:71` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/listing-manager/parts/modals/option-popup.php
+++ b/templates/listing-manager/parts/modals/option-popup.php
@@ -71 +71 @@
+			// FIX: esc_html( $_POST['form_action'] )   /* or esc_attr / wp_kses_post depending on context */
 			action="<?php echo isset( $_POST['form_action'] ) ? esc_attr( sanitize_text_field( wp_unslash( $_POST['form_action'] ) ) ) : ( isset( $option['slug'] ) ? esc_attr( 'edit-field' ) : esc_attr( 'add-new-field' ) ); ?>"
```

### ⚫ XSS — `templates/user/private/favourite.php:38` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/user/private/favourite.php
+++ b/templates/user/private/favourite.php
@@ -38 +38 @@
+									// FIX: esc_html( $slug )   /* or esc_attr / wp_kses_post depending on context */
 									<option value="<?php echo esc_attr( $slug ); ?>" <?php echo ( ! empty( $_GET['listing_type'] ) && $_GET['listing_type'] === $slug ) ? 'selected' : ''; //phpcs:ignore ?>><?php echo esc_html( $label ); ?></option>
```

### ⚫ XSS — `templates/user/private/inventory.php:29` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/user/private/inventory.php
+++ b/templates/user/private/inventory.php
@@ -29 +29 @@
+								// FIX: esc_html( $slug )   /* or esc_attr / wp_kses_post depending on context */
 								<option value="<?php echo esc_attr( $slug ); ?>" <?php echo ( isset( $_GET['listing_type'] ) && $_GET['listing_type'] === $slug ) ? 'selected' : ''; ?>><?php echo esc_html( $label ); ?></option>
```

### ⚫ XSS — `templates/user/public/user.php:135` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/user/public/user.php
+++ b/templates/user/public/user.php
@@ -135 +135 @@
+											// FIX: esc_html( $user_id )   /* or esc_attr / wp_kses_post depending on context */
 											<select data-user="<?php echo esc_attr( $user_id ); ?>" data-posts-per-page="<?php echo esc_attr( $posts_per_page ); ?>" data-offset="<?php echo esc_attr( $offset ); ?>">
```

### ⚫ XSS — `templates/user/public/user.php:139` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/user/public/user.php
+++ b/templates/user/public/user.php
@@ -139 +139 @@
+													// FIX: esc_html( $slug )   /* or esc_attr / wp_kses_post depending on context */
 													<option value="<?php echo esc_attr( $slug ); ?>" <?php echo ( isset( $_GET['listing_type'] ) && ! empty( $_GET['listing_type'] ) && $_GET['listing_type'] === $slug ) ? 'selected' : ''; ?>><?php echo esc_html( $label );//phpcs:ignore WordPress.Security.NonceVerification.Recommended ?></option>
```

### ⚫ XSS — `templates/user/public/user.php:203` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/user/public/user.php
+++ b/templates/user/public/user.php
@@ -203 +203 @@
+									// FIX: esc_html( $offset_popular )   /* or esc_attr / wp_kses_post depending on context */
 									<a class="button" data-offset="<?php echo esc_attr( $offset_popular ); ?>" data-user="<?php echo esc_attr( $user_id ); ?>" data-popular="yes" href="#" class="heading-font">
```

---

```
======================================
Round Summary

Target:          motors-car-dealership-classified-listings
Version:         1.4.113
Finding:         lfi via fopen
Status:          likely_true_positive
Candidates:      37  FalsePositives(x-verified): 23
Root Cause:      $xml_file = fopen( $_FILES['import_upload']['tmp_name'], 'r+' ); //phpcs:ignore
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
