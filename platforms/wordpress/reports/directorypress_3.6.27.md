# Vulnerability Scan Report — `directorypress` v3.6.27

- Generated: 2026-07-17 16:19:24Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a34f806ee2ce7d856c73d570baeefa21b16349e5e0124d663a0a31ea1cb73e8f`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 8 |
| 🟡 likely_true_positive_semgrep | 6 |
| 🔵 inconclusive_authgated | 3 |
| 🟣 authz_review | 1 |
| ⚪ needs_review | 11 |
| ⚫ likely_false_positive | 32 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/core/listing/class-backend.php:272` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/includes/core/listing/class-backend.php
+++ b/includes/core/listing/class-backend.php
@@ -272 +272 @@
+		// FIX: esc_html( $_GET )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<option ' . selected(directorypress_get_input_value($_GET, 'directorypress_post_status_filter'), 'publish', false ) . 'value="publish">' . esc_html__('Published', 'DIRECTORYPRESS') . '</option>';
```

### 🟠 XSS — `includes/core/listing/class-backend.php:273` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/includes/core/listing/class-backend.php
+++ b/includes/core/listing/class-backend.php
@@ -273 +273 @@
+		// FIX: esc_html( $_GET )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<option ' . selected(directorypress_get_input_value($_GET, 'directorypress_post_status_filter'), 'pending', false ) . 'value="pending">' . esc_html__('Pending', 'DIRECTORYPRESS') . '</option>';
```

### 🟠 XSS — `includes/core/listing/class-backend.php:274` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/includes/core/listing/class-backend.php
+++ b/includes/core/listing/class-backend.php
@@ -274 +274 @@
+		// FIX: esc_html( $_GET )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<option ' . selected(directorypress_get_input_value($_GET, 'directorypress_post_status_filter'), 'draft', false ) . 'value="draft">' . esc_html__('Draft', 'DIRECTORYPRESS') . '</option>';
```

### 🟠 XSS — `includes/core/listing/class-backend.php:279` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/includes/core/listing/class-backend.php
+++ b/includes/core/listing/class-backend.php
@@ -279 +279 @@
+		// FIX: esc_html( $_GET )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<option ' . selected(directorypress_get_input_value($_GET, 'directorypress_listing_status_filter'), 'active', false ) . 'value="active">' . esc_html__('Active', 'DIRECTORYPRESS') . '</option>';
```

### 🟠 XSS — `includes/core/listing/class-backend.php:280` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/includes/core/listing/class-backend.php
+++ b/includes/core/listing/class-backend.php
@@ -280 +280 @@
+		// FIX: esc_html( $_GET )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<option ' . selected(directorypress_get_input_value($_GET, 'directorypress_listing_status_filter'), 'expired', false ) . 'value="expired">' . esc_html__('Expired', 'DIRECTORYPRESS') . '</option>';
```

### 🟠 XSS — `includes/core/listing/class-backend.php:281` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/includes/core/listing/class-backend.php
+++ b/includes/core/listing/class-backend.php
@@ -281 +281 @@
+		// FIX: esc_html( $_GET )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<option ' . selected(directorypress_get_input_value($_GET, 'directorypress_listing_status_filter'), 'unpaid', false ) . 'value="unpaid">' . esc_html__('Unpaid', 'DIRECTORYPRESS') . '</option>';
```

### 🟠 XSS — `includes/core/listing/class-backend.php:289` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/includes/core/listing/class-backend.php
+++ b/includes/core/listing/class-backend.php
@@ -289 +289 @@
+				// FIX: esc_html( $_GET )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<option ' . selected(directorypress_get_input_value($_GET, 'directorypress_directory_filter'), esc_attr($directorytype->id), false ) . 'value="' . esc_attr($directorytype->id) . '">' . esc_html($directorytype->name) . '</option>';
```

### 🟠 XSS — `includes/core/listing/class-backend.php:296` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/includes/core/listing/class-backend.php
+++ b/includes/core/listing/class-backend.php
@@ -296 +296 @@
+			// FIX: esc_html( $_GET )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<option ' . selected(directorypress_get_input_value($_GET, 'directorypress_package_filter'), esc_attr($package->id), false ) . 'value="' . esc_attr($package->id) . '">' . esc_html($package->name) . '</option>';
```

### 🟡 XSS — `admin/redux-core/inc/extensions/icon_select/class-redux-extension-icon-select.php:115` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/redux-core/inc/extensions/icon_select/class-redux-extension-icon-select.php
+++ b/admin/redux-core/inc/extensions/icon_select/class-redux-extension-icon-select.php
@@ -115 +115 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 echo apply_filters( 'redux/extension/icon_select/' . $this->parent->args['opt_name'] . '/output', '<i title="' . esc_attr( $list ) . '" class="' . esc_attr( $class . ' ' . $list ) . '" /></i>', $list, $class, $select_text ); // phpcs:ignore WordPress.NamingConventions.ValidHookName, WordPress.Security.EscapeOutput
```

### 🟡 SQLI — `includes/class-directorypress-ajax.php:569` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-directorypress-ajax.php
+++ b/includes/class-directorypress-ajax.php
@@ -569 +569 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
 $row = $wpdb->get_row("SELECT * FROM {$wpdb->directorypress_locations_relation} WHERE id=".$location_id, ARRAY_A);
```

### 🟡 SSRF — `includes/directorypress_functions.php:902` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/directorypress_functions.php
+++ b/includes/directorypress_functions.php
@@ -902 +902 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get("https://www.google.com/recaptcha/api/siteverify?secret=".$DIRECTORYPRESS_ADIMN_SETTINGS['directorypress_has_recaptcha_private_key']."&response=".$captcha."&remoteip=".$_SERVER['REMOTE_ADDR']);
```

### 🟡 XSS — `includes/user-functions.php:114` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/user-functions.php
+++ b/includes/user-functions.php
@@ -114 +114 @@
+// FIX: esc_html( $args )   /* or esc_attr / wp_kses_post depending on context */
 echo apply_filters( 'login_form_top', '', $args ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- escaped already
```

### 🟡 XSS — `includes/user-functions.php:123` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/user-functions.php
+++ b/includes/user-functions.php
@@ -123 +123 @@
+// FIX: esc_html( $args )   /* or esc_attr / wp_kses_post depending on context */
 echo apply_filters( 'login_form_middle', '', $args ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- escaped already
```

### 🟡 XSS — `includes/user-functions.php:129` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/user-functions.php
+++ b/includes/user-functions.php
@@ -129 +129 @@
+// FIX: esc_html( $args )   /* or esc_attr / wp_kses_post depending on context */
 echo apply_filters( 'login_form_bottom', '', $args ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- escaped already
```

### 🔵 FILE_UPLOAD — `includes/class-directorypress-media.php:120` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/class-directorypress-media.php
+++ b/includes/class-directorypress-media.php
@@ -120 +120 @@
+							// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 							$uploaded_file = wp_handle_upload($_FILES['browse_file'], $upload_overrides);
```

### 🔵 FILE_UPLOAD — `includes/class-directorypress-media.php:175` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/class-directorypress-media.php
+++ b/includes/class-directorypress-media.php
@@ -175 +175 @@
+							// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 							$uploaded_file = wp_handle_upload($_FILES['browse_file_clogo'], $upload_overrides);
```

### 🔵 FILE_UPLOAD — `includes/class-directorypress-media.php:232` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/class-directorypress-media.php
+++ b/includes/class-directorypress-media.php
@@ -232 +232 @@
+							// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 							$uploaded_file = wp_handle_upload($_FILES['browse_file_cover_image'], $upload_overrides);
```

### ⚪ OPEN_REDIRECT — `admin/class-directorypress-admin.php:65` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/class-directorypress-admin.php
+++ b/admin/class-directorypress-admin.php
@@ -65 +65 @@
+					// FIX: wp_safe_redirect( wp_validate_redirect( $listing, home_url() ) )
 					wp_redirect(add_query_arg(array('post_type' => 'dp_listing', 'package_id' => $listing->package->id, 'trid' => esc_attr($_GET['trid']), 'lang' => esc_attr($_GET['lang']), 'source_lang' => esc_attr($_GET['source_lang'])), admin_url('post-new.php')));
```

### ⚪ XSS — `admin/redux-core/inc/extensions/color_scheme/class-redux-extension-color-scheme.php:556` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/redux-core/inc/extensions/color_scheme/class-redux-extension-color-scheme.php
+++ b/admin/redux-core/inc/extensions/color_scheme/class-redux-extension-color-scheme.php
@@ -556 +556 @@
+			// FIX: esc_html( $content )   /* or esc_attr / wp_kses_post depending on context */
 			echo $content; // phpcs:ignore WordPress.Security.EscapeOutput
```

### ⚪ LFI — `includes/core/terms/functions.php:245` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/core/terms/functions.php
+++ b/includes/core/terms/functions.php
@@ -245 +245 @@
+				// FIX: use an allowlist; validate_file($terms) and restrict to a known base dir
 				$terms = wp_list_filter(get_categories(array('taxonomy' => $tax, 'include' => $exact_terms, 'pad_counts' => true, 'hide_empty' => $hide_empty)));
```

### ⚪ LFI — `includes/core/terms/functions.php:247` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/core/terms/functions.php
+++ b/includes/core/terms/functions.php
@@ -247 +247 @@
+				// FIX: use an allowlist; validate_file($terms) and restrict to a known base dir
 				$terms = get_categories(array('taxonomy' => $tax, 'include' => $exact_terms, 'pad_counts' => true, 'hide_empty' => $hide_empty));
```

### ⚪ XSS — `includes/core/terms/functions.php:322` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/core/terms/functions.php
+++ b/includes/core/terms/functions.php
@@ -322 +322 @@
+				// FIX: esc_html( $tax )   /* or esc_attr / wp_kses_post depending on context */
 				echo _directorypress_tax_dropdowns_menu($tax, $term->term_id, $depth, 1, $term_id, $count, $exact_terms, $hide_empty); // phpcs:ignore WordPress.Security.EscapeOutput
```

### ⚪ XSS — `includes/core/terms/functions.php:414` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/core/terms/functions.php
+++ b/includes/core/terms/functions.php
@@ -414 +414 @@
+					// FIX: esc_html( $tax )   /* or esc_attr / wp_kses_post depending on context */
 					echo _directorypress_tax_dropdowns_menu($tax, $term->term_id, $depth, $current_level, $term_id, $count, $exact_terms, $hide_empty); // phpcs:ignore WordPress.Security.EscapeOutput
```

### ⚪ LFI — `includes/core/terms/functions.php:477` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/core/terms/functions.php
+++ b/includes/core/terms/functions.php
@@ -477 +477 @@
+					// FIX: use an allowlist; validate_file($terms) and restrict to a known base dir
 					$terms = wp_list_filter(get_categories(array('taxonomy' => $tax, 'include' => $exact_terms, 'pad_counts' => true, 'hide_empty' => $hide_empty)));
```

### ⚪ LFI — `includes/core/terms/functions.php:479` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/core/terms/functions.php
+++ b/includes/core/terms/functions.php
@@ -479 +479 @@
+					// FIX: use an allowlist; validate_file($terms) and restrict to a known base dir
 					$terms = get_categories(array('taxonomy' => $tax, 'include' => $exact_terms, 'pad_counts' => true, 'hide_empty' => $hide_empty));
```

### ⚪ RCE — `reviews/includes/main/classes/Processor.php:190` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/reviews/includes/main/classes/Processor.php
+++ b/reviews/includes/main/classes/Processor.php
@@ -190 +190 @@
+				// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $input[$key] ) + allowlist
 				$input[$key] = call_user_func($callback, $input[$key], $field, $this);
```

### ⚪ RCE — `reviews/includes/main/classes/Processor.php:301` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/reviews/includes/main/classes/Processor.php
+++ b/reviews/includes/main/classes/Processor.php
@@ -301 +301 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $callback ) + allowlist
 			call_user_func($callback, $input, $this);
```

### ⚪ RCE — `reviews/includes/main/classes/Processor.php:331` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/reviews/includes/main/classes/Processor.php
+++ b/reviews/includes/main/classes/Processor.php
@@ -331 +331 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $callback ) + allowlist
 			call_user_func($callback, $input, $this);
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-directorypress-ajax.php:24` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:directorypress_keywords_search`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler keywords_search() reads/renders post content or meta with NO authorization guard (no current_user_can/nonce/post_password_required). Possible broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/class-directorypress-media.php:283` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-directorypress-media.php
+++ b/includes/class-directorypress-media.php
@@ -283 +283 @@
+					// FIX: esc_html( $_POST['attachment_id'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo json_encode(esc_attr($_POST['attachment_id']));
```

### ⚫ XSS — `includes/class-directorypress-media.php:293` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-directorypress-media.php
+++ b/includes/class-directorypress-media.php
@@ -293 +293 @@
+					// FIX: esc_html( $_POST['browse_file_clogo'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo json_encode(esc_attr($_POST['browse_file_clogo']));
```

### ⚫ XSS — `includes/class-directorypress-media.php:302` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-directorypress-media.php
+++ b/includes/class-directorypress-media.php
@@ -302 +302 @@
+					// FIX: esc_html( $_POST['browse_file_cover_image'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo json_encode(esc_attr($_POST['browse_file_cover_image']));
```

### ⚫ SQLI — `includes/core/fields/class_fields.php:494` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/core/fields/class_fields.php
+++ b/includes/core/fields/class_fields.php
@@ -494 +494 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 			if ($wpdb->get_results($wpdb->prepare("SELECT * FROM {$wpdb->directorypress_fields} WHERE slug=%s AND id!=%d", esc_attr($_POST['slug']), $this->id), ARRAY_A) // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- no valid wrapper available for custom tables and caching not required in this use case
```

### ⚫ XSS — `includes/core/terms/functions.php:261` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/core/terms/functions.php
+++ b/includes/core/terms/functions.php
@@ -261 +261 @@
+		// FIX: esc_html( $uID )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<div id="directorypress-tax-dropdowns-wrap-' . esc_attr($uID) . '" class="directorypress-tax-dropdowns-wrap">';
```

### ⚫ XSS — `includes/core/terms/functions.php:262` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/core/terms/functions.php
+++ b/includes/core/terms/functions.php
@@ -262 +262 @@
+		// FIX: esc_html( $field_name )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<input type="hidden" name="' . esc_attr($field_name) . '" id="selected_tax[' . esc_attr($uID) . ']" class="selected_tax_' . esc_attr($tax) . '" value="' . esc_attr($term_id) . '" />';
```

### ⚫ XSS — `includes/core/terms/functions.php:263` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/core/terms/functions.php
+++ b/includes/core/terms/functions.php
@@ -263 +263 @@
+		// FIX: esc_html( $field_name )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<input type="hidden" name="' . esc_attr($field_name) . '_text" id="selected_tax_text[' . esc_attr($uID) . ']" class="selected_tax_text_' . esc_attr($tax) . '" value="' . esc_attr($selected_tax_text) . '" />';
```

### ⚫ XSS — `includes/core/terms/functions.php:265` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/core/terms/functions.php
+++ b/includes/core/terms/functions.php
@@ -265 +265 @@
+			// FIX: esc_html( $uID )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" id="exact_terms[' . esc_attr($uID) . ']" value="' . addslashes(implode(',', $exact_terms)) . '" />'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- escaped already
```

### ⚫ XSS — `includes/core/terms/functions.php:275` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/core/terms/functions.php
+++ b/includes/core/terms/functions.php
@@ -275 +275 @@
+		// FIX: esc_html( $tax )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<select class="directorypress-form-control directorypress-selectmenu-' . esc_attr($tax) . '" data-icon="'. esc_attr($attrs['field_icon']) .'" data-id="' . esc_attr($uID) . '" data-placeholder="' . esc_attr($placeholder) . '" ' . wp_kses_post($autocomplete_data) . '>';
```

### ⚫ XSS — `includes/core/terms/functions.php:432` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/core/terms/functions.php
+++ b/includes/core/terms/functions.php
@@ -432 +432 @@
+	// FIX: esc_html( $uID )   /* or esc_attr / wp_kses_post depending on context */
 	echo "<script>directorypress_js_instance['tax_dropdowns_" . esc_attr($uID) . "'] = " . json_encode($localized_data) . "</script>";
```

### ⚫ XSS — `includes/core/terms/functions.php:453` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/core/terms/functions.php
+++ b/includes/core/terms/functions.php
@@ -453 +453 @@
+	// FIX: esc_html( $uID )   /* or esc_attr / wp_kses_post depending on context */
 	echo '<div id="directorypress-tax-dropdowns-wrap-' . esc_attr($uID) . '" class="' . esc_attr($tax) . ' cs_count_' . (int)$count . ' cs_hide_empty_' . (int)$hide_empty . ' directorypress-tax-dropdowns-wrap">';
```

### ⚫ XSS — `includes/core/terms/functions.php:454` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/core/terms/functions.php
+++ b/includes/core/terms/functions.php
@@ -454 +454 @@
+	// FIX: esc_html( $field_name )   /* or esc_attr / wp_kses_post depending on context */
 	echo '<input type="hidden" name="' . esc_attr($field_name) . '" id="selected_tax[' . esc_attr($uID) . ']" class="selected_tax_' . esc_attr($tax) . '" value="' . esc_attr($term_id) . '" />';
```

### ⚫ XSS — `includes/core/terms/functions.php:456` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/core/terms/functions.php
+++ b/includes/core/terms/functions.php
@@ -456 +456 @@
+		// FIX: esc_html( $uID )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<input type="hidden" id="exact_terms[' . esc_attr($uID) . ']" value="' . addslashes(implode(',', $exact_terms)) . '" />'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- escaped already
```

### ⚫ XSS — `includes/core/terms/functions.php:486` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/core/terms/functions.php
+++ b/includes/core/terms/functions.php
@@ -486 +486 @@
+				// FIX: esc_html( $level_num )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<div id="wrap_chainlist_' . esc_attr($level_num) . '_' . esc_attr($uID) . '" class="'. esc_attr($tax) .'-input clearfix">';
```

### ⚫ XSS — `includes/core/terms/functions.php:490` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/core/terms/functions.php
+++ b/includes/core/terms/functions.php
@@ -490 +490 @@
+								// FIX: esc_html( $level_num )   /* or esc_attr / wp_kses_post depending on context */
 								echo '<label class="directorypress-submit-field-title" for="chainlist_' . esc_attr($level_num) . '_' . esc_attr($uID) . '">' . esc_html($labels[$key]) . '</label>';
```

### ⚫ XSS — `includes/core/terms/functions.php:494` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/core/terms/functions.php
+++ b/includes/core/terms/functions.php
@@ -494 +494 @@
+							// FIX: esc_html( $level_num )   /* or esc_attr / wp_kses_post depending on context */
 							echo '<select id="chainlist_' . esc_attr($level_num) . '_' . esc_attr($uID) . '" name="' . esc_attr($tax) . '[]" class="directorypress-form-control '. esc_attr($select2_class) .'">';
```

### ⚫ XSS — `includes/core/terms/functions.php:557` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/core/terms/functions.php
+++ b/includes/core/terms/functions.php
@@ -557 +557 @@
+			// FIX: esc_html( $next_level )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<div id="wrap_chainlist_' . esc_attr($next_level) . '_' . esc_attr($uID) . '" class="'. esc_attr($tax) .'-input">';
```

### ⚫ XSS — `includes/core/terms/functions.php:561` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/core/terms/functions.php
+++ b/includes/core/terms/functions.php
@@ -561 +561 @@
+						// FIX: esc_html( $next_level )   /* or esc_attr / wp_kses_post depending on context */
 						echo '<label class="directorypress-submit-field-title" for="chainlist_' . esc_attr($next_level) . '_' . esc_attr($uID) . '">' . esc_html($label) . '</label>';
```

### ⚫ XSS — `includes/core/terms/functions.php:565` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/core/terms/functions.php
+++ b/includes/core/terms/functions.php
@@ -565 +565 @@
+						// FIX: esc_html( $next_level )   /* or esc_attr / wp_kses_post depending on context */
 						echo '<select id="chainlist_' . esc_attr($next_level) . '_' . esc_attr($uID) . '" name="' . esc_attr($tax) . '[]" class="'. esc_attr($select2_class) .' tax-level-'. esc_attr($next_level) .'">';
```

### ⚫ XSS — `includes/user-functions.php:226` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/user-functions.php
+++ b/includes/user-functions.php
@@ -226 +226 @@
+		// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<form action="' . esc_url($_SERVER['REQUEST_URI']) . '" method="post">';
```

### ⚫ XSS — `public/partials/single-listing/_part/_form.php:16` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/partials/single-listing/_part/_form.php
+++ b/public/partials/single-listing/_part/_form.php
@@ -16 +16 @@
+			// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="text" name="report_name" id="report_name" class="form-control" value="<?php echo esc_attr(directorypress_get_input_value($_POST, 'report_name')); ?>" size="35" />
```

### ⚫ XSS — `public/partials/single-listing/_part/_form.php:20` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/partials/single-listing/_part/_form.php
+++ b/public/partials/single-listing/_part/_form.php
@@ -20 +20 @@
+			// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="text" name="report_email" id="report_email" class="form-control" value="<?php echo esc_attr(directorypress_get_input_value($_POST, 'report_email')); ?>" size="35" />
```

### ⚫ XSS — `public/partials/single-listing/_part/_form.php:25` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/partials/single-listing/_part/_form.php
+++ b/public/partials/single-listing/_part/_form.php
@@ -25 +25 @@
+			// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 			<textarea name="report_message" id="report_message" class="form-control" rows="15"><?php echo esc_textarea(directorypress_get_input_value($_POST, 'report_message')); ?></textarea>
```

### ⚫ XSS — `public/partials/single-listing/_part/contact_form_widget.php:7` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/partials/single-listing/_part/contact_form_widget.php
+++ b/public/partials/single-listing/_part/contact_form_widget.php
@@ -7 +7 @@
+			// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="text" name="contact_name" id="contact_name" class="form-control" placeholder="<?php esc_attr_e('Contact Name', 'DIRECTORYPRESS'); ?>" value="<?php echo esc_attr(directorypress_get_input_value($_POST, 'contact_name')); ?>" size="35" />
```

### ⚫ XSS — `public/partials/single-listing/_part/contact_form_widget.php:10` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/partials/single-listing/_part/contact_form_widget.php
+++ b/public/partials/single-listing/_part/contact_form_widget.php
@@ -10 +10 @@
+			// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="text" name="contact_email" id="contact_email" class="form-control" placeholder="<?php esc_attr_e("Contact Email", "DIRECTORYPRESS"); ?>" value="<?php echo esc_attr(directorypress_get_input_value($_POST, 'contact_email')); ?>" size="35" />
```

### ⚫ XSS — `public/partials/single-listing/_part/contact_form_widget.php:13` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/partials/single-listing/_part/contact_form_widget.php
+++ b/public/partials/single-listing/_part/contact_form_widget.php
@@ -13 +13 @@
+			// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 			<textarea name="contact_message" id="contact_message" placeholder="<?php esc_attr_e("Your message", "DIRECTORYPRESS"); ?>" class="form-control" rows="15"><?php echo esc_textarea(directorypress_get_input_value($_POST, 'contact_message')); ?></textarea>
```

### ⚫ XSS — `public/partials/single-listing/_part/form.php:18` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/partials/single-listing/_part/form.php
+++ b/public/partials/single-listing/_part/form.php
@@ -18 +18 @@
+			// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="text" name="contact_name" id="contact_name" class="form-control" value="<?php echo esc_attr(directorypress_get_input_value($_POST, 'contact_name')); ?>" size="35" />
```

### ⚫ XSS — `public/partials/single-listing/_part/form.php:22` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/partials/single-listing/_part/form.php
+++ b/public/partials/single-listing/_part/form.php
@@ -22 +22 @@
+			// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="text" name="contact_email" id="contact_email" class="form-control" value="<?php echo esc_attr(directorypress_get_input_value($_POST, 'contact_email')); ?>" size="35" />
```

### ⚫ XSS — `public/partials/single-listing/_part/form.php:27` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/partials/single-listing/_part/form.php
+++ b/public/partials/single-listing/_part/form.php
@@ -27 +27 @@
+			// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 			<textarea name="contact_message" id="contact_message" class="form-control" rows="6"><?php echo esc_textarea(directorypress_get_input_value($_POST, 'contact_message')); ?></textarea>
```

### ⚫ XSS — `public/partials/single-listing/_part/report.php:20` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/partials/single-listing/_part/report.php
+++ b/public/partials/single-listing/_part/report.php
@@ -20 +20 @@
+			// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="text" name="report_name" id="report_name" class="form-control" value="<?php echo esc_attr(directorypress_get_input_value($_POST, 'report_name')); ?>" size="35" />
```

### ⚫ XSS — `public/partials/single-listing/_part/report.php:24` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/partials/single-listing/_part/report.php
+++ b/public/partials/single-listing/_part/report.php
@@ -24 +24 @@
+			// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="text" name="report_email" id="report_email" class="form-control" value="<?php echo esc_attr(directorypress_get_input_value($_POST, 'report_email')); ?>" size="35" />
```

### ⚫ XSS — `public/partials/single-listing/_part/report.php:29` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/partials/single-listing/_part/report.php
+++ b/public/partials/single-listing/_part/report.php
@@ -29 +29 @@
+			// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 			<textarea name="report_message" id="report_message" class="form-control" rows="15"><?php echo esc_textarea(directorypress_get_input_value($_POST, 'report_message')); ?></textarea>
```

---

```
======================================
Round Summary

Target:          directorypress
Version:         3.6.27
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      29  FalsePositives(x-verified): 32
Root Cause:      echo '<option ' . selected(directorypress_get_input_value($_GET, 'directorypress
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
