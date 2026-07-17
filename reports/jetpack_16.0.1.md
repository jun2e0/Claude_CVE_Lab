# Vulnerability Scan Report — `jetpack` v16.0.1

- Generated: 2026-07-17 02:28:50Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4bc0a29ebc44da0172093328001bcf0fea622e26754aa71a067dc82b3236417d`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟡 likely_true_positive_semgrep | 4 |
| ⚪ needs_review | 13 |
| ⚫ likely_false_positive | 10 |

> Knowledge base has 33 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 XSS — `jetpack_vendor/automattic/jetpack-jitm/src/class-jitm.php:328` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** auth
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/jetpack_vendor/automattic/jetpack-jitm/src/class-jitm.php
+++ b/jetpack_vendor/automattic/jetpack-jitm/src/class-jitm.php
@@ -328 +328 @@
+			// FIX: esc_html( $query_string )   /* or esc_attr / wp_kses_post depending on context */
 			data-query="<?php echo urlencode_deep( $query_string ); ?>"
```

### 🟠 XSS — `jetpack_vendor/automattic/jetpack-jitm/src/class-jitm.php:329` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** auth
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/jetpack_vendor/automattic/jetpack-jitm/src/class-jitm.php
+++ b/jetpack_vendor/automattic/jetpack-jitm/src/class-jitm.php
@@ -329 +329 @@
+			// FIX: esc_html( $current_screen )   /* or esc_attr / wp_kses_post depending on context */
 			data-redirect="<?php echo urlencode_deep( $current_screen ); ?>"
```

### 🟡 XSS — `_inc/lib/core-api/wpcom-endpoints/class-wpcom-rest-api-v2-endpoint-external-media.php:721` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/_inc/lib/core-api/wpcom-endpoints/class-wpcom-rest-api-v2-endpoint-external-media.php
+++ b/_inc/lib/core-api/wpcom-endpoints/class-wpcom-rest-api-v2-endpoint-external-media.php
@@ -721 +721 @@
+// FIX: esc_html( $body )   /* or esc_attr / wp_kses_post depending on context */
 echo $body;
```

### 🟡 XSS — `jetpack_vendor/automattic/jetpack-publicize/src/class-keyring-result-handler.php:71` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/jetpack_vendor/automattic/jetpack-publicize/src/class-keyring-result-handler.php
+++ b/jetpack_vendor/automattic/jetpack-publicize/src/class-keyring-result-handler.php
@@ -71 +71 @@
+// FIX: esc_html( $request_id )   /* or esc_attr / wp_kses_post depending on context */
 requestId: <?php echo wp_json_encode( $request_id, JSON_UNESCAPED_SLASHES | JSON_HEX_TAG | JSON_HEX_AMP ); ?>,
```

### 🟡 LFI — `jetpack_vendor/automattic/jetpack-sync/src/modules/class-plugins.php:324` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/jetpack_vendor/automattic/jetpack-sync/src/modules/class-plugins.php
+++ b/jetpack_vendor/automattic/jetpack-sync/src/modules/class-plugins.php
@@ -324 +324 @@
+// FIX: use an allowlist; validate_file($file_pointer) and restrict to a known base dir
 $file_pointer = fopen( $real_file, 'w+' );
```

### 🟡 LFI — `jetpack_vendor/automattic/jetpack-sync/src/modules/class-themes.php:318` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/jetpack_vendor/automattic/jetpack-sync/src/modules/class-themes.php
+++ b/jetpack_vendor/automattic/jetpack-sync/src/modules/class-themes.php
@@ -318 +318 @@
+// FIX: use an allowlist; validate_file($file_pointer) and restrict to a known base dir
 $file_pointer = fopen( $real_file, 'w+' );
```

### ⚪ LFI — `class.json-api.php:310` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/class.json-api.php
+++ b/class.json-api.php
@@ -310 +310 @@
+				// FIX: use an allowlist; validate_file($this) and restrict to a known base dir
 				$this->post_body = file_get_contents( 'php://input' );
```

### ⚪ LFI — `jetpack_vendor/automattic/jetpack-connection/legacy/class-jetpack-signature.php:103` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/jetpack_vendor/automattic/jetpack-connection/legacy/class-jetpack-signature.php
+++ b/jetpack_vendor/automattic/jetpack-connection/legacy/class-jetpack-signature.php
@@ -103 +103 @@
+			// FIX: use an allowlist; validate_file($raw_put_data) and restrict to a known base dir
 			$raw_put_data = file_get_contents( 'php://input' );
```

### ⚪ HEADER_INJECTION — `jetpack_vendor/automattic/jetpack-connection/legacy/class-jetpack-tracks-client.php:203` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/jetpack_vendor/automattic/jetpack-connection/legacy/class-jetpack-tracks-client.php
+++ b/jetpack_vendor/automattic/jetpack-connection/legacy/class-jetpack-tracks-client.php
@@ -203 +203 @@
+					// FIX: strip CR/LF and sanitize before header( $anon_id )
 					setcookie( 'tk_ai', $anon_id, 0, COOKIEPATH, COOKIE_DOMAIN, is_ssl(), false ); // phpcs:ignore Jetpack.Functions.SetCookie -- This is a random value and should be fine.
```

### ⚪ LFI — `jetpack_vendor/automattic/jetpack-connection/src/class-manager.php:554` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/jetpack_vendor/automattic/jetpack-connection/src/class-manager.php
+++ b/jetpack_vendor/automattic/jetpack-connection/src/class-manager.php
@@ -554 +554 @@
+			// FIX: use an allowlist; validate_file($body) and restrict to a known base dir
 			$body = file_get_contents( 'php://input' );
```

### ⚪ LFI — `jetpack_vendor/automattic/jetpack-connection/src/class-rest-authentication.php:143` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/jetpack_vendor/automattic/jetpack-connection/src/class-rest-authentication.php
+++ b/jetpack_vendor/automattic/jetpack-connection/src/class-rest-authentication.php
@@ -143 +143 @@
+			// FIX: use an allowlist; validate_file($_SERVER['REQUEST_METHOD']) and restrict to a known base dir
 			if ( 'POST' !== $_SERVER['REQUEST_METHOD'] && ! empty( file_get_contents( 'php://input' ) ) ) {
```

### ⚪ LFI — `jetpack_vendor/automattic/jetpack-connection/src/identity-crisis/class-identity-crisis.php:931` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/jetpack_vendor/automattic/jetpack-connection/src/identity-crisis/class-identity-crisis.php
+++ b/jetpack_vendor/automattic/jetpack-connection/src/identity-crisis/class-identity-crisis.php
@@ -931 +931 @@
+		// FIX: use an allowlist; validate_file($wp_config) and restrict to a known base dir
 		$wp_config = $path ? file_get_contents( $path ) : false; // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
```

### ⚪ LFI — `jetpack_vendor/automattic/jetpack-search/src/search-blocks/class-search-blocks.php:997` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/jetpack_vendor/automattic/jetpack-search/src/search-blocks/class-search-blocks.php
+++ b/jetpack_vendor/automattic/jetpack-search/src/search-blocks/class-search-blocks.php
@@ -997 +997 @@
+		// FIX: use an allowlist; validate_file($raw) and restrict to a known base dir
 		$raw = is_readable( $template_path ) ? (string) file_get_contents( $template_path ) : '';
```

### ⚪ LFI — `jetpack_vendor/automattic/jetpack-search/src/search-blocks/class-search-blocks.php:1015` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/jetpack_vendor/automattic/jetpack-search/src/search-blocks/class-search-blocks.php
+++ b/jetpack_vendor/automattic/jetpack-search/src/search-blocks/class-search-blocks.php
@@ -1015 +1015 @@
+		// FIX: use an allowlist; validate_file($raw) and restrict to a known base dir
 		$raw = is_readable( $template_path ) ? (string) file_get_contents( $template_path ) : '';
```

### ⚪ LFI — `jetpack_vendor/automattic/jetpack-search/src/search-blocks/class-search-blocks.php:1661` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/jetpack_vendor/automattic/jetpack-search/src/search-blocks/class-search-blocks.php
+++ b/jetpack_vendor/automattic/jetpack-search/src/search-blocks/class-search-blocks.php
@@ -1661 +1661 @@
+		// FIX: use an allowlist; validate_file($raw) and restrict to a known base dir
 		$raw = is_readable( $template_path ) ? (string) file_get_contents( $template_path ) : '';
```

### ⚪ LFI — `jetpack_vendor/automattic/jetpack-waf/src/class-waf-request.php:303` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/jetpack_vendor/automattic/jetpack-waf/src/class-waf-request.php
+++ b/jetpack_vendor/automattic/jetpack-waf/src/class-waf-request.php
@@ -303 +303 @@
+		// FIX: use an allowlist; validate_file($body) and restrict to a known base dir
 		$body = file_get_contents( 'php://input' );
```

### ⚪ LFI — `jetpack_vendor/automattic/woocommerce-analytics/src/mu-plugin/woocommerce-analytics-proxy-speed-module-template.php:163` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/jetpack_vendor/automattic/woocommerce-analytics/src/mu-plugin/woocommerce-analytics-proxy-speed-module-template.php
+++ b/jetpack_vendor/automattic/woocommerce-analytics/src/mu-plugin/woocommerce-analytics-proxy-speed-module-template.php
@@ -163 +163 @@
+		// FIX: use an allowlist; validate_file($body) and restrict to a known base dir
 		$body = file_get_contents( 'php://input' );
```

### ⚪ LFI — `modules/markdown/easy-markdown.php:793` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/modules/markdown/easy-markdown.php
+++ b/modules/markdown/easy-markdown.php
@@ -793 +793 @@
+		// FIX: use an allowlist; validate_file($raw_post_data) and restrict to a known base dir
 		$raw_post_data = file_get_contents( 'php://input' );
```

### ⚪ HEADER_INJECTION — `modules/wordads/php/class-wordads-consent-management-provider.php:65` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/modules/wordads/php/class-wordads-consent-management-provider.php
+++ b/modules/wordads/php/class-wordads-consent-management-provider.php
@@ -65 +65 @@
+		// FIX: strip CR/LF and sanitize before header( $consent )
 		setcookie( self::COOKIE_NAME, $consent, time() + YEAR_IN_SECONDS, '/', self::get_cookie_domain(), is_ssl(), false ); // phpcs:ignore Jetpack.Functions.SetCookie -- Client side CMP needs to be able to read this value.
```

## Cross-verified false positives

### ⚫ XSS — `class.jetpack.php:5229` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class.jetpack.php
+++ b/class.jetpack.php
@@ -5229 +5229 @@
+		// FIX: esc_html( $http_host )   /* or esc_attr / wp_kses_post depending on context */
 		echo "<input type='hidden' name='jetpack_json_api_original_query' value='" . esc_url( set_url_scheme( $http_host . $request_uri ) ) . "' />\n";
```

### ⚫ XSS — `modules/sharedaddy/sharing.php:388` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/sharedaddy/sharing.php
+++ b/modules/sharedaddy/sharing.php
@@ -388 +388 @@
+			// FIX: esc_html( $_GET['name'] )   /* or esc_attr / wp_kses_post depending on context */
 			jQuery( '#new_sharing_name' ).val( <?php echo wp_json_encode( sanitize_text_field( wp_unslash( $_GET['name'] ) ), JSON_UNESCAPED_SLASHES | JSON_HEX_TAG | JSON_HEX_AMP ); ?> );
```

### ⚫ XSS — `modules/sharedaddy/sharing.php:389` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/sharedaddy/sharing.php
+++ b/modules/sharedaddy/sharing.php
@@ -389 +389 @@
+			// FIX: esc_html( $_GET['url'] )   /* or esc_attr / wp_kses_post depending on context */
 			jQuery( '#new_sharing_url' ).val( <?php echo wp_json_encode( sanitize_text_field( wp_unslash( $_GET['url'] ) ), JSON_UNESCAPED_SLASHES | JSON_HEX_TAG | JSON_HEX_AMP ); ?> );
```

### ⚫ XSS — `modules/sharedaddy/sharing.php:390` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/sharedaddy/sharing.php
+++ b/modules/sharedaddy/sharing.php
@@ -390 +390 @@
+			// FIX: esc_html( $_GET['icon'] )   /* or esc_attr / wp_kses_post depending on context */
 			jQuery( '#new_sharing_icon' ).val( <?php echo wp_json_encode( sanitize_text_field( wp_unslash( $_GET['icon'] ) ), JSON_UNESCAPED_SLASHES | JSON_HEX_TAG | JSON_HEX_AMP ); ?> );
```

### ⚫ XSS — `modules/stats.php:947` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/stats.php
+++ b/modules/stats.php
@@ -947 +947 @@
+		// FIX: esc_html( $val )   /* or esc_attr / wp_kses_post depending on context */
 		<option value="<?php echo esc_attr( $val ); ?>"<?php selected( $val, $options['chart'] ); ?>><?php echo esc_html( $label ); ?></option>
```

### ⚫ XSS — `modules/stats.php:960` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/stats.php
+++ b/modules/stats.php
@@ -960 +960 @@
+		// FIX: esc_html( $val )   /* or esc_attr / wp_kses_post depending on context */
 		<option value="<?php echo esc_attr( $val ); ?>"<?php selected( $val, $options['top'] ); ?>><?php echo esc_html( $label ); ?></option>
```

### ⚫ XSS — `modules/stats.php:973` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/stats.php
+++ b/modules/stats.php
@@ -973 +973 @@
+		// FIX: esc_html( $val )   /* or esc_attr / wp_kses_post depending on context */
 		<option value="<?php echo esc_attr( $val ); ?>"<?php selected( $val, $options['search'] ); ?>><?php echo esc_html( $label ); ?></option>
```

### ⚫ XSS — `modules/stats.php:1201` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/stats.php
+++ b/modules/stats.php
@@ -1201 +1201 @@
+		// FIX: esc_html( $_SERVER['HTTP_USER_AGENT'] )   /* or esc_attr / wp_kses_post depending on context */
 		User Agent: "<?php echo isset( $_SERVER['HTTP_USER_AGENT'] ) ? esc_html( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized ?>"
```

### ⚫ XSS — `modules/stats.php:1202` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/stats.php
+++ b/modules/stats.php
@@ -1202 +1202 @@
+		// FIX: esc_html( $_SERVER['HTTP_HOST'] )   /* or esc_attr / wp_kses_post depending on context */
 		Page URL: "http<?php echo ( is_ssl() ? 's' : '' ) . '://' . esc_html( ( isset( $_SERVER['HTTP_HOST'] ) ? wp_unslash( $_SERVER['HTTP_HOST'] ) : '' ) . ( isset( $_SERVER['REQUEST_URI'] ) ? wp_unslash( $_SERVER['REQUEST_URI'] ) : '' ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized ?>"
```

### ⚫ XSS — `modules/widget-visibility/widget-conditions.php:535` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/widget-visibility/widget-conditions.php
+++ b/modules/widget-visibility/widget-conditions.php
@@ -535 +535 @@
+				// FIX: esc_html( $_POST['widget-conditions-visible'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo esc_attr( filter_var( wp_unslash( $_POST['widget-conditions-visible'] ) ) ); // phpcs:ignore WordPress.Security.NonceVerification.Missing
```

---

```
======================================
Round Summary

Target:          jetpack
Version:         16.0.1
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      19  FalsePositives(x-verified): 10
Root Cause:      data-query="<?php echo urlencode_deep( $query_string ); ?>"
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
