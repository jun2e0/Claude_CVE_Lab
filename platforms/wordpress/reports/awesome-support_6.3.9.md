# Vulnerability Scan Report — `awesome-support` v6.3.9

- Generated: 2026-07-23 04:15:06Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `39b31717f8eae2662def6f78274fdc43db2c91d3e56fdc95344081a8b2c09902`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 13 |

## Findings (candidates / confirmed)

### 🟠 OPEN_REDIRECT — `includes/gas-framework/lib/class-option-edd-license.php:92` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/includes/gas-framework/lib/class-option-edd-license.php
+++ b/includes/gas-framework/lib/class-option-edd-license.php
@@ -92 +92 @@
+					// FIX: wp_safe_redirect( wp_validate_redirect( $get, home_url() ) )
 					wp_redirect( wp_sanitize_redirect( add_query_arg( $get, admin_url( $pagenow ) ) ) );
```

### ⚪ RCE — `includes/functions-general.php:1214` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/functions-general.php
+++ b/includes/functions-general.php
@@ -1214 +1214 @@
+				// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $value ) + allowlist
 				$value = call_user_func( $function, array_values( $args ) );
```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `includes/functions-post.php:188` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (auth, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/functions-post.php
+++ b/includes/functions-post.php
@@ -188 +188 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $_POST['_wp_http_referer'], home_url() ) )
 			wp_redirect( wp_sanitize_redirect( home_url( isset( $_POST['_wp_http_referer']) ? sanitize_text_field( wp_unslash( $_POST['_wp_http_referer'] ) ) : "" ) ) );
```

### ⚫ XSS — `includes/admin/functions-misc.php:72` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/functions-misc.php
+++ b/includes/admin/functions-misc.php
@@ -72 +72 @@
+					// FIX: esc_html( $x_content1 )   /* or esc_attr / wp_kses_post depending on context */
 					<p><?php printf(esc_html($x_content1), isset( $_GET['post'] ) ? intval( $_GET['post'] ) : 0); ?></p>
```

### ⚫ XSS — `includes/admin/functions-misc.php:80` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/functions-misc.php
+++ b/includes/admin/functions-misc.php
@@ -80 +80 @@
+					// FIX: esc_html( $x_content2 )   /* or esc_attr / wp_kses_post depending on context */
 					<p><?php printf(esc_html($x_content2), isset( $_GET['post'] ) ? intval( $_GET['post'] ) : 0); ?></p>
```

### ⚫ XSS — `includes/admin/functions-notices.php:240` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/functions-notices.php
+++ b/includes/admin/functions-notices.php
@@ -240 +240 @@
+			// FIX: esc_html( $notice[0] )   /* or esc_attr / wp_kses_post depending on context */
 			printf( '<div class="%s"><p>%s <a href="%s"><small>(%s)</small></a></p></div>', wp_kses_post($notice[0]), wp_kses_post($notice[1]), esc_url( $url ), esc_html_x( 'Dismiss', 'Dismiss link for admin notices', 'awesome-support' ) );
```

### ⚫ XSS — `includes/admin/metaboxes/details.php:83` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/metaboxes/details.php
+++ b/includes/admin/metaboxes/details.php
@@ -83 +83 @@
+				// FIX: esc_html( $_GET['post'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" name="wpas_post_parent" value="<?php echo esc_attr( sanitize_text_field( wp_unslash( $_GET['post'] ) ) ); ?>">
```

### ⚫ XSS — `includes/functions-general.php:337` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions-general.php
+++ b/includes/functions-general.php
@@ -337 +337 @@
+		// FIX: esc_html( $args['link'] )   /* or esc_attr / wp_kses_post depending on context */
 		?><a href="<?php echo esc_url( $args['link'] ); ?>" class="<?php echo esc_attr( $args['class'] ); ?>" <?php if ( !empty( $args['onsubmit'] ) ): echo esc_attr("data-onsubmit='{$args['onsubmit']}'"); endif; ?>><?php echo esc_html( $label ); ?></a><?php
```

### ⚫ XSS — `includes/functions-general.php:339` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions-general.php
+++ b/includes/functions-general.php
@@ -339 +339 @@
+		// FIX: esc_html( $args['class'] )   /* or esc_attr / wp_kses_post depending on context */
 		?><button type="submit" class="<?php echo esc_attr( $args['class'] ); ?>" name="<?php echo esc_attr( $args['name'] ); ?>" value="<?php echo esc_attr( $args['value'] ); ?>" <?php if ( !empty( $args['onsubmit'] ) ): echo esc_attr("data-onsubmit='{$args['onsubmit']}'"); endif; ?>><?php echo esc_html( $label ); ?></button><?php
```

### ⚫ XSS — `includes/functions-general.php:610` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions-general.php
+++ b/includes/functions-general.php
@@ -610 +610 @@
+	// FIX: esc_html( $args['multiple'] )   /* or esc_attr / wp_kses_post depending on context */
 	<select<?php if ( true === $args['multiple'] ) echo ' multiple' ?> name="<?php echo esc_attr($args['name']); ?>" <?php if ( !empty( $class ) ) echo 'class="wpas-select2"'; ?> <?php if ( !empty( $id ) ) echo esc_attr("id='$id'"); ?> <?php if( true === $args['disabled'] ) { echo 'disabled'; } ?>>
```

### ⚫ XSS — `includes/functions-general.php:615` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions-general.php
+++ b/includes/functions-general.php
@@ -615 +615 @@
+	// FIX: esc_html( $args['multiple'] )   /* or esc_attr / wp_kses_post depending on context */
 	<select<?php if ( true === $args['multiple'] ) echo ' multiple' ?> name="<?php echo esc_attr($args['name']); ?>" class="<?php if ( !empty( $class ) ) echo esc_attr( implode( ' ' , $class ) ); ?>" id="<?php if ( !empty( $id ) ) echo esc_attr($id); ?>" <?php if ( ! empty( $data_attributes ) ): echo wp_kses_post($data_attributes); endif ?> <?php if( true === $args['disabled'] ) { echo 'disabled'; } ?>><?php
```

### ⚫ XSS — `includes/functions-general.php:671` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions-general.php
+++ b/includes/functions-general.php
@@ -671 +671 @@
+	// FIX: esc_html( $args )   /* or esc_attr / wp_kses_post depending on context */
 	echo  wp_kses(wpas_dropdown( wp_parse_args( $args, $defaults ), $options ), wpas_dropdown_allowed_html_tags() );
```

### ⚫ XSS — `includes/functions-general.php:740` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions-general.php
+++ b/includes/functions-general.php
@@ -740 +740 @@
+	// FIX: esc_html( $args )   /* or esc_attr / wp_kses_post depending on context */
 	echo  wp_kses( wpas_users_dropdown( $args ), wpas_dropdown_allowed_html_tags());
```

### ⚫ XSS — `includes/gas-framework/lib/class-admin-page.php:464` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/gas-framework/lib/class-admin-page.php
+++ b/includes/gas-framework/lib/class-admin-page.php
@@ -464 +464 @@
+				// FIX: esc_html( $_GET['message'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo wp_kses_post(GASFrameworkAdminNotification::formNotification( __( 'Settings saved.', 'awesome-support' ) ), esc_html( isset($_GET['message']) ? sanitize_text_field( wp_unslash( $_GET['message'] ) ) : '' ) );
```

### ⚫ XSS — `includes/gas-framework/lib/class-admin-page.php:466` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/gas-framework/lib/class-admin-page.php
+++ b/includes/gas-framework/lib/class-admin-page.php
@@ -466 +466 @@
+				// FIX: esc_html( $_GET['message'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo wp_kses_post(GASFrameworkAdminNotification::formNotification( __( 'Settings reset to default.', 'awesome-support' ) ), esc_html( isset($_GET['message']) ? sanitize_text_field( wp_unslash( $_GET['message'] ) ) : '' ) );
```

---

```
======================================
Round Summary

Target:          awesome-support
Version:         6.3.9
Finding:         open_redirect via wp_redirect
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 13
Root Cause:      wp_redirect( wp_sanitize_redirect( add_query_arg( $get, admin_url( $pagenow ) ) 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
