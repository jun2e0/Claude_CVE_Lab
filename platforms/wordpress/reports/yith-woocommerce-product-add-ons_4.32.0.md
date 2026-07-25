# Vulnerability Scan Report — `yith-woocommerce-product-add-ons` v4.32.0

- Generated: 2026-07-25 06:32:26Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `25c026a1d8272117b32f710271b85d518ba6480ec7231c20a62ae48611b42c26`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 3 |
| 🟢 likely_true_positive_dataflow | 3 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 12 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 11 |

## Findings (candidates / confirmed)

### 🟠 FILE_UPLOAD — `includes/class-yith-wapo-front.php:268` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/includes/class-yith-wapo-front.php
+++ b/includes/class-yith-wapo-front.php
@@ -268 +268 @@
+			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 			$movefile         = wp_handle_upload( $uploadedfile, $upload_overrides );
```

### 🟡 XSS — `plugin-fw/includes/builders/gutenberg/class-yith-gutenberg.php:390` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/plugin-fw/includes/builders/gutenberg/class-yith-gutenberg.php
+++ b/plugin-fw/includes/builders/gutenberg/class-yith-gutenberg.php
@@ -390 +390 @@
+// FIX: esc_html( $parsed_block )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo render_block( $parsed_block );  // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?>
```

### 🟡 LFI — `plugin-fw/templates/sysinfo/system-information-panel.php:68` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/plugin-fw/templates/sysinfo/system-information-panel.php
+++ b/plugin-fw/templates/sysinfo/system-information-panel.php
@@ -68 +68 @@
+// FIX: use an allowlist; validate_file($sections) and restrict to a known base dir
 $sections = require_once $template_path;
```

### 🟡 LFI — `plugin-fw/templates/sysinfo/system-information-panel.php:101` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/plugin-fw/templates/sysinfo/system-information-panel.php
+++ b/plugin-fw/templates/sysinfo/system-information-panel.php
@@ -101 +101 @@
+// FIX: use an allowlist; validate_file($template_path) and restrict to a known base dir
 require_once $template_path;
```

### 🟢 DESERIALIZE — `includes/class-yith-wapo-wpml.php:95` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $description/$html_heading_text/$html_text/$options/$title)]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/includes/class-yith-wapo-wpml.php
+++ b/includes/class-yith-wapo-wpml.php
@@ -95 +95 @@
+// FIX: json_decode($options) OR unserialize($options, ['allowed_classes' => false])
 $options = maybe_unserialize( $options );
```

### 🟢 RCE — `plugin-fw/includes/class-yit-metabox.php:449` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/plugin-fw/includes/class-yit-metabox.php
+++ b/plugin-fw/includes/class-yit-metabox.php
@@ -449 +449 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $elements_value[ $key ] ) + allowlist
 $elements_value[ $key ][ $element['id'] ] = call_user_func( $element['yith-sanitize-callback'], $elements_value[ $key ][ $element['id'] ] );
```

### 🟢 RCE — `plugin-fw/includes/class-yit-metabox.php:460` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/plugin-fw/includes/class-yit-metabox.php
+++ b/plugin-fw/includes/class-yit-metabox.php
@@ -460 +460 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $value ) + allowlist
 $value = call_user_func( $field['yith-sanitize-callback'], $value );
```

### 🔵 XSS — `plugin-fw/includes/builders/gutenberg/class-yith-gutenberg.php:300` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/plugin-fw/includes/builders/gutenberg/class-yith-gutenberg.php
+++ b/plugin-fw/includes/builders/gutenberg/class-yith-gutenberg.php
@@ -300 +300 @@
+				// FIX: esc_html( $shortcode )   /* or esc_attr / wp_kses_post depending on context */
 				echo do_shortcode( apply_filters( 'yith_plugin_fw_gutenberg_shortcode', $shortcode, $current_action ) );
```

### ⚪ XSS — `views/block-editor/block-rules.php:70` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/block-editor/block-rules.php
+++ b/views/block-editor/block-rules.php
@@ -70 +70 @@
+	// FIX: esc_html( $show_show_in_products )   /* or esc_attr / wp_kses_post depending on context */
 	<div class="field-wrap yith-wapo-block-rule-show-in-products" style="<?php echo $show_show_in_products ? '' : 'display: none;'; ?>">
```

### ⚪ XSS — `views/block-editor/block-rules.php:109` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/block-editor/block-rules.php
+++ b/views/block-editor/block-rules.php
@@ -109 +109 @@
+	// FIX: esc_html( $show_show_in_products )   /* or esc_attr / wp_kses_post depending on context */
 	<div class="field-wrap yith-wapo-block-rule-show-in-products" style="<?php echo $show_show_in_products ? '' : 'display: none;'; ?>">
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-yith-wapo-admin.php:110` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:enable_disable_block`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler enable_disable_block() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wapo_action'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-yith-wapo-admin.php:112` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:enable_disable_addon`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler enable_disable_addon() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wapo_action'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-yith-wapo-admin.php:116` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:sortable_blocks`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler sortable_blocks() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['addons-nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-yith-wapo-admin.php:118` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:sortable_addons`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler sortable_addons() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['addons-nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-yith-wapo-admin.php:109` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:enable_disable_block`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax enable_disable_block() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-yith-wapo-admin.php:111` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:enable_disable_addon`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax enable_disable_addon() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-yith-wapo-admin.php:115` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sortable_blocks`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax sortable_blocks() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-yith-wapo-admin.php:117` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sortable_addons`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax sortable_addons() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-yith-wapo-front.php:72` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:yith_wapo_upload_file`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler ajax_upload_file() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-yith-wapo-front.php:71` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:yith_wapo_upload_file`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ajax_upload_file() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `plugin-fw/includes/class-yit-metabox.php:86` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:yith_plugin_fw_save_toggle_element_metabox`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_toggle_element() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `plugin-fw/includes/class-yith-bh-onboarding.php:37` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:yith_bh_onboarding`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_options() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `plugin-fw/includes/class-yit-ajax.php:137` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/plugin-fw/includes/class-yit-ajax.php
+++ b/plugin-fw/includes/class-yit-ajax.php
@@ -137 +137 @@
+			// FIX: use an allowlist; validate_file($request_include) and restrict to a known base dir
 			$request_include = isset( $_REQUEST['include'] ) && ! is_array( $_REQUEST['include'] ) ? explode( ',', sanitize_text_field( wp_unslash( $_REQUEST['include'] ) ) ) : array();
```

### ⚫ XSS — `views/addon-editor/addon-editor.php:367` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/addon-editor/addon-editor.php
+++ b/views/addon-editor/addon-editor.php
@@ -367 +367 @@
+                    // FIX: esc_html( $block )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="hidden" name="block_name" value="<?php echo ! empty( $block->get_name() ) ? $block->get_name() : ( esc_html( stripslashes( $_REQUEST['block_name'] ) ) ?? '' ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended ?>">
```

### ⚫ XSS — `views/addon-editor/addon-editor.php:368` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/addon-editor/addon-editor.php
+++ b/views/addon-editor/addon-editor.php
@@ -368 +368 @@
+                    // FIX: esc_html( $block )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="hidden" name="block_priority" value="<?php echo ! empty( $block->get_priority() ) ? $block->get_priority() : ( esc_attr( $_REQUEST['block_priority'] ) ?? '' ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended ?>">
```

### ⚫ XSS — `views/addon-editor/addon-editor.php:369` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/addon-editor/addon-editor.php
+++ b/views/addon-editor/addon-editor.php
@@ -369 +369 @@
+                    // FIX: esc_html( $block )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="hidden" name="block_rule_show_in" value="<?php echo ! empty( $block->get_rule( 'show_in', '' ) ) ? $block->get_rule( 'show_in' ) : ( esc_attr( $_REQUEST['block_rule_show_in'] ) ?? '' ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended ?>">
```

### ⚫ XSS — `views/addon-editor/addon-editor.php:370` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/addon-editor/addon-editor.php
+++ b/views/addon-editor/addon-editor.php
@@ -370 +370 @@
+                    // FIX: esc_html( $block )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="hidden" name="block_rule_show_in_products" value="<?php echo ! empty( $block->get_rule( 'show_in_products', '' ) ) ? esc_attr( wp_json_encode( $block->get_rule( 'show_in_products' ) ) ) : ( isset( $_REQUEST['block_rule_show_in_products'] ) ? esc_attr( wp_json_encode( $_REQUEST['block_rule_show_in_products'] ) ) : '' ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended ?>">
```

### ⚫ XSS — `views/addon-editor/addon-editor.php:371` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/addon-editor/addon-editor.php
+++ b/views/addon-editor/addon-editor.php
@@ -371 +371 @@
+                    // FIX: esc_html( $block )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="hidden" name="block_rule_show_in_categories" value="<?php echo ! empty( $block->get_rule( 'show_in_categories', '' ) ) ? esc_attr( wp_json_encode( $block->get_rule( 'show_in_categories' ) ) ) : ( isset( $_REQUEST['block_rule_show_in_categories'] ) ? esc_attr( wp_json_encode( $_REQUEST['block_rule_show_in_categories'] ) ) : '' ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended ?>">
```

### ⚫ XSS — `views/addon-editor/addon-editor.php:372` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/addon-editor/addon-editor.php
+++ b/views/addon-editor/addon-editor.php
@@ -372 +372 @@
+                    // FIX: esc_html( $block )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="hidden" name="block_rule_exclude_products" value="<?php echo ! empty( $block->get_rule( 'exclude_products', '' ) ) ? esc_attr( wp_json_encode( $block->get_rule( 'exclude_products' ) ) ) : ( isset( $_REQUEST['block_rule_exclude_products'] ) ? esc_attr( wp_json_encode( $_REQUEST['block_rule_exclude_products'] ) ) : '' ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended ?>">
```

### ⚫ XSS — `views/addon-editor/addon-editor.php:373` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/addon-editor/addon-editor.php
+++ b/views/addon-editor/addon-editor.php
@@ -373 +373 @@
+                    // FIX: esc_html( $block )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="hidden" name="block_rule_exclude_products_products" value="<?php echo ! empty( $block->get_rule( 'exclude_products_products', '' ) ) ? esc_attr( wp_json_encode( $block->get_rule( 'exclude_products_products' ) ) ) : ( isset( $_REQUEST['block_rule_exclude_products_products'] ) ? esc_attr( wp_json_encode( $_REQUEST['block_rule_exclude_products_products'] ) ) : '' ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended ?>">
```

### ⚫ XSS — `views/addon-editor/addon-editor.php:374` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/addon-editor/addon-editor.php
+++ b/views/addon-editor/addon-editor.php
@@ -374 +374 @@
+                    // FIX: esc_html( $block )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="hidden" name="block_rule_exclude_products_categories" value="<?php echo ! empty( $block->get_rule( 'exclude_products_categories', '' ) ) ? esc_attr( wp_json_encode( $block->get_rule( 'exclude_products_categories' ) ) ) : ( isset( $_REQUEST['block_rule_exclude_products_categories'] ) ? esc_attr( wp_json_encode( $_REQUEST['block_rule_exclude_products_categories'] ) ) : '' ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended ?>">
```

### ⚫ XSS — `views/addon-editor/addon-editor.php:375` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/addon-editor/addon-editor.php
+++ b/views/addon-editor/addon-editor.php
@@ -375 +375 @@
+                    // FIX: esc_html( $block )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="hidden" name="block_rule_show_to" value="<?php echo ! empty( $block->get_rule( 'show_to', '' ) ) ? esc_attr( wp_json_encode( $block->get_rule( 'show_to' ) ) ) : ( isset( $_REQUEST['block_rule_show_to'] ) && ! empty( $_REQUEST['block_rule_show_to'] ) ? esc_attr( wp_json_encode( $_REQUEST['block_rule_show_to'] ) ) : 'all' ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended ?>">
```

### ⚫ XSS — `views/addon-editor/addon-editor.php:376` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/addon-editor/addon-editor.php
+++ b/views/addon-editor/addon-editor.php
@@ -376 +376 @@
+                    // FIX: esc_html( $block )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="hidden" name="block_rule_show_to_user_roles" value="<?php echo ! empty( $block->get_rule( 'show_to_user_roles', '' ) ) ? esc_attr( wp_json_encode( $block->get_rule( 'show_to_user_roles' ) ) ) : ( isset( $_REQUEST['block_rule_show_to_user_roles'] ) ? esc_attr( wp_json_encode( $_REQUEST['block_rule_show_to_user_roles'] ) ) : '' ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended ?>">
```

---

```
======================================
Round Summary

Target:          yith-woocommerce-product-add-ons
Version:         4.32.0
Finding:         file_upload via wp_handle_upload
Status:          likely_true_positive
Candidates:      22  FalsePositives(x-verified): 11
Root Cause:      $movefile         = wp_handle_upload( $uploadedfile, $upload_overrides );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
