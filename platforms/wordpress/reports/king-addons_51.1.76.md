# Vulnerability Scan Report — `king-addons` v51.1.76

- Generated: 2026-07-27 09:53:41Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `923c07254ccb07ed81981121cc3174b002f528cf0c9895565e7d923b42da1aaf`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟡 likely_true_positive_semgrep | 7 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 10 |
| 🟣 authz_review | 7 |
| ⚪ needs_review | 19 |
| ⚫ likely_false_positive | 82 |

## Findings (candidates / confirmed)

### 🟠 OPEN_REDIRECT — `includes/extensions/Smart_Links/Smart_Links.php:172` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/includes/extensions/Smart_Links/Smart_Links.php
+++ b/includes/extensions/Smart_Links/Smart_Links.php
@@ -172 +172 @@
+        // FIX: wp_safe_redirect( wp_validate_redirect( $destination, home_url() ) )
         wp_redirect($destination, (int) $redirect_type);
```

### 🟠 XSS — `includes/helpers/Grid/Filter_Posts_Ajax.php:754` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_Posts_Ajax.php
+++ b/includes/helpers/Grid/Filter_Posts_Ajax.php
@@ -754 +754 @@
+// FIX: esc_html( $selector )   /* or esc_attr / wp_kses_post depending on context */
 echo '<style>' . $selector . '{' . $custom_style . '}</style>';
```

### 🟡 SSRF — `includes/Admin.php:1340` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Admin.php
+++ b/includes/Admin.php
@@ -1340 +1340 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

### 🟡 SSRF — `includes/Admin.php:1675` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Admin.php
+++ b/includes/Admin.php
@@ -1675 +1675 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

### 🟡 SSRF — `includes/Admin.php:2131` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Admin.php
+++ b/includes/Admin.php
@@ -2131 +2131 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

### 🟡 SSRF — `includes/Admin.php:2360` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Admin.php
+++ b/includes/Admin.php
@@ -2360 +2360 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

### 🟡 LFI — `includes/extensions/Fomo_Notifications/Fomo_Notifications.php:480` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/extensions/Fomo_Notifications/Fomo_Notifications.php
+++ b/includes/extensions/Fomo_Notifications/Fomo_Notifications.php
@@ -480 +480 @@
+// FIX: use an allowlist; validate_file($template_path) and restrict to a known base dir
 include $template_path;
```

### 🟡 SSRF — `includes/widgets/MailChimp/MailChimp_Ajax.php:63` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/widgets/MailChimp/MailChimp_Ajax.php
+++ b/includes/widgets/MailChimp/MailChimp_Ajax.php
@@ -63 +63 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post($api_url, $api_args);
```

### 🟡 XSS — `includes/widgets/Woo_Products_Grid/Woo_Products_Grid.php:888` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/widgets/Woo_Products_Grid/Woo_Products_Grid.php
+++ b/includes/widgets/Woo_Products_Grid/Woo_Products_Grid.php
@@ -888 +888 @@
+// FIX: esc_html( $instance )   /* or esc_attr / wp_kses_post depending on context */
 echo $instance->render_product_card($product, [
```

### 🟢 PATH_TRAVERSAL — `includes/extensions/Image_Optimizer/Image_Optimizer_Ajax.php:308` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/includes/extensions/Image_Optimizer/Image_Optimizer_Ajax.php
+++ b/includes/extensions/Image_Optimizer/Image_Optimizer_Ajax.php
@@ -308 +308 @@
+// FIX: sanitize_file_name( basename( $bytes_written ) ) + base-dir containment check
 $bytes_written = file_put_contents($optimized_path, $decoded);
```

### 🟢 XSS — `includes/widgets/Quick_View_Product/ajax-handler.php:103` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/widgets/Quick_View_Product/ajax-handler.php
+++ b/includes/widgets/Quick_View_Product/ajax-handler.php
@@ -103 +103 @@
+// FIX: esc_html( $pro_sticky_cta )   /* or esc_attr / wp_kses_post depending on context */
 <div class="king-addons-qv <?php echo $pro_sticky_cta ? 'king-addons-qv--sticky' : ''; ?>">
```

### 🔵 LFI — `includes/extensions/Cookie_Consent/Cookie_Consent.php:222` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/extensions/Cookie_Consent/Cookie_Consent.php
+++ b/includes/extensions/Cookie_Consent/Cookie_Consent.php
@@ -222 +222 @@
+        // FIX: use an allowlist; validate_file($raw) and restrict to a known base dir
         $raw = file_get_contents($_FILES['king_addons_cookie_import']['tmp_name']);
```

### 🔵 LFI — `includes/extensions/Data_Table_Builder/Data_Table_Builder.php:398` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches fopen, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/extensions/Data_Table_Builder/Data_Table_Builder.php
+++ b/includes/extensions/Data_Table_Builder/Data_Table_Builder.php
@@ -398 +398 @@
+        // FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
         $handle = fopen($file['tmp_name'], 'r');
```

### 🔵 LFI — `includes/extensions/Maintenance_Mode/Maintenance_Mode.php:1483` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/extensions/Maintenance_Mode/Maintenance_Mode.php
+++ b/includes/extensions/Maintenance_Mode/Maintenance_Mode.php
@@ -1483 +1483 @@
+        // FIX: use an allowlist; validate_file($contents) and restrict to a known base dir
         $contents = file_get_contents($file['tmp_name']);
```

### 🔵 LFI — `includes/extensions/Site_Preloader/Site_Preloader.php:341` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/extensions/Site_Preloader/Site_Preloader.php
+++ b/includes/extensions/Site_Preloader/Site_Preloader.php
@@ -341 +341 @@
+        // FIX: use an allowlist; validate_file($file_content) and restrict to a known base dir
         $file_content = file_get_contents($_FILES['import_file']['tmp_name']); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
```

### 🔵 LFI — `includes/extensions/Smart_Links/Smart_Links.php:488` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches fopen, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/extensions/Smart_Links/Smart_Links.php
+++ b/includes/extensions/Smart_Links/Smart_Links.php
@@ -488 +488 @@
+        // FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
         $handle = fopen($file['tmp_name'], 'r');
```

### 🔵 XSS — `includes/extensions/Theme_Builder/Theme_Builder.php:424` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/extensions/Theme_Builder/Theme_Builder.php
+++ b/includes/extensions/Theme_Builder/Theme_Builder.php
@@ -424 +424 @@
+                                // FIX: esc_html( $enabled )   /* or esc_attr / wp_kses_post depending on context */
                                 <div class="ka-tb-template-status <?php echo $enabled ? 'is-enabled' : 'is-disabled'; ?>">
```

### 🔵 XSS — `includes/helpers/Dynamic_Posts_Grid_Ajax.php:92` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Dynamic_Posts_Grid_Ajax.php
+++ b/includes/helpers/Dynamic_Posts_Grid_Ajax.php
@@ -92 +92 @@
+        // FIX: esc_html( $post_types_raw )   /* or esc_attr / wp_kses_post depending on context */
         error_log('DEBUG: post_types_raw type: ' . gettype($post_types_raw) . ', value: ' . print_r($post_types_raw, true));
```

### 🔵 XSS — `includes/helpers/Dynamic_Posts_Grid_Ajax.php:170` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Dynamic_Posts_Grid_Ajax.php
+++ b/includes/helpers/Dynamic_Posts_Grid_Ajax.php
@@ -170 +170 @@
+        // FIX: esc_html( $post_types_raw )   /* or esc_attr / wp_kses_post depending on context */
         error_log('DEBUG: post_types_raw type: ' . gettype($post_types_raw) . ', value: ' . print_r($post_types_raw, true));
```

### 🔵 SSRF — `includes/widgets/Form_Builder/helpers/Send_Webhook.php:74` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 3 engines agree input reaches wp_remote, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/widgets/Form_Builder/helpers/Send_Webhook.php
+++ b/includes/widgets/Form_Builder/helpers/Send_Webhook.php
@@ -74 +74 @@
+        // FIX: wp_http_validate_url( $response ) + host allowlist before the request
         $response = wp_remote_post(trim(get_option('king_addons_webhook_url_' . $_POST['king_addons_form_id'])), $args);
```

### 🔵 FILE_UPLOAD — `includes/widgets/Form_Builder/helpers/Upload_Email_File.php:95` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=yes. 2 engines agree input reaches move_uploaded_file, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/widgets/Form_Builder/helpers/Upload_Email_File.php
+++ b/includes/widgets/Form_Builder/helpers/Upload_Email_File.php
@@ -95 +95 @@
+                // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
                 if (move_uploaded_file($file['tmp_name'], $upload_path . '/' . $filename)) {
```

### ⚪ LFI — `includes/extensions/Fomo_Notifications/Fomo_Notifications.php:652` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/extensions/Fomo_Notifications/Fomo_Notifications.php
+++ b/includes/extensions/Fomo_Notifications/Fomo_Notifications.php
@@ -652 +652 @@
+        // FIX: use an allowlist; validate_file($show_on) and restrict to a known base dir
         if ($show_on === 'include' && !empty($display['include_pages'])) {
```

### ⚪ XSS — `includes/extensions/Pricing_Table_Builder/Pricing_Table_Builder.php:879` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/extensions/Pricing_Table_Builder/Pricing_Table_Builder.php
+++ b/includes/extensions/Pricing_Table_Builder/Pricing_Table_Builder.php
@@ -879 +879 @@
+                    // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
                     <?php echo $this->render_plan_card($plan, $config, $default_period); ?>
```

### ⚪ LFI — `includes/extensions/Woo_Builder/Woo_Builder.php:1561` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/extensions/Woo_Builder/Woo_Builder.php
+++ b/includes/extensions/Woo_Builder/Woo_Builder.php
@@ -1561 +1561 @@
+                    // FIX: use an allowlist; validate_file($values) and restrict to a known base dir
                     'include' => array_map('intval', $values),
```

### ⚪ LFI — `includes/extensions/Woo_Builder/Woo_Builder.php:1574` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/extensions/Woo_Builder/Woo_Builder.php
+++ b/includes/extensions/Woo_Builder/Woo_Builder.php
@@ -1574 +1574 @@
+                    // FIX: use an allowlist; validate_file($values) and restrict to a known base dir
                     'include' => array_map('intval', $values),
```

### ⚪ XSS — `includes/helpers/Grid/Filter_Posts_Ajax.php:538` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_Posts_Ajax.php
+++ b/includes/helpers/Grid/Filter_Posts_Ajax.php
@@ -538 +538 @@
+            // FIX: esc_html( $author_id )   /* or esc_attr / wp_kses_post depending on context */
             echo get_avatar($author_id, $settings['element_avatar_size'] ?? 32);
```

### ⚪ XSS — `includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php:711` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
+++ b/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
@@ -711 +711 @@
+        // FIX: esc_html( $post_likes )   /* or esc_attr / wp_kses_post depending on context */
         echo $post_likes->get_button($post_id, $settings);
```

### ⚪ XSS — `includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php:744` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
+++ b/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
@@ -744 +744 @@
+            // FIX: esc_html( $settings['element_sharing_trigger_icon'] )   /* or esc_attr / wp_kses_post depending on context */
             echo Core::getIcon($settings['element_sharing_trigger_icon'], '');
```

### ⚪ XSS — `includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php:1507` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
+++ b/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
@@ -1507 +1507 @@
+                    // FIX: esc_html( $settings['pagination_on_icon'] )   /* or esc_attr / wp_kses_post depending on context */
                     echo Core::getIcon($settings['pagination_on_icon'], 'left');
```

### ⚪ XSS — `includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php:1512` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
+++ b/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
@@ -1512 +1512 @@
+                    // FIX: esc_html( $settings['pagination_on_icon'] )   /* or esc_attr / wp_kses_post depending on context */
                     echo Core::getIcon($settings['pagination_on_icon'], 'left');
```

### ⚪ XSS — `includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php:1520` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
+++ b/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
@@ -1520 +1520 @@
+                    // FIX: esc_html( $settings['pagination_on_icon'] )   /* or esc_attr / wp_kses_post depending on context */
                     echo Core::getIcon($settings['pagination_on_icon'], 'right');
```

### ⚪ XSS — `includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php:1525` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
+++ b/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
@@ -1525 +1525 @@
+                    // FIX: esc_html( $settings['pagination_on_icon'] )   /* or esc_attr / wp_kses_post depending on context */
                     echo Core::getIcon($settings['pagination_on_icon'], 'right');
```

### ⚪ XSS — `includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php:1542` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
+++ b/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
@@ -1542 +1542 @@
+                                // FIX: esc_html( $settings['pagination_fl_icon'] )   /* or esc_attr / wp_kses_post depending on context */
                                 echo Core::getIcon($settings['pagination_fl_icon'], 'left');
```

### ⚪ XSS — `includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php:1546` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
+++ b/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
@@ -1546 +1546 @@
+                                // FIX: esc_html( $settings['pagination_fl_icon'] )   /* or esc_attr / wp_kses_post depending on context */
                                 echo Core::getIcon($settings['pagination_fl_icon'], 'left');
```

### ⚪ XSS — `includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php:1555` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
+++ b/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
@@ -1555 +1555 @@
+                                // FIX: esc_html( $settings['pagination_pn_icon'] )   /* or esc_attr / wp_kses_post depending on context */
                                 echo Core::getIcon($settings['pagination_pn_icon'], 'left');
```

### ⚪ XSS — `includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php:1559` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
+++ b/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
@@ -1559 +1559 @@
+                                // FIX: esc_html( $settings['pagination_pn_icon'] )   /* or esc_attr / wp_kses_post depending on context */
                                 echo Core::getIcon($settings['pagination_pn_icon'], 'left');
```

### ⚪ XSS — `includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php:1584` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
+++ b/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
@@ -1584 +1584 @@
+                                // FIX: esc_html( $settings['pagination_pn_icon'] )   /* or esc_attr / wp_kses_post depending on context */
                                 echo Core::getIcon($settings['pagination_pn_icon'], 'right');
```

### ⚪ XSS — `includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php:1589` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
+++ b/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
@@ -1589 +1589 @@
+                                // FIX: esc_html( $settings['pagination_pn_icon'] )   /* or esc_attr / wp_kses_post depending on context */
                                 echo Core::getIcon($settings['pagination_pn_icon'], 'right');
```

### ⚪ XSS — `includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php:1599` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
+++ b/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
@@ -1599 +1599 @@
+                                // FIX: esc_html( $settings['pagination_fl_icon'] )   /* or esc_attr / wp_kses_post depending on context */
                                 echo Core::getIcon($settings['pagination_fl_icon'], 'right');
```

### ⚪ XSS — `includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php:1604` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
+++ b/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
@@ -1604 +1604 @@
+                                // FIX: esc_html( $settings['pagination_fl_icon'] )   /* or esc_attr / wp_kses_post depending on context */
                                 echo Core::getIcon($settings['pagination_fl_icon'], 'right');
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/widgets/Form_Builder/helpers/Update_Action_Meta.php:14` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:king_addons_update_form_action_meta`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax king_addons_update_form_action_meta() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php:35` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:king_addons_get_woocommerce_filtered_count`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler king_addons_get_woocommerce_filtered_count() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['king_addons_grid_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/helpers/Grid/Post_Likes_Ajax.php:12` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:king_addons_likes_init`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax likes_init() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/features/Protected_Content/Protected_Content.php:67` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:king_addons_verify_password`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler ajax_verify_password() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['king_addons_protected_content'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/extensions/Docs_KB/Docs_KB.php:77` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:king_docs_reaction`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. unauth-ajax handler ajax_save_reaction() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['king_docs_reaction'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/extensions/Docs_KB/Docs_KB.php:76` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:king_docs_reaction`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Authenticated ajax ajax_save_reaction() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/extensions/Fomo_Notifications/Fomo_Notifications.php:134` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:kng_fomo_track_event`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_track_event() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1058` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1058 +1058 @@
+// FIX: esc_html( $_tab )   /* or esc_attr / wp_kses_post depending on context */
 echo "<div id='{$_tab}-title' class='{$_with_banner}'><div class='vignette'></div><h2>{$api->name}</h2></div>";
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1101` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1101 +1101 @@
+// FIX: esc_html( $plan )   /* or esc_attr / wp_kses_post depending on context */
 } ?>" data-plan-id="<?php echo $plan->id ?>">
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1154` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1154 +1154 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 return '<?php printf( fs_text_x_inline( 'Billed %s', 'e.g. billed monthly', 'billed-x', $api->slug ), fs_text_x_inline( 'Monthly', 'as every month', 'monthly', $api->slug ) ) ?>';
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1158` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1158 +1158 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 return '<?php printf( fs_text_x_inline( 'Billed %s', 'e.g. billed monthly', 'billed-x', $api->slug ), fs_text_x_inline( 'Once', 'as once a year', 'once', $api->slug ) ) ?>';
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1208` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1208 +1208 @@
+// FIX: esc_html( $plan )   /* or esc_attr / wp_kses_post depending on context */
 var $plan = $('.plugin-information-pricing .fs-plan[data-plan-id=<?php echo $plan->id ?>]');
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1239` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1239 +1239 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 html = '<li><label><?php echo fs_esc_attr_x_inline( 'Price', 'noun', 'price', $api->slug ) ?>: ' + _formatPrice(pricing[0], billingCycle, false) + '</label></li>';
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1285` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1285 +1285 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 class="fs-annual-discount"><?php printf(
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1291` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1291 +1291 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo $this->get_actions_dropdown( $api, $plan ) ?>
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1300` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1300 +1300 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 <i class="dashicons dashicons-yes"></i><?php printf( esc_html( fs_text_inline( 'After your free %s, pay as little as %s', 'after-x-pay-as-little-y', $api->slug ) ), $trial_period, '<var class="fs-price">' . $this->get_price_tag( $plan, $plan->pricing[0] ) . '</var>' ) ?>
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1316` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1316 +1316 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 :</strong> <?php echo $api->version; ?></li>
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1323` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1323 +1323 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 :</strong> <?php echo links_add_target( $api->author, '_blank' ); ?>
```

### ⚫ FILE_UPLOAD — `includes/Admin.php:2178` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-file-upload`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Admin.php
+++ b/includes/Admin.php
@@ -2178 +2178 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $attach_id = media_handle_sideload($file, 0, $prompt);
```

### ⚫ DESERIALIZE — `includes/admin/layouts/woo-builder-page.php:274` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/layouts/woo-builder-page.php
+++ b/includes/admin/layouts/woo-builder-page.php
@@ -274 +274 @@
+// FIX: json_decode($new_post_id) OR unserialize($new_post_id, ['allowed_classes' => false])
 add_post_meta($new_post_id, $key, maybe_unserialize($value));
```

### ⚫ SSRF — `includes/extensions/Template_Catalog_Button/Template_Catalog_Button.php:334` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/extensions/Template_Catalog_Button/Template_Catalog_Button.php
+++ b/includes/extensions/Template_Catalog_Button/Template_Catalog_Button.php
@@ -334 +334 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post($api_url, [
```

### ⚫ SSRF — `includes/extensions/Template_Catalog_Button/Template_Catalog_Button.php:908` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/extensions/Template_Catalog_Button/Template_Catalog_Button.php
+++ b/includes/extensions/Template_Catalog_Button/Template_Catalog_Button.php
@@ -908 +908 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post($api_url, [
```

### ⚫ SSRF — `includes/extensions/Templates/Templates.php:1303` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/extensions/Templates/Templates.php
+++ b/includes/extensions/Templates/Templates.php
@@ -1303 +1303 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post($api_url, [
```

### ⚫ SSRF — `includes/widgets/Form_Builder/helpers/Subscribe_Mailchimp.php:90` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/widgets/Form_Builder/helpers/Subscribe_Mailchimp.php
+++ b/includes/widgets/Form_Builder/helpers/Subscribe_Mailchimp.php
@@ -90 +90 @@
+// FIX: wp_http_validate_url( $request ) + host allowlist before the request
 $request = wp_remote_post($api_url, $api_args);
```

### ⚫ XSS — `freemius/includes/class-freemius.php:25413` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/class-freemius.php
+++ b/freemius/includes/class-freemius.php
@@ -25413 +25413 @@
+            // FIX: esc_html( $tabs_html )   /* or esc_attr / wp_kses_post depending on context */
             echo substr( trim( $tabs_html ), 0, - 6 );
```

### ⚫ XSS — `freemius/templates/contact.php:83` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/freemius/templates/contact.php
+++ b/freemius/templates/contact.php
@@ -83 +83 @@
+					// FIX: esc_html( $query_params )   /* or esc_attr / wp_kses_post depending on context */
 					src = base_url + '/contact/?<?php echo http_build_query($query_params) ?>#' + encodeURIComponent(document.location.href),
```

### ⚫ XSS — `includes/extensions/Pricing_Table_Builder/Pricing_Table_Builder.php:849` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/extensions/Pricing_Table_Builder/Pricing_Table_Builder.php
+++ b/includes/extensions/Pricing_Table_Builder/Pricing_Table_Builder.php
@@ -849 +849 @@
+        // FIX: esc_html( $config['style'] )   /* or esc_attr / wp_kses_post depending on context */
         <div class="kng-pt-wrapper kng-pt-preset-<?php echo esc_attr($config['style']['preset_id'] ?? 'default'); ?> <?php echo esc_attr($config['style']['overrides']['custom_css_class'] ?? ''); ?>"
```

### ⚫ XSS — `includes/extensions/Theme_Builder/Theme_Builder.php:184` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/extensions/Theme_Builder/Theme_Builder.php
+++ b/includes/extensions/Theme_Builder/Theme_Builder.php
@@ -184 +184 @@
+        // FIX: esc_html( $enabled )   /* or esc_attr / wp_kses_post depending on context */
         echo '<p><strong>' . esc_html__('Status', 'king-addons') . ':</strong> ' . ($enabled ? esc_html__('Enabled', 'king-addons') : esc_html__('Disabled', 'king-addons')) . '</p>';
```

### ⚫ XSS — `includes/extensions/Theme_Builder/Theme_Builder.php:425` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/extensions/Theme_Builder/Theme_Builder.php
+++ b/includes/extensions/Theme_Builder/Theme_Builder.php
@@ -425 +425 @@
+                                    // FIX: esc_html( $enabled )   /* or esc_attr / wp_kses_post depending on context */
                                     <?php echo $enabled ? esc_html__('Enabled', 'king-addons') : esc_html__('Disabled', 'king-addons'); ?>
```

### ⚫ XSS — `includes/extensions/Theme_Builder/Theme_Builder.php:452` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/extensions/Theme_Builder/Theme_Builder.php
+++ b/includes/extensions/Theme_Builder/Theme_Builder.php
@@ -452 +452 @@
+                                    // FIX: esc_html( $template_id )   /* or esc_attr / wp_kses_post depending on context */
                                     <button type="button" class="ka-tb-btn ka-tb-btn-secondary ka-tb-quick-edit" data-template-id="<?php echo esc_attr((string) $template_id); ?>" data-priority="<?php echo esc_attr((string) $priority); ?>" data-enabled="<?php echo $enabled ? '1' : '0'; ?>"><?php esc_html_e('Quick Edit', 'king-addons'); ?></button>
```

### ⚫ XSS — `includes/extensions/Theme_Builder/Theme_Builder.php:463` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/extensions/Theme_Builder/Theme_Builder.php
+++ b/includes/extensions/Theme_Builder/Theme_Builder.php
@@ -463 +463 @@
+                                                // FIX: esc_html( $enabled )   /* or esc_attr / wp_kses_post depending on context */
                                                 <?php echo $enabled ? esc_html__('Disable', 'king-addons') : esc_html__('Enable', 'king-addons'); ?>
```

### ⚫ XSS — `includes/helpers/Grid/Filter_Posts_Ajax.php:385` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_Posts_Ajax.php
+++ b/includes/helpers/Grid/Filter_Posts_Ajax.php
@@ -385 +385 @@
+            // FIX: esc_html( $settings['overlay_image'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<img src="' . esc_url($settings['overlay_image']['url']) . '" alt="' . esc_attr($settings['overlay_image']['alt']) . '">';
```

### ⚫ XSS — `includes/helpers/Grid/Filter_Posts_Ajax.php:413` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_Posts_Ajax.php
+++ b/includes/helpers/Grid/Filter_Posts_Ajax.php
@@ -413 +413 @@
+        // FIX: esc_html( $settings['element_title_tag'] )   /* or esc_attr / wp_kses_post depending on context */
         echo '<' . esc_attr($settings['element_title_tag']) . ' class="' . esc_attr($class) . '">'
```

### ⚫ XSS — `includes/helpers/Grid/Filter_Posts_Ajax.php:418` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_Posts_Ajax.php
+++ b/includes/helpers/Grid/Filter_Posts_Ajax.php
@@ -418 +418 @@
+            // FIX: esc_html( $settings['element_word_count'] )   /* or esc_attr / wp_kses_post depending on context */
             echo esc_html(wp_trim_words(get_the_title(), $settings['element_word_count'] ?? 10));
```

### ⚫ XSS — `includes/helpers/Grid/Filter_Posts_Ajax.php:423` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_Posts_Ajax.php
+++ b/includes/helpers/Grid/Filter_Posts_Ajax.php
@@ -423 +423 @@
+        // FIX: esc_html( $settings['element_title_tag'] )   /* or esc_attr / wp_kses_post depending on context */
         echo '</a></div></' . esc_attr($settings['element_title_tag']) . '>';
```

### ⚫ XSS — `includes/helpers/Grid/Filter_Posts_Ajax.php:452` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_Posts_Ajax.php
+++ b/includes/helpers/Grid/Filter_Posts_Ajax.php
@@ -452 +452 @@
+            // FIX: esc_html( $excerpt )   /* or esc_attr / wp_kses_post depending on context */
             echo esc_html(wp_trim_words($excerpt, $settings['element_word_count'] ?? 20));
```

### ⚫ XSS — `includes/helpers/Grid/Filter_Posts_Ajax.php:476` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_Posts_Ajax.php
+++ b/includes/helpers/Grid/Filter_Posts_Ajax.php
@@ -476 +476 @@
+        // FIX: esc_html( $settings['show_last_update_date'] )   /* or esc_attr / wp_kses_post depending on context */
         echo esc_html(!empty($settings['show_last_update_date']) && $settings['show_last_update_date'] === 'yes'
```

### ⚫ XSS — `includes/helpers/Grid/Filter_Posts_Ajax.php:614` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_Posts_Ajax.php
+++ b/includes/helpers/Grid/Filter_Posts_Ajax.php
@@ -614 +614 @@
+        // FIX: esc_html( $settings['element_read_more_text'] )   /* or esc_attr / wp_kses_post depending on context */
         echo '<span>' . esc_html($settings['element_read_more_text'] ?? 'Read More') . '</span>';
```

### ⚫ XSS — `includes/helpers/Grid/Filter_Posts_Ajax.php:670` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_Posts_Ajax.php
+++ b/includes/helpers/Grid/Filter_Posts_Ajax.php
@@ -670 +670 @@
+        // FIX: esc_html( $settings['element_extra_icon'] )   /* or esc_attr / wp_kses_post depending on context */
         echo '<i class="' . esc_attr($settings['element_extra_icon']['value'] ?? '') . '"></i>';
```

### ⚫ XSS — `includes/helpers/Grid/Filter_Posts_Ajax.php:694` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_Posts_Ajax.php
+++ b/includes/helpers/Grid/Filter_Posts_Ajax.php
@@ -694 +694 @@
+        // FIX: esc_html( $class )   /* or esc_attr / wp_kses_post depending on context */
         echo '<div class="' . esc_attr($class . ' ' . $settings['element_separator_style']) . '">'
```

### ⚫ XSS — `includes/helpers/Grid/Filter_Posts_Ajax.php:763` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_Posts_Ajax.php
+++ b/includes/helpers/Grid/Filter_Posts_Ajax.php
@@ -763 +763 @@
+            // FIX: esc_html( $pointer_item_class )   /* or esc_attr / wp_kses_post depending on context */
             echo '<a class="' . $pointer_item_class . ' king-addons-tax-id-' . esc_attr($term->term_id) . '" '
```

### ⚫ XSS — `includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php:537` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
+++ b/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
@@ -537 +537 @@
+            // FIX: esc_html( $src )   /* or esc_attr / wp_kses_post depending on context */
             echo '<div class="king-addons-grid-image-wrap" data-src="' . esc_url($src) . '" data-img-on-hover="' . esc_attr($settings['secondary_img_on_hover']) . '" data-src-secondary="' . esc_url($src2) . '">';
```

### ⚫ XSS — `includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php:538` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
+++ b/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
@@ -538 +538 @@
+            // FIX: esc_html( $src )   /* or esc_attr / wp_kses_post depending on context */
             echo '<img src="' . esc_url($src) . '" alt="' . esc_attr($alt) . '" class="king-addons-animation-timing-' . esc_attr($settings['image_effects_animation_timing']) . '">';
```

### ⚫ XSS — `includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php:540` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
+++ b/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
@@ -540 +540 @@
+                // FIX: esc_html( $src2 )   /* or esc_attr / wp_kses_post depending on context */
                 echo '<img src="' . esc_url($src2) . '" alt="' . esc_attr($alt) . '" class="king-addons-hidden-img king-addons-animation-timing-' . esc_attr($settings['image_effects_animation_timing']) . '">';
```

### ⚫ XSS — `includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php:548` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
+++ b/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
@@ -548 +548 @@
+        // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
         echo '<div class="king-addons-grid-media-hover-bg ' . esc_attr($this->get_animation_class($settings, 'overlay')) . '" data-url="' . esc_url(get_the_permalink()) . '">';
```

### ⚫ XSS — `includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php:551` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
+++ b/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
@@ -551 +551 @@
+            // FIX: esc_html( $settings['overlay_image'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<img src="' . esc_url($settings['overlay_image']['url']) . '" alt="' . esc_attr($alt) . '">';
```

### ⚫ XSS — `includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php:574` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
+++ b/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
@@ -574 +574 @@
+            // FIX: esc_html( $settings['element_word_count'] )   /* or esc_attr / wp_kses_post depending on context */
             echo esc_html(wp_trim_words(get_the_title(), $settings['element_word_count']));
```

### ⚫ XSS — `includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php:576` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
+++ b/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
@@ -576 +576 @@
+            // FIX: esc_html( $settings['element_letter_count'] )   /* or esc_attr / wp_kses_post depending on context */
             echo esc_html(mb_substr(html_entity_decode(get_the_title()), 0, $settings['element_letter_count'])) . '...';
```

### ⚫ XSS — `includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php:592` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
+++ b/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
@@ -592 +592 @@
+            // FIX: esc_html( $excerpt )   /* or esc_attr / wp_kses_post depending on context */
             echo '<p>' . esc_html(wp_trim_words($excerpt, $settings['element_word_count'])) . '</p>';
```

### ⚫ XSS — `includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php:594` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
+++ b/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
@@ -594 +594 @@
+            // FIX: esc_html( $excerpt )   /* or esc_attr / wp_kses_post depending on context */
             echo '<p>' . esc_html(mb_substr($excerpt, 0, $settings['element_letter_count'])) . '...</p>';
```

### ⚫ XSS — `includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php:620` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
+++ b/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
@@ -620 +620 @@
+            // FIX: esc_html( $settings['element_extra_text'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<span class="king-addons-grid-extra-text-left">' . esc_html($settings['element_extra_text']) . '</span>';
```

### ⚫ XSS — `includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php:634` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
+++ b/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
@@ -634 +634 @@
+                // FIX: esc_html( $settings['element_tax_sep'] )   /* or esc_attr / wp_kses_post depending on context */
                 echo '<span class="tax-sep">' . esc_html($settings['element_tax_sep']) . '</span>';
```

### ⚫ XSS — `includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php:647` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
+++ b/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
@@ -647 +647 @@
+            // FIX: esc_html( $settings['element_extra_text'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<span class="king-addons-grid-extra-text-right">' . esc_html($settings['element_extra_text']) . '</span>';
```

### ⚫ XSS — `includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php:672` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
+++ b/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
@@ -672 +672 @@
+            // FIX: esc_html( $settings['element_extra_text'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<span class="king-addons-grid-extra-text-left">' . esc_html($settings['element_extra_text']) . '</span>';
```

### ⚫ XSS — `includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php:685` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
+++ b/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
@@ -685 +685 @@
+                // FIX: esc_html( $settings['element_tax_sep'] )   /* or esc_attr / wp_kses_post depending on context */
                 echo '<span class="tax-sep">' . esc_html($settings['element_tax_sep']) . '</span>';
```

### ⚫ XSS — `includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php:697` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
+++ b/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
@@ -697 +697 @@
+            // FIX: esc_html( $settings['element_extra_text'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<span class="king-addons-grid-extra-text-right">' . esc_html($settings['element_extra_text']) . '</span>';
```

### ⚫ XSS — `includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php:709` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
+++ b/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
@@ -709 +709 @@
+            // FIX: esc_html( $settings['element_extra_text'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<span class="king-addons-grid-extra-text-left">' . esc_html($settings['element_extra_text']) . '</span>';
```

### ⚫ XSS — `includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php:713` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
+++ b/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
@@ -713 +713 @@
+            // FIX: esc_html( $settings['element_extra_text'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<span class="king-addons-grid-extra-text-right">' . esc_html($settings['element_extra_text']) . '</span>';
```

### ⚫ XSS — `includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php:733` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
+++ b/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
@@ -733 +733 @@
+            // FIX: esc_html( $settings['element_extra_text'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<span class="king-addons-grid-extra-text-left">' . esc_html($settings['element_extra_text']) . '</span>';
```

### ⚫ XSS — `includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php:756` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
+++ b/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
@@ -756 +756 @@
+            // FIX: esc_html( $settings['element_extra_text'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<span class="king-addons-grid-extra-text-right">' . esc_html($settings['element_extra_text']) . '</span>';
```

### ⚫ XSS — `includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php:804` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
+++ b/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
@@ -804 +804 @@
+            // FIX: esc_html( $settings['element_extra_text'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<span class="king-addons-grid-extra-text-left">' . esc_html($settings['element_extra_text']) . '</span>';
```

### ⚫ XSS — `includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php:806` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
+++ b/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
@@ -806 +806 @@
+        // FIX: esc_html( $settings['element_extra_icon'] )   /* or esc_attr / wp_kses_post depending on context */
         echo '<i class="' . esc_attr($settings['element_extra_icon']['value']) . '"></i>';
```

### ⚫ XSS — `includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php:808` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
+++ b/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
@@ -808 +808 @@
+            // FIX: esc_html( $settings['element_extra_text'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<span class="king-addons-grid-extra-text-right">' . esc_html($settings['element_extra_text']) . '</span>';
```

### ⚫ XSS — `includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php:820` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
+++ b/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
@@ -820 +820 @@
+        // FIX: esc_html( $class )   /* or esc_attr / wp_kses_post depending on context */
         echo '<div class="' . esc_attr($class . ' ' . $settings['element_separator_style']) . '">';
```

### ⚫ XSS — `includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php:895` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
+++ b/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
@@ -895 +895 @@
+                // FIX: esc_html( $settings['element_sale_starts_text'] )   /* or esc_attr / wp_kses_post depending on context */
                 echo '<span class="king-addons-grid-extra-text-left">' . esc_html($settings['element_sale_starts_text']) . '</span> ';
```

### ⚫ XSS — `includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php:905` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
+++ b/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
@@ -905 +905 @@
+                // FIX: esc_html( $settings['element_sale_dates_sep'] )   /* or esc_attr / wp_kses_post depending on context */
                 echo esc_html($settings['element_sale_dates_sep']);
```

### ⚫ XSS — `includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php:911` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
+++ b/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
@@ -911 +911 @@
+                // FIX: esc_html( $settings['element_sale_ends_text'] )   /* or esc_attr / wp_kses_post depending on context */
                 echo '<span class="king-addons-grid-extra-text-left">' . esc_html($settings['element_sale_ends_text']) . '</span> ';
```

### ⚫ XSS — `includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php:1255` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
+++ b/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
@@ -1255 +1255 @@
+        // FIX: esc_html( $class )   /* or esc_attr / wp_kses_post depending on context */
         echo '<div class="' . esc_attr($class . ' ' . $settings['element_custom_field_style']) . '">';
```

### ⚫ XSS — `includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php:1266` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
+++ b/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
@@ -1266 +1266 @@
+            // FIX: esc_html( $settings['element_extra_text'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<span class="king-addons-grid-extra-text-left">' . esc_html($settings['element_extra_text']) . '</span>';
```

### ⚫ XSS — `includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php:1298` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
+++ b/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
@@ -1298 +1298 @@
+            // FIX: esc_html( $settings['element_extra_text'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<span class="king-addons-grid-extra-text-right">' . esc_html($settings['element_extra_text']) . '</span>';
```

### ⚫ XSS — `includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php:1501` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
+++ b/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
@@ -1501 +1501 @@
+        // FIX: esc_html( $settings['pagination_type'] )   /* or esc_attr / wp_kses_post depending on context */
         echo '<div class="king-addons-grid-pagination elementor-clearfix king-addons-grid-pagination-' . esc_attr($settings['pagination_type']) . '">';
```

### ⚫ XSS — `includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php:1508` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
+++ b/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
@@ -1508 +1508 @@
+                    // FIX: esc_html( $settings['pagination_older_text'] )   /* or esc_attr / wp_kses_post depending on context */
                     echo esc_html($settings['pagination_older_text']);
```

### ⚫ XSS — `includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php:1513` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
+++ b/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
@@ -1513 +1513 @@
+                    // FIX: esc_html( $settings['pagination_older_text'] )   /* or esc_attr / wp_kses_post depending on context */
                     echo esc_html($settings['pagination_older_text']);
```

### ⚫ XSS — `includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php:1519` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
+++ b/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
@@ -1519 +1519 @@
+                    // FIX: esc_html( $settings['pagination_newer_text'] )   /* or esc_attr / wp_kses_post depending on context */
                     echo esc_html($settings['pagination_newer_text']);
```

### ⚫ XSS — `includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php:1524` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
+++ b/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
@@ -1524 +1524 @@
+                    // FIX: esc_html( $settings['pagination_newer_text'] )   /* or esc_attr / wp_kses_post depending on context */
                     echo esc_html($settings['pagination_newer_text']);
```

### ⚫ XSS — `includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php:1543` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
+++ b/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
@@ -1543 +1543 @@
+                                // FIX: esc_html( $settings['pagination_first_text'] )   /* or esc_attr / wp_kses_post depending on context */
                                 echo '<span>' . esc_html($settings['pagination_first_text']) . '</span></a>';
```

### ⚫ XSS — `includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php:1547` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
+++ b/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
@@ -1547 +1547 @@
+                                // FIX: esc_html( $settings['pagination_first_text'] )   /* or esc_attr / wp_kses_post depending on context */
                                 echo '<span>' . esc_html($settings['pagination_first_text']) . '</span></span>';
```

### ⚫ XSS — `includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php:1556` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
+++ b/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
@@ -1556 +1556 @@
+                                // FIX: esc_html( $settings['pagination_prev_text'] )   /* or esc_attr / wp_kses_post depending on context */
                                 echo '<span>' . esc_html($settings['pagination_prev_text']) . '</span></a>';
```

### ⚫ XSS — `includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php:1560` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
+++ b/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
@@ -1560 +1560 @@
+                                // FIX: esc_html( $settings['pagination_prev_text'] )   /* or esc_attr / wp_kses_post depending on context */
                                 echo '<span>' . esc_html($settings['pagination_prev_text']) . '</span></span>';
```

### ⚫ XSS — `includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php:1583` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
+++ b/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
@@ -1583 +1583 @@
+                                // FIX: esc_html( $settings['pagination_next_text'] )   /* or esc_attr / wp_kses_post depending on context */
                                 echo '<span>' . esc_html($settings['pagination_next_text']) . '</span>';
```

### ⚫ XSS — `includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php:1588` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
+++ b/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
@@ -1588 +1588 @@
+                                // FIX: esc_html( $settings['pagination_next_text'] )   /* or esc_attr / wp_kses_post depending on context */
                                 echo '<span>' . esc_html($settings['pagination_next_text']) . '</span>';
```

### ⚫ XSS — `includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php:1598` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
+++ b/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
@@ -1598 +1598 @@
+                                // FIX: esc_html( $settings['pagination_last_text'] )   /* or esc_attr / wp_kses_post depending on context */
                                 echo '<span>' . esc_html($settings['pagination_last_text']) . '</span>';
```

### ⚫ XSS — `includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php:1603` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
+++ b/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
@@ -1603 +1603 @@
+                                // FIX: esc_html( $settings['pagination_last_text'] )   /* or esc_attr / wp_kses_post depending on context */
                                 echo '<span>' . esc_html($settings['pagination_last_text']) . '</span>';
```

### ⚫ XSS — `includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php:1616` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
+++ b/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
@@ -1616 +1616 @@
+                // FIX: esc_html( $settings['pagination_load_more_text'] )   /* or esc_attr / wp_kses_post depending on context */
                 echo esc_html($settings['pagination_load_more_text']);
```

### ⚫ XSS — `includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php:1660` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
+++ b/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
@@ -1660 +1660 @@
+                // FIX: esc_html( $settings['pagination_finish_text'] )   /* or esc_attr / wp_kses_post depending on context */
                 echo '<p class="king-addons-pagination-finish">' . esc_html($settings['pagination_finish_text']) . '</p>';
```

### ⚫ XSS — `includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php:1734` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
+++ b/includes/helpers/Grid/Filter_WooCommerce_Products_Ajax.php
@@ -1734 +1734 @@
+                    // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
                     echo '<div class="king-addons-grid-media-wrap' . esc_attr($this->get_image_effect_class($settings)) . '" data-overlay-link="' . esc_attr($overlay_link) . '">';
```

### ⚫ XSS — `includes/widgets/Search/Search_Ajax.php:125` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/widgets/Search/Search_Ajax.php
+++ b/includes/widgets/Search/Search_Ajax.php
@@ -125 +125 @@
+                                    // FIX: esc_html( $_POST['king_addons_number_of_words'] )   /* or esc_attr / wp_kses_post depending on context */
                                     <?php echo wp_trim_words(wp_kses_post(get_the_content()), sanitize_text_field($_POST['king_addons_number_of_words'])); ?>
```

### ⚫ XSS — `includes/widgets/Search/Search_Ajax.php:132` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/widgets/Search/Search_Ajax.php
+++ b/includes/widgets/Search/Search_Ajax.php
@@ -132 +132 @@
+                                // FIX: esc_html( $_POST['king_addons_view_result_text'] )   /* or esc_attr / wp_kses_post depending on context */
                                 <?php echo esc_html(sanitize_text_field($_POST['king_addons_view_result_text'] ?? '')); ?>
```

### ⚫ XSS — `includes/widgets/Search/Search_Ajax.php:144` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/widgets/Search/Search_Ajax.php
+++ b/includes/widgets/Search/Search_Ajax.php
@@ -144 +144 @@
+                // FIX: esc_html( $_POST['king_addons_no_results'] )   /* or esc_attr / wp_kses_post depending on context */
                 echo '<p class="king-addons-no-results">' . esc_html(sanitize_text_field($_POST['king_addons_no_results'] ?? '')) . '</p>';
```

---

```
======================================
Round Summary

Target:          king-addons
Version:         51.1.76
Finding:         open_redirect via wp_redirect
Status:          likely_true_positive
Candidates:      47  FalsePositives(x-verified): 82
Root Cause:      wp_redirect($destination, (int) $redirect_type);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
