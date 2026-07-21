# Vulnerability Scan Report — `wish-wait-list-for-woocommerce` v3.6.3.1

- Generated: 2026-07-17 16:53:24Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `83606d5df146fb3e98bc0ff63256b324cca28757ae4c4ea427ad81333ea457cf`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 4 |
| 🔵 inconclusive_authgated | 1 |
| ⚪ needs_review | 7 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `berocket/includes/admin_notices.php:1246` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/berocket/includes/admin_notices.php
+++ b/berocket/includes/admin_notices.php
@@ -1246 +1246 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post('https://berocket.com/main/subscribe', array(
```

### 🟡 XSS — `berocket/includes/admin_notices.php:1259` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/berocket/includes/admin_notices.php
+++ b/berocket/includes/admin_notices.php
@@ -1259 +1259 @@
+// FIX: esc_html( $out )   /* or esc_attr / wp_kses_post depending on context */
 echo $out;
```

### 🟡 SSRF — `berocket/includes/admin_notices.php:1487` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/berocket/includes/admin_notices.php
+++ b/berocket/includes/admin_notices.php
@@ -1487 +1487 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( 'https://berocket.com/api/data/add_feature_request', array(
```

### 🟡 SSRF — `berocket/includes/updater.php:413` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/berocket/includes/updater.php
+++ b/berocket/includes/updater.php
@@ -413 +413 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( BeRocket_update_path . 'v1/account_updater', array(
```

### 🔵 XSS — `berocket/includes/error_notices.php:48` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/berocket/includes/error_notices.php
+++ b/berocket/includes/error_notices.php
@@ -48 +48 @@
+            // FIX: esc_html( $plugin_id )   /* or esc_attr / wp_kses_post depending on context */
             echo self::get_plugin_error_html($plugin_id);
```

### ⚪ XSS — `berocket/includes/admin/import_export.php:226` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/berocket/includes/admin/import_export.php
+++ b/berocket/includes/admin/import_export.php
@@ -226 +226 @@
+            // FIX: esc_html( $nonce )   /* or esc_attr / wp_kses_post depending on context */
             <input name="nonce" type="hidden" value="<?php echo $nonce; ?>">
```

### ⚪ XSS — `berocket/includes/admin/import_export.php:267` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/berocket/includes/admin/import_export.php
+++ b/berocket/includes/admin/import_export.php
@@ -267 +267 @@
+                // FIX: esc_html( $nonce )   /* or esc_attr / wp_kses_post depending on context */
                 <input name="nonce" type="hidden" value="<?php echo $nonce; ?>">
```

### ⚪ XSS — `berocket/includes/admin_notices.php:1348` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/berocket/includes/admin_notices.php
+++ b/berocket/includes/admin_notices.php
@@ -1348 +1348 @@
+                    // FIX: esc_html( $plugin['id'] )   /* or esc_attr / wp_kses_post depending on context */
                     <div class="notice notice-info berocket-rate-stars berocket-rate-stars-block berocket-rate-stars-<?php echo $plugin['id']; ?>">
```

### ⚪ XSS — `berocket/includes/custom_post.php:263` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/berocket/includes/custom_post.php
+++ b/berocket/includes/custom_post.php
@@ -263 +263 @@
+                            // FIX: esc_html( $post_id )   /* or esc_attr / wp_kses_post depending on context */
                             echo '<option value="'.$post_id.'">(ID: '.$post_id.') '.get_the_title($post_id).'</option>';
```

### ⚪ XSS — `main.php:445` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/main.php
+++ b/main.php
@@ -445 +445 @@
+                // FIX: esc_html( $product_id )   /* or esc_attr / wp_kses_post depending on context */
                 echo '<span class="'.( ( array_key_exists( $product_id, $br_current_wish ) ) ? 'br_ww_button_true ' : '' ).(( $type == 'ww' && ! $product->is_in_stock() && ! $options['wait_list'] ) ? 'br_ww_button_40 ' : '').'br_ww_button br_wish_button br_wish_add button" data-type="wish" href="#add_to_wish_list">'.$this->get_icon_html( ( isset($style_options['icon_wish']) ? $style_options['icon_wish'] : '' ) ).'</span>';
```

### ⚪ XSS — `main.php:452` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/main.php
+++ b/main.php
@@ -452 +452 @@
+                // FIX: esc_html( $product_id )   /* or esc_attr / wp_kses_post depending on context */
                 echo '<span class="'.( ( array_key_exists( $product_id, $br_current_wait ) ) ? 'br_ww_button_true ' : '' ).($type == 'ww' ? 'br_ww_button_40 ' : '').'br_ww_button br_wait_button br_wait_add button" data-type="wait" href="#add_to_wait_list">'.$this->get_icon_html( ( isset($style_options['icon_wait']) ? $style_options['icon_wait'] : '' ) ).'</span>';
```

### ⚪ HEADER_INJECTION — `main.php:528` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/main.php
+++ b/main.php
@@ -528 +528 @@
+                // FIX: strip CR/LF and sanitize before header( $type )
                 setcookie('brww_'.$type, json_encode($current_wish), time()+60*60*24*30, '/');
```

## Cross-verified false positives

### ⚫ XSS — `main.php:441` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/main.php
+++ b/main.php
@@ -441 +441 @@
+        // FIX: esc_html( $product_id )   /* or esc_attr / wp_kses_post depending on context */
         echo '<div class="br_wish_wait_block br_wish_wait_'.esc_attr($product_id).'" data-id="'.esc_attr($product_id).'">';
```

---

```
======================================
Round Summary

Target:          wish-wait-list-for-woocommerce
Version:         3.6.3.1
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      12  FalsePositives(x-verified): 1
Root Cause:      $response = wp_remote_post('https://berocket.com/main/subscribe', array(
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
