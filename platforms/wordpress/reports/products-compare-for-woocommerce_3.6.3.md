# Vulnerability Scan Report — `products-compare-for-woocommerce` v3.6.3

- Generated: 2026-07-17 11:38:50Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0d9d93f6c46acd46528313d6461b1ebf4fc02de5b087251823f23db77b0ad1f2`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 4 |
| 🟡 likely_true_positive_semgrep | 4 |
| 🔵 inconclusive_authgated | 1 |
| ⚪ needs_review | 4 |

## Findings (candidates / confirmed)

### 🟠 XSS — `main.php:471` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/main.php
+++ b/main.php
@@ -471 +471 @@
+        // FIX: esc_html( $br_compare_uri )   /* or esc_attr / wp_kses_post depending on context */
         var br_compare_uri = "<?php echo $br_compare_uri; ?>";
```

### 🟠 XSS — `main.php:485` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/main.php
+++ b/main.php
@@ -485 +485 @@
+        // FIX: esc_html( $br_compare_uri )   /* or esc_attr / wp_kses_post depending on context */
         <div class="addthis_sharing_toolbox" data-url="<?php echo $br_compare_uri; ?>"></div>
```

### 🟠 XSS — `main.php:509` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/main.php
+++ b/main.php
@@ -509 +509 @@
+                // FIX: esc_html( $br_compare_uri )   /* or esc_attr / wp_kses_post depending on context */
                 var br_compare_uri = "<?php echo $br_compare_uri; ?>";
```

### 🟠 XSS — `main.php:523` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/main.php
+++ b/main.php
@@ -523 +523 @@
+                // FIX: esc_html( $br_compare_uri )   /* or esc_attr / wp_kses_post depending on context */
                 <div class="addthis_sharing_toolbox" data-url="<?php echo $br_compare_uri; ?>"></div>
```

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

---

```
======================================
Round Summary

Target:          products-compare-for-woocommerce
Version:         3.6.3
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      13  FalsePositives(x-verified): 0
Root Cause:      var br_compare_uri = "<?php echo $br_compare_uri; ?>";
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
