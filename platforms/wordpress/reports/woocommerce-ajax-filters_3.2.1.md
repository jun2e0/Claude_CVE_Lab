# Vulnerability Scan Report — `woocommerce-ajax-filters` v3.2.1

- Generated: 2026-07-30 10:27:41Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `afe8f9e0b0280b77511a80a421bf2a263a5b05772bd0f1881d5f837f64f63349`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 2 |
| 🔵 inconclusive_authgated | 2 |
| 🟣 authz_review | 1 |
| ⚪ needs_review | 9 |
| ⚫ likely_false_positive | 2 |

> Knowledge base has 14 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/widget_functions.php:183` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/widget_functions.php
+++ b/includes/widget_functions.php
@@ -183 +183 @@
+        // FIX: esc_html( $br_product_filter )   /* or esc_attr / wp_kses_post depending on context */
         echo self::color_image_view($br_product_filter, $_POST['type'], true);
```

### 🟡 XSS — `berocket/includes/admin_notices.php:1259` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/berocket/includes/admin_notices.php
+++ b/berocket/includes/admin_notices.php
@@ -1259 +1259 @@
+// FIX: esc_html( $out )   /* or esc_attr / wp_kses_post depending on context */
 echo $out;
```

### 🟡 SSRF — `berocket/includes/updater.php:413` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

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
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/berocket/includes/error_notices.php
+++ b/berocket/includes/error_notices.php
@@ -48 +48 @@
+            // FIX: esc_html( $plugin_id )   /* or esc_attr / wp_kses_post depending on context */
             echo self::get_plugin_error_html($plugin_id);
```

### 🔵 RCE — `includes/wizard.php:604` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches call_user_func, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/wizard.php
+++ b/includes/wizard.php
@@ -604 +604 @@
+                // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $plugins_to_install[$plugin_slug] ) + allowlist
                 call_user_func($plugins_to_install[$plugin_slug]['update_option_func']);
```

### ⚪ XSS — `berocket/includes/admin/import_export.php:226` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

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
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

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
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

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
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/berocket/includes/custom_post.php
+++ b/berocket/includes/custom_post.php
@@ -263 +263 @@
+                            // FIX: esc_html( $post_id )   /* or esc_attr / wp_kses_post depending on context */
                             echo '<option value="'.$post_id.'">(ID: '.$post_id.') '.get_the_title($post_id).'</option>';
```

### ⚪ OPTIONS_WRITE — `berocket/includes/error_notices.php:31` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/berocket/includes/error_notices.php
+++ b/berocket/includes/error_notices.php
@@ -31 +31 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('berocket_plugin_error_'.$plugin_id, $errors, false);
```

### ⚪ XSS — `includes/widget_functions.php:189` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/widget_functions.php
+++ b/includes/widget_functions.php
@@ -189 +189 @@
+        // FIX: esc_html( $br_product_filter )   /* or esc_attr / wp_kses_post depending on context */
         echo self::include_exclude_view($br_product_filter);
```

### ⚪ XSS — `includes/wizard.php:1109` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/wizard.php
+++ b/includes/wizard.php
@@ -1109 +1109 @@
+                        // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
                         echo $this->display_filter_template($filter_slug, $filter_data);
```

### ⚪ XSS — `includes/wizard.php:1136` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/wizard.php
+++ b/includes/wizard.php
@@ -1136 +1136 @@
+                                     // FIX: esc_html( $sidebar['id'] )   /* or esc_attr / wp_kses_post depending on context */
                                      <option value="<?php echo ucwords( $sidebar['id'] ); ?>">
```

### ⚪ XSS — `includes/wizard.php:1137` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/wizard.php
+++ b/includes/wizard.php
@@ -1137 +1137 @@
+                                          // FIX: esc_html( $sidebar['name'] )   /* or esc_attr / wp_kses_post depending on context */
                                           <?php echo ucwords( $sidebar['name'] ); ?>
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/compatibility/product-table.php:6` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wcpt_load_products`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler init() reads/renders post content or meta (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `berocket/includes/admin_notices.php:1246` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/berocket/includes/admin_notices.php
+++ b/berocket/includes/admin_notices.php
@@ -1246 +1246 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post('https://berocket.com/main/subscribe', array(
```

### ⚫ SSRF — `berocket/includes/admin_notices.php:1487` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/berocket/includes/admin_notices.php
+++ b/berocket/includes/admin_notices.php
@@ -1487 +1487 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( 'https://berocket.com/api/data/add_feature_request', array(
```

---

```
======================================
Round Summary

Target:          woocommerce-ajax-filters
Version:         3.2.1
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      15  FalsePositives(x-verified): 2
Root Cause:      echo self::color_image_view($br_product_filter, $_POST['type'], true);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
