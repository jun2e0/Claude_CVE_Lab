# Vulnerability Scan Report — `wc-product-table-lite` v5.6.7

- Generated: 2026-09-06 04:10:56Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a06c73d1a3cc6b1e024c5df09ba3edce7c643efeabb0e1ee1ddb514f4569dccf`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟡 likely_true_positive_semgrep | 7 |
| 🔶 axis_review | 9 |
| 🟣 authz_review | 3 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 2 |
| 🟣 authz_review | 3 |
| ⚫ likely_false_positive | 10 |

> Knowledge base has 25 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 XSS — `editor/editor.php:51` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/editor/editor.php
+++ b/editor/editor.php
@@ -51 +51 @@
+            // FIX: esc_html( $_GET['post_id'] )   /* or esc_attr / wp_kses_post depending on context */
             data-wcpt-url="<?php echo wp_nonce_url(admin_url('admin.php?action=wcpt_duplicate_post_as_draft&post=' . $_GET['post_id']), WCPT_PLUGIN_PATH, 'duplicate_nonce'); ?>"
```

### 🟠 XSS — `editor/editor.php:65` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/editor/editor.php
+++ b/editor/editor.php
@@ -65 +65 @@
+            // FIX: esc_html( $_GET['post_id'] )   /* or esc_attr / wp_kses_post depending on context */
             data-wcpt-url="<?php echo wp_nonce_url(admin_url('post.php?post=' . $_GET['post_id'] . '&action=trash&_wp_http_referer=' . urlencode(admin_url('edit.php?post_type=wc_product_table'))), 'trash-post_' . $_GET['post_id']); ?>"
```

### 🟡 XSS — `class-wc-shortcode-product-table.php:519` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/class-wc-shortcode-product-table.php
+++ b/class-wc-shortcode-product-table.php
@@ -519 +519 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo apply_filters(
```

### 🟡 XSS — `class-wc-shortcode-product-table.php:555` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/class-wc-shortcode-product-table.php
+++ b/class-wc-shortcode-product-table.php
@@ -555 +555 @@
+// FIX: esc_html( $row_markup )   /* or esc_attr / wp_kses_post depending on context */
 echo $row_markup;
```

### 🟡 SSRF — `deactivation-feedback/deactivation-feedback.php:262` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/deactivation-feedback/deactivation-feedback.php
+++ b/deactivation-feedback/deactivation-feedback.php
@@ -262 +262 @@
+// FIX: wp_http_validate_url( $input ) + host allowlist before the request
 wp_remote_post(
```

### 🟡 XSS — `main.php:3133` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/main.php
+++ b/main.php
@@ -3133 +3133 @@
+// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 echo do_shortcode('[product_table id="' . $id . '" ' . $sc_attrs . ' ]');
```

### 🟡 XSS — `templates/attribute.php:508` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/templates/attribute.php
+++ b/templates/attribute.php
@@ -508 +508 @@
+// FIX: esc_html( $html_class )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div class="wcpt-attributes ' . $html_class . '" data-wcpt-taxonomy="' . $taxonomy . '" data-wcpt-term-count="' . ($terms ? count($terms) : '0') . '">' . $property_label_html . $output . '</div>';
```

### 🟡 XSS — `templates/tags.php:187` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/templates/tags.php
+++ b/templates/tags.php
@@ -187 +187 @@
+// FIX: esc_html( $property_label_html )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo $property_label_html . $output; ?>
```

### 🟡 XSS — `templates/taxonomy.php:189` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/templates/taxonomy.php
+++ b/templates/taxonomy.php
@@ -189 +189 @@
+// FIX: esc_html( $html_class )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div class="wcpt-taxonomy ' . $html_class . '" data-wcpt-taxonomy="' . $taxonomy . '">'
```

### 🟢 LFI — `main.php:5548` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $taxonomy/$terms)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/main.php
+++ b/main.php
@@ -5548 +5548 @@
+// FIX: use an allowlist; validate_file($term_ids) and restrict to a known base dir
 'include' => $term_ids,
```

### 🔵 OPTIONS_WRITE — `preview-form/preview-form.php:35` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/preview-form/preview-form.php
+++ b/preview-form/preview-form.php
@@ -35 +35 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option('wcpt_preview_template', sanitize_text_field($_POST['wcpt_preview_template']));
```

### 🔵 OPTIONS_WRITE — `preview-form/preview-form.php:40` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/preview-form/preview-form.php
+++ b/preview-form/preview-form.php
@@ -40 +40 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option('wcpt_preview_template_max_width', sanitize_text_field($_POST['wcpt_preview_template_max_width']));
```

### 🟣 BROKEN_ACCESS_CONTROL — `main.php:3103` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wcpt_ajax`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler wcpt_ajax() dispatches request data to a runtime-resolved callable/shortcode (effect is bounded by what else the site registers, not by this body) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `main.php:93` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wcpt_dismiss_name_change_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax wcpt_dismiss_name_change_notice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `main.php:1364` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wcpt_save_global_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wcpt_save_global_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `preview-form/preview-form.php:205` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=wcpt_preview_template)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/audio.php:8` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/custom_field.php:56` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/custom_field.php:303` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/no-results.php:85` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/rating.php:69` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `main.php:3133` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=AJAX-NOPRIV, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `main.php:4259` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=AJAX-NOPRIV, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/category_filter.php:279` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `main.php:1192` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/main.php
+++ b/main.php
@@ -1192 +1192 @@
+    // FIX: wp_safe_redirect( wp_validate_redirect( $_GET['wcpt_preset'], home_url() ) )
     wp_redirect(admin_url('edit.php?post_type=wc_product_table&page=wcpt-edit&wcpt_preset=' . $_GET['wcpt_preset'] . '&post_id=' . $post_id));
```

### ⚫ XSS — `templates/category_filter.php:279` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/templates/category_filter.php
+++ b/templates/category_filter.php
@@ -279 +279 @@
+				// FIX: esc_html( $_GET[$input_field_name] )   /* or esc_attr / wp_kses_post depending on context */
 				<?php echo count($_GET[$input_field_name]); ?>
```

### ⚫ XSS — `editor/editor.php:40` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/editor/editor.php
+++ b/editor/editor.php
@@ -40 +40 @@
+        // FIX: esc_html( $_GET['post_id'] )   /* or esc_attr / wp_kses_post depending on context */
         value="<?php echo (isset($_GET['post_id']) ? get_the_title((int) $_GET['post_id']) : ''); ?>">
```

### ⚫ XSS — `main.php:3497` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/main.php
+++ b/main.php
@@ -3497 +3497 @@
+        // FIX: esc_html( $title )   /* or esc_attr / wp_kses_post depending on context */
         echo esc_html($title);
```

### ⚫ XSS — `presets/presets.php:386` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/presets/presets.php
+++ b/presets/presets.php
@@ -386 +386 @@
+  // FIX: esc_html( $post_id )   /* or esc_attr / wp_kses_post depending on context */
   <div class="wcpt-preset-applied-message" data-post-id="<?php echo esc_attr((string) $post_id); ?>">
```

### ⚫ XSS — `presets/presets.php:393` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/presets/presets.php
+++ b/presets/presets.php
@@ -393 +393 @@
+          // FIX: esc_html( $post_id )   /* or esc_attr / wp_kses_post depending on context */
           href="<?php echo esc_url(get_permalink($post_id)); ?>" target="_blank">this private
```

### ⚫ XSS — `templates/price_filter.php:432` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/price_filter.php
+++ b/templates/price_filter.php
@@ -432 +432 @@
+					// FIX: esc_html( $selected_min )   /* or esc_attr / wp_kses_post depending on context */
 					value="<?php echo esc_attr($selected_min); ?>"
```

### ⚫ XSS — `templates/price_filter.php:440` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/price_filter.php
+++ b/templates/price_filter.php
@@ -440 +440 @@
+					// FIX: esc_html( $selected_max )   /* or esc_attr / wp_kses_post depending on context */
 					value="<?php echo esc_attr($selected_max); ?>"
```

### ⚫ XSS — `templates/price_filter.php:452` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/price_filter.php
+++ b/templates/price_filter.php
@@ -452 +452 @@
+						// FIX: esc_html( $selected_min )   /* or esc_attr / wp_kses_post depending on context */
 						value="<?php echo esc_attr($selected_min . ',' . $selected_max); ?>"
```

### ⚫ XSS — `templates/price_filter.php:453` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/price_filter.php
+++ b/templates/price_filter.php
@@ -453 +453 @@
+						// FIX: esc_html( $selected_min )   /* or esc_attr / wp_kses_post depending on context */
 						data-wcpt-initial-value="<?php echo esc_attr($selected_min . ',' . $selected_max); ?>" />
```

---

```
======================================
Round Summary

Target:          wc-product-table-lite
Version:         5.6.7
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      24  FalsePositives(x-verified): 10
Root Cause:      data-wcpt-url="<?php echo wp_nonce_url(admin_url('admin.php?action=wcpt_duplicat
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
