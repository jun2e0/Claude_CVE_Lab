# Vulnerability Scan Report — `cf7-styler` v1.8.5

- Generated: 2026-07-27 12:02:58Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `03d9b8bcd0a28e176c65b006ec3999d2649b83c543d071bf4eebf621c04a93cd`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 17 |

## Findings (candidates / confirmed)

### ⚪ XSS — `admin/partials/cf7-customizer-admin-tab-form-customize.php:138` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/partials/cf7-customizer-admin-tab-form-customize.php
+++ b/admin/partials/cf7-customizer-admin-tab-form-customize.php
@@ -138 +138 @@
+// FIX: esc_html( $is_fw )   /* or esc_attr / wp_kses_post depending on context */
 <div id="cf7cstmzr-main-container"<?php echo ! empty( $is_fw ) ? ' class="fw"' : ''; ?>>
```

### ⚪ XSS — `admin/partials/cf7-customizer-admin-tabs.php:31` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/partials/cf7-customizer-admin-tabs.php
+++ b/admin/partials/cf7-customizer-admin-tabs.php
@@ -31 +31 @@
+           // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
            class="nav-tab <?php echo $active_tab === $tab_slug ? 'nav-tab-active' : ''; ?>"
```

## Cross-verified false positives

### ⚫ SSRF — `admin/class-cf7-customizer-admin-ajax.php:513` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-cf7-customizer-admin-ajax.php
+++ b/admin/class-cf7-customizer-admin-ajax.php
@@ -513 +513 @@
+// FIX: wp_http_validate_url( $content ) + host allowlist before the request
 $content = wp_remote_get('http://cf7-customizer.loc/cf7cstmzr-form-customizer/' . $form_id);
```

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

### ⚫ XSS — `freemius/includes/class-freemius.php:25423` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/class-freemius.php
+++ b/freemius/includes/class-freemius.php
@@ -25423 +25423 @@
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

### ⚫ XSS — `admin/partials/cf7-customizer-admin-tab-form-customize.php:150` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/cf7-customizer-admin-tab-form-customize.php
+++ b/admin/partials/cf7-customizer-admin-tab-form-customize.php
@@ -150 +150 @@
+                                // FIX: esc_html( $is_fw )   /* or esc_attr / wp_kses_post depending on context */
                                 <span id="cf7cstmzr_to_fw" class="dashicons dashicons-editor-expand" title="<?php esc_attr_e( 'Full Screen', 'cf7-styler' ); ?>"<?php echo ! empty( $is_fw ) ? ' style="display:none;"' : ''; ?>></span>
```

### ⚫ XSS — `admin/partials/cf7-customizer-admin-tab-form-customize.php:151` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/cf7-customizer-admin-tab-form-customize.php
+++ b/admin/partials/cf7-customizer-admin-tab-form-customize.php
@@ -151 +151 @@
+                                // FIX: esc_html( $is_fw )   /* or esc_attr / wp_kses_post depending on context */
                                 <span id="cf7cstmzr_exit_fw" class="dashicons dashicons-editor-contract" title="<?php esc_attr_e( 'Exit Full Screen', 'cf7-styler' ); ?>" <?php echo empty( $is_fw ) ? ' style="display:none;"' : ''; ?>></span>
```

### ⚫ XSS — `admin/partials/cf7-customizer-admin-tab-form-customize.php:163` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/cf7-customizer-admin-tab-form-customize.php
+++ b/admin/partials/cf7-customizer-admin-tab-form-customize.php
@@ -163 +163 @@
+                                            // FIX: esc_html( $style_scheme_slug )   /* or esc_attr / wp_kses_post depending on context */
                                             <h4 id="cf7cstmzr_selected_style_scheme" class="cf7cstmzr-description-togler-holder" style="margin-top:0;" data-slug="<?php echo esc_attr( $style_scheme_slug ); ?>">
```

### ⚫ XSS — `admin/partials/cf7-customizer-admin-tab-form-customize.php:164` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/cf7-customizer-admin-tab-form-customize.php
+++ b/admin/partials/cf7-customizer-admin-tab-form-customize.php
@@ -164 +164 @@
+                                                // FIX: esc_html( $style_schemes[ $style_scheme_slug ] )   /* or esc_attr / wp_kses_post depending on context */
                                                 <?php echo esc_html( $style_schemes[ $style_scheme_slug ]['title'] ); ?>
```

### ⚫ XSS — `admin/partials/cf7-customizer-admin-tab-form-customize.php:197` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/cf7-customizer-admin-tab-form-customize.php
+++ b/admin/partials/cf7-customizer-admin-tab-form-customize.php
@@ -197 +197 @@
+                                                            // FIX: esc_html( $style_scheme_item_slug )   /* or esc_attr / wp_kses_post depending on context */
                                                             <option value="<?php echo esc_attr( $style_scheme_item_slug ); ?>"<?php echo $style_scheme_item_slug === $style_scheme_slug ? ' selected' : ''; ?> data-forms='<?php echo esc_attr( $style_forms_array_json ); ?>'>
```

### ⚫ XSS — `admin/partials/cf7-customizer-admin-tab-form-customize.php:207` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/cf7-customizer-admin-tab-form-customize.php
+++ b/admin/partials/cf7-customizer-admin-tab-form-customize.php
@@ -207 +207 @@
+                                                        // FIX: esc_html( $style_scheme_slug )   /* or esc_attr / wp_kses_post depending on context */
                                                         <input id="cf7cstmzr-current-slug" type="hidden" value="<?php echo esc_attr( $style_scheme_slug ); ?>">
```

### ⚫ XSS — `admin/partials/cf7-customizer-admin-tab-form-customize.php:208` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/cf7-customizer-admin-tab-form-customize.php
+++ b/admin/partials/cf7-customizer-admin-tab-form-customize.php
@@ -208 +208 @@
+                                                        // FIX: esc_html( $style_schemes[ $style_scheme_slug ] )   /* or esc_attr / wp_kses_post depending on context */
                                                         <input id="cf7cstmzr-current-title" type="hidden" value="<?php echo esc_attr( $style_schemes[ $style_scheme_slug ]['title'] ); ?>">
```

### ⚫ XSS — `admin/partials/cf7-customizer-admin-tab-form-customize.php:245` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/cf7-customizer-admin-tab-form-customize.php
+++ b/admin/partials/cf7-customizer-admin-tab-form-customize.php
@@ -245 +245 @@
+                                                            // FIX: esc_html( $style_scheme_slug )   /* or esc_attr / wp_kses_post depending on context */
                                                             <button id="cf7cstmzr-enable-globally" class="button button-success button-small" type="button" data-scheme="<?php echo esc_attr( $style_scheme_slug ); ?>">
```

### ⚫ XSS — `admin/partials/cf7-customizer-admin-tab-form-customize.php:1301` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/cf7-customizer-admin-tab-form-customize.php
+++ b/admin/partials/cf7-customizer-admin-tab-form-customize.php
@@ -1301 +1301 @@
+                                    // FIX: esc_html( $style_scheme_slug )   /* or esc_attr / wp_kses_post depending on context */
                                     <button id="cf7cstmzr-enable-for-form" class="button button-success"  type="button" data-scheme="<?php echo esc_attr( $style_scheme_slug ); ?>"<?php echo wp_kses_post($display_enabled_button); ?>>
```

### ⚫ XSS — `admin/partials/cf7-customizer-admin-tab-form-customize.php:1342` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/cf7-customizer-admin-tab-form-customize.php
+++ b/admin/partials/cf7-customizer-admin-tab-form-customize.php
@@ -1342 +1342 @@
+                                            // FIX: esc_html( $style_scheme_slug )   /* or esc_attr / wp_kses_post depending on context */
                                             <button id="cf7cstmzr-enable-for-form" class="button button-success" type="button" data-scheme="<?php echo esc_attr( $style_scheme_slug ); ?>"<?php echo wp_kses_post($display_enabled_button); ?>>
```

### ⚫ XSS — `admin/partials/cf7-customizer-admin-tab-form-customize.php:1411` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/cf7-customizer-admin-tab-form-customize.php
+++ b/admin/partials/cf7-customizer-admin-tab-form-customize.php
@@ -1411 +1411 @@
+                                            // FIX: esc_html( $style_scheme_slug )   /* or esc_attr / wp_kses_post depending on context */
                                             <button id="cf7cstmzr-enable-for-form" class="button button-success" type="button" data-scheme="<?php echo esc_attr( $style_scheme_slug ); ?>"<?php echo wp_kses_post($display_enabled_button); ?>>
```

### ⚫ XSS — `admin/partials/cf7-customizer-admin-tab-form-customize.php:1458` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/cf7-customizer-admin-tab-form-customize.php
+++ b/admin/partials/cf7-customizer-admin-tab-form-customize.php
@@ -1458 +1458 @@
+                                        // FIX: esc_html( $cf7_form_id )   /* or esc_attr / wp_kses_post depending on context */
                                         src="<?php echo esc_url_raw( get_site_url() . '/cf7cstmzr-form-customizer/' . $cf7_form_id . '?style_scheme=' . $style_scheme_slug . '&on_load=1' ); ?>">
```

---

```
======================================
Round Summary

Target:          cf7-styler
Version:         1.8.5
Finding:         xss via echo
Status:          needs_review
Candidates:      2  FalsePositives(x-verified): 17
Root Cause:      <div id="cf7cstmzr-main-container"<?php echo ! empty( $is_fw ) ? ' class="fw"' :
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
