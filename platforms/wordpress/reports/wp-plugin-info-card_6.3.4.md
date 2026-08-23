# Vulnerability Scan Report — `wp-plugin-info-card` v6.3.4

- Generated: 2026-08-23 12:35:35Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `398b8d1922b914a4d70aca8aebe0359b8993f05db99f3cb6df2c68344f033fb9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 21 |

## Findings (candidates / confirmed)

### 🟢 XSS — `php/Shortcodes.php:1558` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $atts)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/php/Shortcodes.php
+++ b/php/Shortcodes.php
@@ -1558 +1558 @@
+// FIX: esc_html( $atts )   /* or esc_attr / wp_kses_post depending on context */
 echo self::shortcode_function( $atts );
```

### 🔶 BROKEN_ACCESS_CONTROL — `php/Shortcodes.php:2085` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `arbitrary option NAME`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler shortcode_content is [NO-GUARD | CRITICAL] with guard=wp_ajax_async_wppic_shortcode_content,wp_ajax_nopriv_async_wppic_shortcode_content and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `php/Admin.php:181` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `arbitrary option NAME`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ajax_dashboard_widget_render is [ANY-LOGGED-IN? | CRITICAL] with guard=wppic-dashboard-widget and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `php/Shortcodes.php:1775` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/php/Shortcodes.php
+++ b/php/Shortcodes.php
@@ -1775 +1775 @@
+				// FIX: esc_html( $classes )   /* or esc_attr / wp_kses_post depending on context */
 				<div class="<?php echo esc_attr( implode( ' ', $classes ) ); ?>" id="<?php echo esc_attr( $attributes['unique_id'] ); ?>">
```

### ⚫ XSS — `php/Shortcodes.php:1778` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/php/Shortcodes.php
+++ b/php/Shortcodes.php
@@ -1778 +1778 @@
+							// FIX: esc_html( $asset_data['url'] )   /* or esc_attr / wp_kses_post depending on context */
 							<a href="<?php echo esc_url( $asset_data['url'] ); ?>" target="_blank" rel="noopener noreferrer" class="wp-pic-plugin-screenshots-avatar style-<?php echo esc_attr( $attributes['icon_style'] ); ?> <?php echo esc_attr( $attributes['enable_rounded_icon'] ? 'is-rounded' : '' ); ?>">
```

### ⚫ XSS — `php/Shortcodes.php:1844` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/php/Shortcodes.php
+++ b/php/Shortcodes.php
@@ -1844 +1844 @@
+							// FIX: esc_html( $attributes['plugin_title'] )   /* or esc_attr / wp_kses_post depending on context */
 							<h2><?php echo esc_html( '' === $attributes['plugin_title'] ? $asset_data['name'] : $attributes['plugin_title'] ); ?></h2>
```

### ⚫ XSS — `php/Shortcodes.php:1922` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/php/Shortcodes.php
+++ b/php/Shortcodes.php
@@ -1922 +1922 @@
+									// FIX: esc_html( $asset_data['slug'] )   /* or esc_attr / wp_kses_post depending on context */
 									<ul class="wppic-screenshot-fancyapps f-carousel" data-slug="<?php echo esc_attr( $asset_data['slug'] ); ?>" data-unique-id="<?php echo esc_attr( $attributes['unique_id'] ); ?>" style="display: none;">
```

### ⚫ XSS — `php/Shortcodes.php:2016` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/php/Shortcodes.php
+++ b/php/Shortcodes.php
@@ -2016 +2016 @@
+				// FIX: esc_html( $attributes['col_gap'] )   /* or esc_attr / wp_kses_post depending on context */
 				grid-column-gap: <?php echo esc_attr( $attributes['col_gap'] ); ?>px;
```

### ⚫ XSS — `php/Shortcodes.php:2017` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/php/Shortcodes.php
+++ b/php/Shortcodes.php
@@ -2017 +2017 @@
+				// FIX: esc_html( $attributes['row_gap'] )   /* or esc_attr / wp_kses_post depending on context */
 				grid-row-gap: <?php echo esc_attr( $attributes['row_gap'] ); ?>px;
```

### ⚫ XSS — `php/Shortcodes.php:2027` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/php/Shortcodes.php
+++ b/php/Shortcodes.php
@@ -2027 +2027 @@
+		// FIX: esc_html( $attributes['id'] )   /* or esc_attr / wp_kses_post depending on context */
 		<div id="<?php echo esc_attr( $attributes['id'] ); ?>" class="wp-site-plugin-info-card cols-<?php echo esc_attr( $attributes['cols'] ); ?>">
```

### ⚫ XSS — `php/Shortcodes.php:2516` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/php/Shortcodes.php
+++ b/php/Shortcodes.php
@@ -2516 +2516 @@
+			// FIX: esc_html( $wrapper_classes )   /* or esc_attr / wp_kses_post depending on context */
 			<div class="<?php echo esc_attr( implode( ' ', $wrapper_classes ) ); ?>" id="<?php echo esc_attr( $attributes['uniqueid'] ); ?>" data-nonce="<?php echo esc_attr( $nonce ); ?>" data-username="<?php echo esc_attr( strtolower( $attributes['username'] ) ); ?>" data-repo="<?php echo esc_attr( strtolower( $attributes['repo'] ) ); ?>" data-is-github-card-loading="true">
```

### ⚫ XSS — `php/Shortcodes.php:2801` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/php/Shortcodes.php
+++ b/php/Shortcodes.php
@@ -2801 +2801 @@
+					// FIX: esc_html( $attributes['backgroundcolor'] )   /* or esc_attr / wp_kses_post depending on context */
 					--wppic-github-background-color: <?php echo esc_attr( $attributes['backgroundcolor'] ); ?>;
```

### ⚫ XSS — `php/Shortcodes.php:2802` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/php/Shortcodes.php
+++ b/php/Shortcodes.php
@@ -2802 +2802 @@
+					// FIX: esc_html( $attributes['textcolor'] )   /* or esc_attr / wp_kses_post depending on context */
 					--wppic-github-text-color: <?php echo esc_attr( $attributes['textcolor'] ); ?>;
```

### ⚫ XSS — `php/Shortcodes.php:2803` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/php/Shortcodes.php
+++ b/php/Shortcodes.php
@@ -2803 +2803 @@
+					// FIX: esc_html( $attributes['iconcolor'] )   /* or esc_attr / wp_kses_post depending on context */
 					--wppic-github-icon-color: <?php echo esc_attr( $attributes['iconcolor'] ); ?>;
```

### ⚫ XSS — `php/Shortcodes.php:2804` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/php/Shortcodes.php
+++ b/php/Shortcodes.php
@@ -2804 +2804 @@
+					// FIX: esc_html( $attributes['iconcolorhover'] )   /* or esc_attr / wp_kses_post depending on context */
 					--wppic-github-icon-color-hover: <?php echo esc_attr( $attributes['iconcolorhover'] ); ?>;
```

### ⚫ XSS — `php/Shortcodes.php:2805` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/php/Shortcodes.php
+++ b/php/Shortcodes.php
@@ -2805 +2805 @@
+					// FIX: esc_html( $attributes['bordercolor'] )   /* or esc_attr / wp_kses_post depending on context */
 					--wppic-github-border: <?php echo esc_attr( $attributes['bordercolor'] ); ?>;
```

### ⚫ XSS — `php/Shortcodes.php:2806` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/php/Shortcodes.php
+++ b/php/Shortcodes.php
@@ -2806 +2806 @@
+					// FIX: esc_html( $attributes['languagebgcolor'] )   /* or esc_attr / wp_kses_post depending on context */
 					--wppic-github-language-bg: <?php echo esc_attr( $attributes['languagebgcolor'] ); ?>;
```

### ⚫ XSS — `php/Shortcodes.php:2807` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/php/Shortcodes.php
+++ b/php/Shortcodes.php
@@ -2807 +2807 @@
+					// FIX: esc_html( $attributes['languagetextcolor'] )   /* or esc_attr / wp_kses_post depending on context */
 					--wppic-github-language-color: <?php echo esc_attr( $attributes['languagetextcolor'] ); ?>;
```

### ⚫ XSS — `php/Shortcodes.php:2808` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/php/Shortcodes.php
+++ b/php/Shortcodes.php
@@ -2808 +2808 @@
+					// FIX: esc_html( $attributes['sponsorscolor'] )   /* or esc_attr / wp_kses_post depending on context */
 					--wppic-github-sponsors-color: <?php echo esc_attr( $attributes['sponsorscolor'] ); ?>;
```

### ⚫ XSS — `php/Shortcodes.php:2809` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/php/Shortcodes.php
+++ b/php/Shortcodes.php
@@ -2809 +2809 @@
+					// FIX: esc_html( $attributes['buttonbgcolor'] )   /* or esc_attr / wp_kses_post depending on context */
 					--wppic-github-button-bg: <?php echo esc_attr( $attributes['buttonbgcolor'] ); ?>;
```

### ⚫ XSS — `php/Shortcodes.php:2810` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/php/Shortcodes.php
+++ b/php/Shortcodes.php
@@ -2810 +2810 @@
+					// FIX: esc_html( $attributes['buttonbgcolorhover'] )   /* or esc_attr / wp_kses_post depending on context */
 					--wppic-github-button-bg-hover: <?php echo esc_attr( $attributes['buttonbgcolorhover'] ); ?>;
```

### ⚫ XSS — `php/Shortcodes.php:2811` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/php/Shortcodes.php
+++ b/php/Shortcodes.php
@@ -2811 +2811 @@
+					// FIX: esc_html( $attributes['buttontextcolor'] )   /* or esc_attr / wp_kses_post depending on context */
 					--wppic-github-button-text-color: <?php echo esc_attr( $attributes['buttontextcolor'] ); ?>;
```

### ⚫ XSS — `php/Shortcodes.php:2812` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/php/Shortcodes.php
+++ b/php/Shortcodes.php
@@ -2812 +2812 @@
+					// FIX: esc_html( $attributes['buttontextcolorhover'] )   /* or esc_attr / wp_kses_post depending on context */
 					--wppic-github-button-text-color-hover: <?php echo esc_attr( $attributes['buttontextcolorhover'] ); ?>;
```

### ⚫ XSS — `php/Shortcodes.php:2818` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/php/Shortcodes.php
+++ b/php/Shortcodes.php
@@ -2818 +2818 @@
+		// FIX: esc_html( $wrapper_classes )   /* or esc_attr / wp_kses_post depending on context */
 		<div class="<?php echo esc_attr( implode( ' ', $wrapper_classes ) ); ?>" id="<?php echo esc_attr( $attributes['uniqueid'] ); ?>">
```

---

```
======================================
Round Summary

Target:          wp-plugin-info-card
Version:         6.3.4
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      3  FalsePositives(x-verified): 21
Root Cause:      echo self::shortcode_function( $atts );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
