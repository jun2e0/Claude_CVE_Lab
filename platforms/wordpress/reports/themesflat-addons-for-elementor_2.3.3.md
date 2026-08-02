# Vulnerability Scan Report — `themesflat-addons-for-elementor` v2.3.3

- Generated: 2026-08-02 09:01:55Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `945cd23a9ce52f711ed382ce5e23d34e5d242c2e6234581c60e291384b6e72dc`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 4 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `tf-function.php:544` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/tf-function.php
+++ b/tf-function.php
@@ -544 +544 @@
+// FIX: esc_html( $settings['product_sale'] )   /* or esc_attr / wp_kses_post depending on context */
 echo get_sale_price($settings['product_sale'] ,$settings['sale_style'], $settings['enter_sale_text'], $settings['prefix_sale_percent']);
```

### 🟡 XSS — `tf-function.php:548` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/tf-function.php
+++ b/tf-function.php
@@ -548 +548 @@
+// FIX: esc_html( $settings['badge'] )   /* or esc_attr / wp_kses_post depending on context */
 echo get_flash_sale($settings['badge']);
```

### 🟡 XSS — `tf-function.php:558` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/tf-function.php
+++ b/tf-function.php
@@ -558 +558 @@
+// FIX: esc_html( $get_post_thumbnail )   /* or esc_attr / wp_kses_post depending on context */
 <img src="<?php echo \Elementor\Group_Control_Image_Size::get_attachment_image_src( $get_post_thumbnail, 'thumbnail', $settings ); ?>" alt="image" class="image_on">
```

### 🟡 XSS — `tf-function.php:562` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/tf-function.php
+++ b/tf-function.php
@@ -562 +562 @@
+// FIX: esc_html( $get_post_thumbnail )   /* or esc_attr / wp_kses_post depending on context */
 <img src="<?php echo \Elementor\Group_Control_Image_Size::get_attachment_image_src( $get_post_thumbnail, 'thumbnail', $settings ); ?>" alt="image" class="<?php echo 'elementor-animation-'.esc_attr($settings['hover_animation']); ?>">
```

## Cross-verified false positives

### ⚫ DESERIALIZE — `tf-function.php:362` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/tf-function.php
+++ b/tf-function.php
@@ -362 +362 @@
-        $settings = unserialize(base64_decode($_POST['settings']), ['allowed_classes' => false]); 
+        // FIX: json_decode($settings) OR unserialize($settings, ['allowed_classes' => false])
+        $settings = unserialize(base64_decode($_POST['settings']), ['allowed_classes' => false]);
```

---

```
======================================
Round Summary

Target:          themesflat-addons-for-elementor
Version:         2.3.3
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      4  FalsePositives(x-verified): 1
Root Cause:      echo get_sale_price($settings['product_sale'] ,$settings['sale_style'], $setting
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
