# Vulnerability Scan Report — `stars-testimonials-with-slider-and-masonry-grid` v3.3.5

- Generated: 2026-07-17 08:46:39Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f3e5c6a7f6dc6c76f48779bb1f35220a8153d28ada0c94f05741c2fa3638fc38`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟡 LFI — `update-shortcode.php:345` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/update-shortcode.php
+++ b/update-shortcode.php
@@ -345 +345 @@
+// FIX: use an allowlist; validate_file($j) and restrict to a known base dir
 <?php $j = 1; include "templates/admin/style".esc_attr($result->testimonial_style).".php"; ?>
```

## Cross-verified false positives

### ⚫ XSS — `add-new-shortcode.php:78` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/add-new-shortcode.php
+++ b/add-new-shortcode.php
@@ -78 +78 @@
+            // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
             <form action="<?php echo esc_attr( $_SERVER['REQUEST_URI']) ?>&submit=true" method="post" id="testimonial_form">
```

### ⚫ XSS — `update-mailjet.php:31` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/update-mailjet.php
+++ b/update-mailjet.php
@@ -31 +31 @@
+                // FIX: esc_html( $email )   /* or esc_attr / wp_kses_post depending on context */
                 <input id="starts_testimonials_update_email" autocomplete="off" value="<?php echo esc_attr($email) ?>" placeholder="<?php echo esc_attr__( 'Email address', 'stars-testimonials-with-slider-and-masonry-grid' ); ?>">
```

### ⚫ XSS — `update-shortcode.php:87` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/update-shortcode.php
+++ b/update-shortcode.php
@@ -87 +87 @@
+            // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
             <form action="<?php echo esc_url( $_SERVER['REQUEST_URI'] ) ?>&submit=true" method="post" id="testimonial_form">
```

---

```
======================================
Round Summary

Target:          stars-testimonials-with-slider-and-masonry-grid
Version:         3.3.5
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 3
Root Cause:      <?php $j = 1; include "templates/admin/style".esc_attr($result->testimonial_styl
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
