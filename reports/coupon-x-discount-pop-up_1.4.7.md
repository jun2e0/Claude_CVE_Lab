# Vulnerability Scan Report — `coupon-x-discount-pop-up` v1.4.7

- Generated: 2026-07-17 08:53:44Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `024f4dd0a14cfb85347c7ab7d0168d9dddeb45edc75227c06ce2d8daafe14fbd`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 4 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### ⚪ XSS — `inc/class-coupon-x.php:68` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/class-coupon-x.php
+++ b/inc/class-coupon-x.php
@@ -68 +68 @@
+                // FIX: esc_html( $_GET['show_first_modal'] )   /* or esc_attr / wp_kses_post depending on context */
                 <div class="main-popup-couponx-bg first-widget-popup <?php echo (isset($_GET['show_first_modal']) && count($count) == 1?'':'hide') ?>">
```

### ⚪ XSS — `inc/widget_parts/class-cx-widget-popup.php:65` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/widget_parts/class-cx-widget-popup.php
+++ b/inc/widget_parts/class-cx-widget-popup.php
@@ -65 +65 @@
+                                // FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
                                 <button disabled class="btn-selected-style <?php echo ( isset($_GET['id']) && '' !== $_GET['id'] ) ? '' : 'hide'; ?>">Selected </button>
```

### ⚪ XSS — `inc/widget_parts/class-cx-widget-popup.php:212` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/widget_parts/class-cx-widget-popup.php
+++ b/inc/widget_parts/class-cx-widget-popup.php
@@ -212 +212 @@
+                // FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
                 <div class='popup-wrapper px-8 py-5 <?php echo ( isset($_GET['id']) && '' !== $_GET['id'] ) ? '' : 'hide'; ?>'>
```

### ⚪ XSS — `inc/widget_parts/class-cx-widget-popup.php:454` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/widget_parts/class-cx-widget-popup.php
+++ b/inc/widget_parts/class-cx-widget-popup.php
@@ -454 +454 @@
+        // FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
         <div class="mobile-preview-btn <?php echo ( isset($_GET['id']) && '' !== $_GET['id'] ) ? '' : 'hide'; ?>">
```

## Cross-verified false positives

### ⚫ XSS — `inc/class-create-widget.php:233` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-create-widget.php
+++ b/inc/class-create-widget.php
@@ -233 +233 @@
+                // FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
                 <input type='hidden' class='widget-id' name='cx_settings[tab][cx_widget_id]' value='<?php echo esc_attr($id); ?>'/>
```

### ⚫ XSS — `inc/pages/email-signup.php:389` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/pages/email-signup.php
+++ b/inc/pages/email-signup.php
@@ -389 +389 @@
-                <input type="email" value="<?php echo esc_attr($email) ?>" name="couponx_update_email" id="couponx_update_email" autocomplete="off" placeholder="<?php esc_html_e('Your Email Address', 'coupon-x-discount-pop-up') ?>" required>  
+                // FIX: esc_html( $email )   /* or esc_attr / wp_kses_post depending on context */
+                <input type="email" value="<?php echo esc_attr($email) ?>" name="couponx_update_email" id="couponx_update_email" autocomplete="off" placeholder="<?php esc_html_e('Your Email Address', 'coupon-x-discount-pop-up') ?>" required>
```

---

```
======================================
Round Summary

Target:          coupon-x-discount-pop-up
Version:         1.4.7
Finding:         xss via echo
Status:          needs_review
Candidates:      4  FalsePositives(x-verified): 2
Root Cause:      <div class="main-popup-couponx-bg first-widget-popup <?php echo (isset($_GET['sh
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
