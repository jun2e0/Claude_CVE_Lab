# Vulnerability Scan Report — `wordpress-popular-posts` v7.4.0

- Generated: 2026-07-17 08:48:26Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `98033245a8100df510a5450b75199417ff05b2c9912b954cc2af57776c2d6c6d`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 5 |

## Cross-verified false positives

### ⚫ XSS — `src/Admin/admin-page.php:137` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Admin/admin-page.php
+++ b/src/Admin/admin-page.php
@@ -137 +137 @@
+            // FIX: esc_html( $current )   /* or esc_attr / wp_kses_post depending on context */
             <li <?php echo ('stats' == $current ) ? 'class="current"' : ''; ?>><a href="<?php echo esc_url(admin_url('options-general.php?page=wordpress-popular-posts&tab=stats')); ?>" title="<?php esc_attr_e('Stats', 'wordpress-popular-posts'); ?>"><span><?php esc_html_e('Stats', 'wordpress-popular-posts'); ?></span></a></li>
```

### ⚫ XSS — `src/Admin/admin-page.php:138` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Admin/admin-page.php
+++ b/src/Admin/admin-page.php
@@ -138 +138 @@
+            // FIX: esc_html( $current )   /* or esc_attr / wp_kses_post depending on context */
             <li <?php echo ('tools' == $current ) ? 'class="current"' : ''; ?>><a href="<?php echo esc_url(admin_url('options-general.php?page=wordpress-popular-posts&tab=tools')); ?>" title="<?php esc_attr_e('Tools', 'wordpress-popular-posts'); ?>"><span><?php esc_html_e('Tools', 'wordpress-popular-posts'); ?></span></a></li>
```

### ⚫ XSS — `src/Admin/admin-page.php:139` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Admin/admin-page.php
+++ b/src/Admin/admin-page.php
@@ -139 +139 @@
+            // FIX: esc_html( $current )   /* or esc_attr / wp_kses_post depending on context */
             <li <?php echo ('debug' == $current ) ? 'class="current"' : ''; ?>><a href="<?php echo esc_url(admin_url('options-general.php?page=wordpress-popular-posts&tab=debug')); ?>" title="Debug"><span>Debug</span></a></li>
```

### ⚫ XSS — `src/Admin/admin-page.php:144` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Admin/admin-page.php
+++ b/src/Admin/admin-page.php
@@ -144 +144 @@
+// FIX: esc_html( $current )   /* or esc_attr / wp_kses_post depending on context */
 <div class="wpp-wrapper wpp-section-<?php echo esc_attr($current); ?>">
```

### ⚫ XSS — `src/Admin/admin-page.php:147` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Admin/admin-page.php
+++ b/src/Admin/admin-page.php
@@ -147 +147 @@
+        // FIX: esc_html( $wpp_tabs[$current] )   /* or esc_attr / wp_kses_post depending on context */
         <h1><?php echo esc_html($wpp_tabs[$current]); ?></h1>
```

---

```
======================================
Round Summary

Target:          wordpress-popular-posts
Version:         7.4.0
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 5
Root Cause:      -
Knowledge:       findings/failed.json updated
Next Step:       no candidates; move on
======================================
```
