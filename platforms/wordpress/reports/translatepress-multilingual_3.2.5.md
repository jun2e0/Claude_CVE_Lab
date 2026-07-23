# Vulnerability Scan Report — `translatepress-multilingual` v3.2.5

- Generated: 2026-07-23 02:21:10Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `99f5b8ee7241115d7e4a910478f4a6ab5cdca242db50152a1301e71b34f9c56f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/compatibility-functions.php:170` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print

**Suggested fix (diff):**

```diff
--- a/includes/compatibility-functions.php
+++ b/includes/compatibility-functions.php
@@ -170 +170 @@
+    // FIX: esc_html( $_REQUEST['print-products'] )   /* or esc_attr / wp_kses_post depending on context */
     if ( isset( $_REQUEST['print-products'] ) && $_REQUEST['print-products'] == 'pdf' && class_exists('\WooCommerce_Print_Products') ) {
```

### 🟠 XSS — `includes/compatibility-functions.php:180` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print

**Suggested fix (diff):**

```diff
--- a/includes/compatibility-functions.php
+++ b/includes/compatibility-functions.php
@@ -180 +180 @@
+    // FIX: esc_html( $_REQUEST['print-products'] )   /* or esc_attr / wp_kses_post depending on context */
     if ( isset( $_REQUEST['print-products'] ) && $_REQUEST['print-products'] == 'pdf' && class_exists('\WooCommerce_Print_Products') ) {
```

### ⚪ XSS — `partials/language-switcher-shortcode.php:10` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/partials/language-switcher-shortcode.php
+++ b/partials/language-switcher-shortcode.php
@@ -10 +10 @@
+// FIX: esc_html( $_GET['trp-edit-translation'] )   /* or esc_attr / wp_kses_post depending on context */
 <div class="trp-language-switcher trp-language-switcher-container" data-no-translation <?php echo ( isset( $_GET['trp-edit-translation'] ) && $_GET['trp-edit-translation'] == 'preview' ) ? 'data-trp-unpreviewable="trp-unpreviewable"' : '' ?>>
```

## Cross-verified false positives

### ⚫ XSS — `includes/class-editor-api-regular-strings.php:350` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-editor-api-regular-strings.php
+++ b/includes/class-editor-api-regular-strings.php
@@ -350 +350 @@
+						// FIX: esc_html( $dictionaries )   /* or esc_attr / wp_kses_post depending on context */
 						echo trp_safe_json_encode( $dictionaries );//phpcs:ignore
```

### ⚫ XSS — `includes/class-language-switcher.php:306` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-language-switcher.php
+++ b/includes/class-language-switcher.php
@@ -306 +306 @@
+        // FIX: esc_html( $floater_class )   /* or esc_attr / wp_kses_post depending on context */
         <div id="trp-floater-ls" onclick="" data-no-translation class="trp-language-switcher-container <?php echo esc_attr( $floater_class ); ?>" <?php echo ( isset( $_GET['trp-edit-translation'] ) && $_GET['trp-edit-translation'] == 'preview' ) ? 'data-trp-unpreviewable="trp-unpreviewable"' : '' ?>>
```

### ⚫ XSS — `includes/class-language-switcher.php:315` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-language-switcher.php
+++ b/includes/class-language-switcher.php
@@ -315 +315 @@
+            // FIX: esc_html( $floater_flags_class )   /* or esc_attr / wp_kses_post depending on context */
             <div id="trp-floater-ls-language-list" class="<?php echo esc_attr( $floater_flags_class );?>" <?php echo ( isset( $_GET['trp-edit-translation'] ) && $_GET['trp-edit-translation'] == 'preview' ) ? 'data-trp-unpreviewable="trp-unpreviewable"' : ''?>>
```

### ⚫ XSS — `includes/class-language-switcher.php:358` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-language-switcher.php
+++ b/includes/class-language-switcher.php
@@ -358 +358 @@
+                        // FIX: esc_html( $_GET['trp-edit-translation'] )   /* or esc_attr / wp_kses_post depending on context */
                         <?php echo ( isset( $_GET['trp-edit-translation'] ) && $_GET['trp-edit-translation'] == 'preview' ) ? 'data-trp-unpreviewable="trp-unpreviewable"' : '' ?> title="<?php echo esc_attr( $name ); ?>">
```

---

```
======================================
Round Summary

Target:          translatepress-multilingual
Version:         3.2.5
Finding:         xss via print
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 4
Root Cause:      if ( isset( $_REQUEST['print-products'] ) && $_REQUEST['print-products'] == 'pdf
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
