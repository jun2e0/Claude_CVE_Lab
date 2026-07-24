# Vulnerability Scan Report — `easy-social-icons` v4.0.2

- Generated: 2026-07-24 04:44:40Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `bf965531027aa7652ec6ed2f3a6dd124ec05d02fa45e5142d619fde0fb2ea1a6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 6 |

## Cross-verified false positives

### ⚫ XSS — `easy-social-icons.php:863` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/easy-social-icons.php
+++ b/easy-social-icons.php
@@ -863 +863 @@
+																								// FIX: esc_html( $_POST['_width'] )   /* or esc_attr / wp_kses_post depending on context */
 																								echo esc_attr(isset($_POST['_width']) ? $_POST['_width'] : $cnss_width); ?>">
```

### ⚫ XSS — `easy-social-icons.php:869` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/easy-social-icons.php
+++ b/easy-social-icons.php
@@ -869 +869 @@
+																								// FIX: esc_html( $_POST['_height'] )   /* or esc_attr / wp_kses_post depending on context */
 																								echo esc_attr(isset($_POST['_height']) ? $_POST['_height'] : $cnss_height); ?>">
```

### ⚫ XSS — `easy-social-icons.php:875` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/easy-social-icons.php
+++ b/easy-social-icons.php
@@ -875 +875 @@
+																								// FIX: esc_html( $_POST['_margin'] )   /* or esc_attr / wp_kses_post depending on context */
 																								echo esc_attr(isset($_POST['_margin']) ? $_POST['_margin'] : $cnss_margin); ?>">
```

### ⚫ XSS — `easy-social-icons.php:898` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/easy-social-icons.php
+++ b/easy-social-icons.php
@@ -898 +898 @@
+																												// FIX: esc_html( $_POST['_attr_id'] )   /* or esc_attr / wp_kses_post depending on context */
 																												echo esc_attr(isset($_POST['_attr_id']) ? $_POST['_attr_id'] : ''); ?>">
```

### ⚫ XSS — `easy-social-icons.php:904` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/easy-social-icons.php
+++ b/easy-social-icons.php
@@ -904 +904 @@
+																														// FIX: esc_html( $_POST['_attr_class'] )   /* or esc_attr / wp_kses_post depending on context */
 																														echo esc_attr(isset($_POST['_attr_class']) ? $_POST['_attr_class'] : ''); ?>">
```

### ⚫ XSS — `easy-social-icons.php:929` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/easy-social-icons.php
+++ b/easy-social-icons.php
@@ -929 +929 @@
+						// FIX: esc_html( $_POST['_selected_icons'] )   /* or esc_attr / wp_kses_post depending on context */
 						<?php echo cnss_social_icon_sc(isset($_POST['_selected_icons']) ? cnss_sanitize_array($_POST['_selected_icons']) : array()); ?>
```

---

```
======================================
Round Summary

Target:          easy-social-icons
Version:         4.0.2
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 6
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
