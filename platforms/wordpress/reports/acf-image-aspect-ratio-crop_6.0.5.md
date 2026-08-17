# Vulnerability Scan Report — `acf-image-aspect-ratio-crop` v6.0.5

- Generated: 2026-08-17 04:04:53Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d81955e8a4f0b7f6046770dca0c9bfeff8e5f3850d36b49ac6c63daa95836e70`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 6 |
| 🔶 axis_review | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| ⚪ needs_review | 3 |

## Findings (candidates / confirmed)

### 🟡 XSS — `acf-image-aspect-ratio-crop.php:500` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/acf-image-aspect-ratio-crop.php
+++ b/acf-image-aspect-ratio-crop.php
@@ -500 +500 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo '<p><input type="radio" id="cropped" name="modal_type" value="cropped" ' .
```

### 🟡 XSS — `acf-image-aspect-ratio-crop.php:505` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/acf-image-aspect-ratio-crop.php
+++ b/acf-image-aspect-ratio-crop.php
@@ -505 +505 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo '<p><input type="radio" id="original" name="modal_type" value="original" ' .
```

### 🟡 XSS — `acf-image-aspect-ratio-crop.php:521` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/acf-image-aspect-ratio-crop.php
+++ b/acf-image-aspect-ratio-crop.php
@@ -521 +521 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo '<p><input type="radio" id="delete_unused_true" name="delete_unused" value="true" ' .
```

### 🟡 XSS — `acf-image-aspect-ratio-crop.php:526` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/acf-image-aspect-ratio-crop.php
+++ b/acf-image-aspect-ratio-crop.php
@@ -526 +526 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo '<p><input type="radio" id="delete_unused_false" name="delete_unused" value="false" ' .
```

### 🟡 XSS — `acf-image-aspect-ratio-crop.php:548` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/acf-image-aspect-ratio-crop.php
+++ b/acf-image-aspect-ratio-crop.php
@@ -548 +548 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo '<p><input type="radio" id="rest_api_compat_true" name="rest_api_compat" value="true" ' .
```

### 🟡 XSS — `acf-image-aspect-ratio-crop.php:553` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/acf-image-aspect-ratio-crop.php
+++ b/acf-image-aspect-ratio-crop.php
@@ -553 +553 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo '<p><input type="radio" id="rest_api_compat_false" name="rest_api_compat" value="false" ' .
```

### 🟢 OPTIONS_WRITE — `acf-image-aspect-ratio-crop.php:468` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/acf-image-aspect-ratio-crop.php
+++ b/acf-image-aspect-ratio-crop.php
@@ -468 +468 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('acf-image-aspect-ratio-crop-settings', $settings);
```

### ⚪ FILE_DELETE — `acf-image-aspect-ratio-crop.php:654` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_delete_attachment`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/acf-image-aspect-ratio-crop.php
+++ b/acf-image-aspect-ratio-crop.php
@@ -654 +654 @@
+            // FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
             wp_delete_attachment($post->ID, true);
```

### ⚪ FILE_UPLOAD — `acf-image-aspect-ratio-crop.php:1015` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_insert_attachment`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/acf-image-aspect-ratio-crop.php
+++ b/acf-image-aspect-ratio-crop.php
@@ -1015 +1015 @@
+        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
         $attachment_id = wp_insert_attachment($attachment, $upload['file']);
```

### ⚪ FILE_UPLOAD — `acf-image-aspect-ratio-crop.php:1237` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_insert_attachment`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/acf-image-aspect-ratio-crop.php
+++ b/acf-image-aspect-ratio-crop.php
@@ -1237 +1237 @@
+        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
         $attachment_id = wp_insert_attachment(
```

### 🔶 PHP_OBJECT_INJECTION — `acf-image-aspect-ratio-crop.php:810` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          acf-image-aspect-ratio-crop
Version:         6.0.5
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      11  FalsePositives(x-verified): 0
Root Cause:      echo '<p><input type="radio" id="cropped" name="modal_type" value="cropped" ' .
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
