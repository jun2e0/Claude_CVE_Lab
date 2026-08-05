# Vulnerability Scan Report — `manual-image-crop` v1.14

- Generated: 2026-08-05 06:37:01Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `aa25f74598385822465c0398eadcdb512c705ef5e762291e0e44d71cf9b1b14b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 11 |

## Findings (candidates / confirmed)

### 🟡 XSS — `lib/ManualImageCropEditorWindow.php:219` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/ManualImageCropEditorWindow.php
+++ b/lib/ManualImageCropEditorWindow.php
@@ -219 +219 @@
+// FIX: esc_html( $targetTooLargeMessage )   /* or esc_attr / wp_kses_post depending on context */
 <p style="margin: 0;"><?php echo $targetTooLargeMessage; ?></p>
```

### 🟡 XSS — `lib/ManualImageCropEditorWindow.php:226` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/ManualImageCropEditorWindow.php
+++ b/lib/ManualImageCropEditorWindow.php
@@ -226 +226 @@
+// FIX: esc_html( $previewWidth )   /* or esc_attr / wp_kses_post depending on context */
 <div style="margin: auto; width: <?php echo $previewWidth; ?>px;">
```

### 🟡 XSS — `lib/ManualImageCropEditorWindow.php:261` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/ManualImageCropEditorWindow.php
+++ b/lib/ManualImageCropEditorWindow.php
@@ -261 +261 @@
+// FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
 echo '<option value="' . $s . '" data-postid="' . $postId . '"' . ( ($s == $editedSize) ? ' selected' : '' ) . '>' . $label . '</option>';
```

### 🟡 XSS — `lib/ManualImageCropEditorWindow.php:271` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/ManualImageCropEditorWindow.php
+++ b/lib/ManualImageCropEditorWindow.php
@@ -271 +271 @@
+// FIX: esc_html( $smallPreviewWidth )   /* or esc_attr / wp_kses_post depending on context */
 <div style="width: <?php echo $smallPreviewWidth; ?>px; height: <?php echo $smallPreviewHeight; ?>px; overflow: hidden;">
```

### 🟡 XSS — `lib/ManualImageCropEditorWindow.php:282` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/ManualImageCropEditorWindow.php
+++ b/lib/ManualImageCropEditorWindow.php
@@ -282 +282 @@
+// FIX: esc_html( $smallPreviewWidth )   /* or esc_attr / wp_kses_post depending on context */
 <div style="width: <?php echo $smallPreviewWidth; ?>px; height: <?php echo $smallPreviewHeight; ?>px; overflow: hidden;">
```

### 🟡 XSS — `lib/ManualImageCropEditorWindow.php:346` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/ManualImageCropEditorWindow.php
+++ b/lib/ManualImageCropEditorWindow.php
@@ -346 +346 @@
+// FIX: esc_html( $original[0] )   /* or esc_attr / wp_kses_post depending on context */
 <div class="mic-original"><?php _e('Original:','microp') ?> <strong><?php echo $original[0]; ?> x <?php echo $original[1]; ?> px</strong></div>
```

### 🟡 XSS — `lib/ManualImageCropEditorWindow.php:355` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/ManualImageCropEditorWindow.php
+++ b/lib/ManualImageCropEditorWindow.php
@@ -355 +355 @@
+// FIX: esc_html( $postId )   /* or esc_attr / wp_kses_post depending on context */
 mic_attachment_id = <?php echo $postId; ?>;
```

### 🟡 XSS — `lib/ManualImageCropEditorWindow.php:360` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/ManualImageCropEditorWindow.php
+++ b/lib/ManualImageCropEditorWindow.php
@@ -360 +360 @@
+// FIX: esc_html( $minWidth )   /* or esc_attr / wp_kses_post depending on context */
 window.mic_minWidth = <?php echo $minWidth; ?>;
```

### 🟡 XSS — `lib/ManualImageCropEditorWindow.php:364` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/ManualImageCropEditorWindow.php
+++ b/lib/ManualImageCropEditorWindow.php
@@ -364 +364 @@
+// FIX: esc_html( $smallPreviewWidth )   /* or esc_attr / wp_kses_post depending on context */
 window.mic_smallPreviewWidth = <?php echo $smallPreviewWidth; ?>;
```

### 🟡 XSS — `lib/ManualImageCropEditorWindow.php:370` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/ManualImageCropEditorWindow.php
+++ b/lib/ManualImageCropEditorWindow.php
@@ -370 +370 @@
+// FIX: esc_html( $metaData['micSelectedArea'] )   /* or esc_attr / wp_kses_post depending on context */
 window.mic_setSelect = [<?php echo max(0, $metaData['micSelectedArea'][$editedSize]['x']) ?>, <?php echo max(0, $metaData['micSelectedArea'][$editedSize]['y']) ?>, <?php echo max(0, $metaData['micSelectedArea'][$editedSize]['x']) + $metaData['micSelectedArea'][$editedSize]['w']; ?>, <?php echo max(0, $metaData['micSelectedArea'][$editedSize]['y']) + $metaData['micSelectedArea'][$editedSize]['h']; ?>];
```

### 🟡 XSS — `lib/ManualImageCropEditorWindow.php:374` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/ManualImageCropEditorWindow.php
+++ b/lib/ManualImageCropEditorWindow.php
@@ -374 +374 @@
+// FIX: esc_html( $aspectRatio )   /* or esc_attr / wp_kses_post depending on context */
 window.mic_aspectRatio = <?php echo $aspectRatio; ?>;
```

---

```
======================================
Round Summary

Target:          manual-image-crop
Version:         1.14
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      11  FalsePositives(x-verified): 0
Root Cause:      <p style="margin: 0;"><?php echo $targetTooLargeMessage; ?></p>
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
