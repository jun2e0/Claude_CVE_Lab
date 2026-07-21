# Vulnerability Scan Report — `wp-file-manager` v8.0.4

- Generated: 2026-07-17 02:53:25Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4c56680dae42004077b93f1ac7c5a6b223110a08d9d07d6a8a6c737bf7081b6f`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| ⚪ needs_review | 4 |
| ⚫ likely_false_positive | 7 |

> Knowledge base has 12 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟡 XSS — `lib/php/elFinder.class.php:4245` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/php/elFinder.class.php
+++ b/lib/php/elFinder.class.php
@@ -4245 +4245 @@
+// FIX: esc_html( $out )   /* or esc_attr / wp_kses_post depending on context */
 echo $out;
```

### ⚪ LFI — `lib/php/editors/ZohoOffice/editor.php:90` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/php/editors/ZohoOffice/editor.php
+++ b/lib/php/editors/ZohoOffice/editor.php
@@ -90 +90 @@
+            // FIX: use an allowlist; validate_file($srcVol) and restrict to a known base dir
             if (($srcVol = $this->elfinder->getVolume($hash)) && ($file = $srcVol->file($hash))) {
```

### ⚪ LFI — `lib/php/editors/ZohoOffice/editor.php:203` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/php/editors/ZohoOffice/editor.php
+++ b/lib/php/editors/ZohoOffice/editor.php
@@ -203 +203 @@
+                // FIX: use an allowlist; validate_file($content) and restrict to a known base dir
                 if ($content = file_get_contents($_FILES['content']['tmp_name'])) {
```

### ⚪ LFI — `lib/php/editors/ZohoOffice/editor.php:219` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/php/editors/ZohoOffice/editor.php
+++ b/lib/php/editors/ZohoOffice/editor.php
@@ -219 +219 @@
+            // FIX: use an allowlist; validate_file($file) and restrict to a known base dir
             if ($file = $volume->file($hash)) {
```

### ⚪ LFI — `lib/php/elFinderConnector.class.php:76` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/php/elFinderConnector.class.php
+++ b/lib/php/elFinderConnector.class.php
@@ -76 +76 @@
+        // FIX: use an allowlist; validate_file($src) and restrict to a known base dir
         if ((!$src || $maxInputVars) && $rawPostData = file_get_contents('php://input')) {
```

## Cross-verified false positives

### ⚫ XSS — `inc/system_properties.php:36` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/system_properties.php
+++ b/inc/system_properties.php
@@ -36 +36 @@
+		// FIX: esc_html( $_SERVER['HTTP_USER_AGENT'] )   /* or esc_attr / wp_kses_post depending on context */
 		<td><code><?php echo htmlentities($_SERVER['HTTP_USER_AGENT']); ?></code></td>
```

### ⚫ XSS — `lib/wpfilemanager.php:32` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/wpfilemanager.php
+++ b/lib/wpfilemanager.php
@@ -32 +32 @@
+                    // FIX: esc_html( $_GET['theme'] )   /* or esc_attr / wp_kses_post depending on context */
                     <option value="default" <?php echo (isset($_GET['theme']) && sanitize_text_field(htmlentities($_GET['theme'])) == 'default') ? 'selected="selected"' : (($wp_fm_theme !== false) && $wp_fm_theme == 'default' ? 'selected="selected"' : ''); ?>>
```

### ⚫ XSS — `lib/wpfilemanager.php:35` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/wpfilemanager.php
+++ b/lib/wpfilemanager.php
@@ -35 +35 @@
+                    // FIX: esc_html( $_GET['theme'] )   /* or esc_attr / wp_kses_post depending on context */
                     <option value="dark" <?php echo (isset($_GET['theme']) && sanitize_text_field(htmlentities($_GET['theme'])) == 'dark') ?
```

### ⚫ XSS — `lib/wpfilemanager.php:39` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/wpfilemanager.php
+++ b/lib/wpfilemanager.php
@@ -39 +39 @@
+                    // FIX: esc_html( $_GET['theme'] )   /* or esc_attr / wp_kses_post depending on context */
                     <option value="light" <?php echo (isset($_GET['theme']) && sanitize_text_field(htmlentities($_GET['theme'])) == 'light') ?
```

### ⚫ XSS — `lib/wpfilemanager.php:43` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/wpfilemanager.php
+++ b/lib/wpfilemanager.php
@@ -43 +43 @@
+                    // FIX: esc_html( $_GET['theme'] )   /* or esc_attr / wp_kses_post depending on context */
                     <option value="gray" <?php echo (isset($_GET['theme']) && sanitize_text_field(htmlentities($_GET['theme'])) == 'gray') ?
```

### ⚫ XSS — `lib/wpfilemanager.php:47` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/wpfilemanager.php
+++ b/lib/wpfilemanager.php
@@ -47 +47 @@
+                    // FIX: esc_html( $_GET['theme'] )   /* or esc_attr / wp_kses_post depending on context */
                     <option value="windows - 10" <?php echo (isset($_GET['theme']) && sanitize_text_field(htmlentities($_GET['theme'])) == 'windows - 10') ?
```

### ⚫ XSS — `lib/wpfilemanager.php:56` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/wpfilemanager.php
+++ b/lib/wpfilemanager.php
@@ -56 +56 @@
+                    // FIX: esc_html( $lang )   /* or esc_attr / wp_kses_post depending on context */
                     <option value="<?php echo $lang; ?>" <?php echo (isset($_GET['lang']) && sanitize_text_field(htmlentities($_GET['lang'])) == $lang) ?
```

---

```
======================================
Round Summary

Target:          wp-file-manager
Version:         8.0.4
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      5  FalsePositives(x-verified): 7
Root Cause:      echo $out;
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
