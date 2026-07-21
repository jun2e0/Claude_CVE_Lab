# Vulnerability Scan Report — `listdom` v5.7.0

- Generated: 2026-07-18 13:42:44Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `51c6ec5949a90a2d6ad1d6f1c86ebf8e24a276762db12af6d3e6285506777938`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟡 likely_true_positive_semgrep | 4 |
| 🔵 inconclusive_authgated | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `app/includes/hooks.php:164` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/app/includes/hooks.php
+++ b/app/includes/hooks.php
@@ -164 +164 @@
+            // FIX: esc_html( $classes )   /* or esc_attr / wp_kses_post depending on context */
             echo (new LSD_Endpoints_Raw())->output($classes, $style);
```

### 🟠 XSS — `app/includes/plugin/notice.php:51` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/app/includes/plugin/notice.php
+++ b/app/includes/plugin/notice.php
@@ -51 +51 @@
+            // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
             echo $this->render_notice($notice, $home);
```

### 🟡 XSS — `app/includes/api/controllers/map.php:47` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/app/includes/api/controllers/map.php
+++ b/app/includes/api/controllers/map.php
@@ -47 +47 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 echo trim($this->iframe($map));
```

### 🟡 DESERIALIZE — `app/includes/duplicate.php:100` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/app/includes/duplicate.php
+++ b/app/includes/duplicate.php
@@ -100 +100 @@
+// FIX: json_decode($new_post_id) OR unserialize($new_post_id, ['allowed_classes' => false])
 update_post_meta($new_post_id, $key, maybe_unserialize($value));
```

### 🟡 LFI — `app/includes/menus/ix/csv.php:40` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/app/includes/menus/ix/csv.php
+++ b/app/includes/menus/ix/csv.php
@@ -40 +40 @@
+// FIX: use an allowlist; validate_file($fh) and restrict to a known base dir
 $fh = fopen($path, 'w');
```

### 🟡 XSS — `templates/auth/register.php:63` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/templates/auth/register.php
+++ b/templates/auth/register.php
@@ -63 +63 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo LSD_Form::email([
```

### 🔵 FILE_UPLOAD — `app/includes/shortcodes/dashboard.php:1329` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/app/includes/shortcodes/dashboard.php
+++ b/app/includes/shortcodes/dashboard.php
@@ -1329 +1329 @@
+        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
         $uploaded = wp_handle_upload($image, ['test_form' => false]);
```

### 🔵 FILE_UPLOAD — `app/includes/shortcodes/dashboard.php:1492` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/app/includes/shortcodes/dashboard.php
+++ b/app/includes/shortcodes/dashboard.php
@@ -1492 +1492 @@
+            // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
             $uploaded = wp_handle_upload($image, ['test_form' => false]);
```

## Cross-verified false positives

### ⚫ XSS — `templates/dashboard/manage.php:47` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/dashboard/manage.php
+++ b/templates/dashboard/manage.php
@@ -47 +47 @@
+                        // FIX: esc_html( $_GET['status'] )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="hidden" name="status" value="<?php echo esc_attr(sanitize_text_field($_GET['status'])); ?>">
```

---

```
======================================
Round Summary

Target:          listdom
Version:         5.7.0
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      8  FalsePositives(x-verified): 1
Root Cause:      echo (new LSD_Endpoints_Raw())->output($classes, $style);
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
