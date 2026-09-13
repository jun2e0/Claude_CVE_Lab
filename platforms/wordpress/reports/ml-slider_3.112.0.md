# Vulnerability Scan Report — `ml-slider` v3.112.0

- Generated: 2026-09-13 02:53:45Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `490d9f6e9a1f2c962050feea129256f4365b45c07334c72df183b4cb5f212e50`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 3 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 5 |

> Knowledge base has 14 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟡 LFI — `admin/slideshows/Themes.php:807` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/slideshows/Themes.php
+++ b/admin/slideshows/Themes.php
@@ -807 +807 @@
+// FIX: use an allowlist; validate_file($theme_file) and restrict to a known base dir
 return file_exists( $theme_file ) ? include_once $theme_file : false;
```

### 🟢 FILE_UPLOAD — `ml-slider.php:3017` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_insert_attachment`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_insert_attachment

**Suggested fix (diff):**

```diff
--- a/ml-slider.php
+++ b/ml-slider.php
@@ -3017 +3017 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $attach_id = wp_insert_attachment($attachment, $filename);
```

### 🔵 FILE_UPLOAD — `ml-slider.php:2998` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches wp_handle_upload, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/ml-slider.php
+++ b/ml-slider.php
@@ -2998 +2998 @@
+            // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
             $uploaded = wp_handle_upload($file, array('test_form'=> false, 'action' => 'quickstart_upload'));
```

### 🔶 PHP_OBJECT_INJECTION — `admin/support/EmailCollection.php:173` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=metaslider_optin_email_sent, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `ml-slider.php:1195` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler switch_view is [NO-GUARD | HIGH] with guard=admin_post_metaslider_switch_view and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `ml-slider.php:1070` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler delete_slide is [NO-GUARD | HIGH] with guard=admin_post_metaslider_delete_slide and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `admin/Table.php:486` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/Table.php
+++ b/admin/Table.php
@@ -486 +486 @@
+            // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<input type="hidden" name="page" value="' . esc_attr($_REQUEST['page'] ?? 'metaslider') . '">';
```

### ⚫ XSS — `admin/views/pages/dashboard.php:20` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/views/pages/dashboard.php
+++ b/admin/views/pages/dashboard.php
@@ -20 +20 @@
+                    // FIX: esc_html( $count )   /* or esc_attr / wp_kses_post depending on context */
                     echo '<div class="updated below-h2" id="message"><p>' . esc_html( sprintf( _n( '%d slideshow moved to the Trash.', '%d slideshows moved to the Trash.', $count, 'ml-slider' ), $count ) ) . '</p></div>';
```

### ⚫ XSS — `admin/views/pages/dashboard.php:24` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/views/pages/dashboard.php
+++ b/admin/views/pages/dashboard.php
@@ -24 +24 @@
+                     // FIX: esc_html( $count )   /* or esc_attr / wp_kses_post depending on context */
                      echo '<div class="updated below-h2" id="message"><p>' . esc_html( sprintf( _n( '%d slideshow restored from the Trash.', '%d slideshows restored from the Trash.', $count, 'ml-slider' ), $count ) ) . '</p></div>';
```

### ⚫ XSS — `admin/views/pages/dashboard.php:28` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/views/pages/dashboard.php
+++ b/admin/views/pages/dashboard.php
@@ -28 +28 @@
+                    // FIX: esc_html( $count )   /* or esc_attr / wp_kses_post depending on context */
                     echo '<div class="updated below-h2" id="message"><p>' . esc_html( sprintf( _n( '%d slideshow permanently deleted.', '%d slideshows permanently deleted.', $count, 'ml-slider' ), $count ) ). '</p></div>';
```

### ⚫ XSS — `admin/views/pages/dashboard.php:45` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/views/pages/dashboard.php
+++ b/admin/views/pages/dashboard.php
@@ -45 +45 @@
+                    // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="hidden" name="page" value="<?php echo esc_attr($_REQUEST['page']); ?>" />
```

---

```
======================================
Round Summary

Target:          ml-slider
Version:         3.112.0
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      6  FalsePositives(x-verified): 5
Root Cause:      return file_exists( $theme_file ) ? include_once $theme_file : false;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
