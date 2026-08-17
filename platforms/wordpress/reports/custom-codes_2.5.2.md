# Vulnerability Scan Report — `custom-codes` v2.5.2

- Generated: 2026-08-17 04:03:12Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5d6a843f5eea51e7cdc18d1b7f7c7bf2cf27cd977c15be3fde01eb8d189ecf67`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 19 |
| 🟢 likely_true_positive_dataflow | 6 |

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `lib/admin-columns.php:232` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/admin-columns.php
+++ b/lib/admin-columns.php
@@ -232 +232 @@
+// FIX: json_decode($meta_value) OR unserialize($meta_value, ['allowed_classes' => false])
 $meta_value = maybe_unserialize( $meta_value );
```

### 🟢 FILE_DELETE — `lib/editor-saver.php:221` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_delete_file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [second-order stored->read]: taint reaches wp_delete_file

**Suggested fix (diff):**

```diff
--- a/lib/editor-saver.php
+++ b/lib/editor-saver.php
@@ -221 +221 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 $deleted = wp_delete_file( $file_directory );
```

### 🟢 FILE_DELETE — `lib/editor-saver.php:234` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_delete_file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [second-order stored->read]: taint reaches wp_delete_file

**Suggested fix (diff):**

```diff
--- a/lib/editor-saver.php
+++ b/lib/editor-saver.php
@@ -234 +234 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 $deleted = wp_delete_file( $output_file_directory );
```

### 🟢 LFI — `lib/editor-saver.php:251` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [second-order stored->read]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/lib/editor-saver.php
+++ b/lib/editor-saver.php
@@ -251 +251 @@
+// FIX: use an allowlist; validate_file($compiler_file) and restrict to a known base dir
 include_once $compiler_file;
```

### 🟢 LFI — `lib/editor-saver.php:320` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [second-order stored->read]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/lib/editor-saver.php
+++ b/lib/editor-saver.php
@@ -320 +320 @@
+// FIX: use an allowlist; validate_file($compiler_file) and restrict to a known base dir
 include_once $compiler_file;
```

### 🟢 LFI — `lib/helper-functions.php:243` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $file_content/$file_path/$lang)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/lib/helper-functions.php
+++ b/lib/helper-functions.php
@@ -243 +243 @@
+// FIX: use an allowlist; validate_file($file_path) and restrict to a known base dir
 return "<?php include CODES_FOLDER_DIR . '{$file_path}'; ?>";
```

### 🟢 XSS — `lib/release-codes.php:222` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/lib/release-codes.php
+++ b/lib/release-codes.php
@@ -222 +222 @@
+// FIX: esc_html( $wp_filesystem )   /* or esc_attr / wp_kses_post depending on context */
 echo $wp_filesystem->get_contents( $file_directory );
```

### 🔶 XSS — `lib/views/settings-area.php:154` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_codes_ajax)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `lib/views/settings-area.php:161` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_codes_ajax)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `lib/views/settings-area.php:184` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_codes_sound)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `lib/views/settings-area.php:191` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_codes_sound)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `lib/views/settings-area.php:209` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_codes_shortcut)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `lib/views/settings-area.php:216` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_codes_shortcut)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `lib/views/settings-area.php:234` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_codes_emmet)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `lib/views/settings-area.php:241` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_codes_emmet)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `lib/views/settings-area.php:275` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_codes_initial_editor)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `lib/views/settings-area.php:285` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_codes_initial_editor)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `lib/views/settings-area.php:308` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_codes_output_order)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `lib/views/settings-area.php:319` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_codes_output_order)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `lib/views/settings-area.php:519` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_codes_admin_bar)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `lib/views/settings-area.php:526` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_codes_admin_bar)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `lib/views/settings-area.php:544` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_codes_store)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `lib/views/settings-area.php:551` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_codes_store)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `lib/views/settings-area.php:600` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_codes_ai_provider)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `lib/views/settings-area.php:605` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_codes_ai_provider)

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `lib/admin-columns.php:166` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in codes_duplicate_as_draft (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          custom-codes
Version:         2.5.2
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      26  FalsePositives(x-verified): 0
Root Cause:      $meta_value = maybe_unserialize( $meta_value );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
