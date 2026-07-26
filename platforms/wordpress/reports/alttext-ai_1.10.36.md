# Vulnerability Scan Report — `alttext-ai` v1.10.36

- Generated: 2026-07-26 08:43:49Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7bed1de3ba90090ec17bd0043b22f2d8f5e0bb6107d5928519be5876809b8ff0`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 3 |
| 🔵 inconclusive_authgated | 1 |
| ⚪ needs_review | 4 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `includes/class-atai-connect-callback-handler.php:74` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-atai-connect-callback-handler.php
+++ b/includes/class-atai-connect-callback-handler.php
@@ -74 +74 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

### 🟢 LFI — `includes/class-atai-attachment.php:2169` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/includes/class-atai-attachment.php
+++ b/includes/class-atai-attachment.php
@@ -2169 +2169 @@
+// FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
 $handle = fopen( $filename, "r" );
```

### 🟢 PATH_TRAVERSAL — `includes/class-atai-attachment.php:2182` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/includes/class-atai-attachment.php
+++ b/includes/class-atai-attachment.php
@@ -2182 +2182 @@
+// FIX: sanitize_file_name( basename( $filename ) ) + base-dir containment check
 unlink( $filename );
```

### 🟢 PATH_TRAVERSAL — `includes/class-atai-attachment.php:2280` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/includes/class-atai-attachment.php
+++ b/includes/class-atai-attachment.php
@@ -2280 +2280 @@
+// FIX: sanitize_file_name( basename( $filename ) ) + base-dir containment check
 unlink( $filename );
```

### 🔵 FILE_UPLOAD — `includes/class-atai-attachment.php:2157` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_handle_upload, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-atai-attachment.php
+++ b/includes/class-atai-attachment.php
@@ -2157 +2157 @@
+    // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
     $moved_file = wp_handle_upload( $uploaded_file, array( 'test_form' => false ) );
```

### ⚪ XSS — `admin/partials/bulk-generate.php:339` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/partials/bulk-generate.php
+++ b/admin/partials/bulk-generate.php
@@ -339 +339 @@
+                // FIX: esc_html( $only_attached )   /* or esc_attr / wp_kses_post depending on context */
                 <?php if ( $only_attached === '1' ) echo 'checked'; ?>
```

### ⚪ XSS — `admin/partials/bulk-generate.php:354` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/partials/bulk-generate.php
+++ b/admin/partials/bulk-generate.php
@@ -354 +354 @@
+                // FIX: esc_html( $only_new )   /* or esc_attr / wp_kses_post depending on context */
                 <?php if ( $only_new === '1' ) echo 'checked'; ?>
```

### ⚪ XSS — `admin/partials/bulk-generate.php:375` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/partials/bulk-generate.php
+++ b/admin/partials/bulk-generate.php
@@ -375 +375 @@
+                    // FIX: esc_html( $wc_products )   /* or esc_attr / wp_kses_post depending on context */
                     <?php if ( $wc_products === '1' ) echo 'checked'; ?>
```

### ⚪ XSS — `admin/partials/bulk-generate.php:389` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/partials/bulk-generate.php
+++ b/admin/partials/bulk-generate.php
@@ -389 +389 @@
+                    // FIX: esc_html( $wc_only_featured )   /* or esc_attr / wp_kses_post depending on context */
                     <?php if ( $wc_only_featured === '1' ) echo 'checked'; ?>
```

## Cross-verified false positives

### ⚫ XSS — `admin/partials/bulk-generate.php:323` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/bulk-generate.php
+++ b/admin/partials/bulk-generate.php
@@ -323 +323 @@
+                // FIX: esc_html( $mode_url )   /* or esc_attr / wp_kses_post depending on context */
                 data-url="<?php echo esc_url($mode_url); ?>"
```

### ⚫ XSS — `admin/partials/bulk-generate.php:324` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/bulk-generate.php
+++ b/admin/partials/bulk-generate.php
@@ -324 +324 @@
+                // FIX: esc_html( $_GET['atai_mode'] )   /* or esc_attr / wp_kses_post depending on context */
                 <?php if ( isset( $_GET['atai_mode'] ) && $_GET['atai_mode'] === 'all' ) echo esc_html('checked'); ?>
```

---

```
======================================
Round Summary

Target:          alttext-ai
Version:         1.10.36
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      9  FalsePositives(x-verified): 2
Root Cause:      $response = wp_remote_post(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
