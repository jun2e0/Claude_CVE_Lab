# Vulnerability Scan Report — `wp-sms` v7.2.5

- Generated: 2026-07-21 15:29:31Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d91e021dba2e6e5d09017fce8312f2385652c55c756b843ebeb85ae0d7c219eb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 4 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 3 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 LFI — `includes/api/v1/class-wpsms-api-send.php:694` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/api/v1/class-wpsms-api-send.php
+++ b/includes/api/v1/class-wpsms-api-send.php
@@ -694 +694 @@
+                    // FIX: use an allowlist; validate_file($args['include']) and restrict to a known base dir
                     $args['include'] = [intval($search)];
```

### 🟠 LFI — `src/Controller/UploadSubscriberCsv.php:42` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches fopen with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [second-order stored->read]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/src/Controller/UploadSubscriberCsv.php
+++ b/src/Controller/UploadSubscriberCsv.php
@@ -42 +42 @@
+        // FIX: use an allowlist; validate_file($csvFile) and restrict to a known base dir
         $csvFile = fopen($_FILES['file']['tmp_name'], 'r'); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
```

### 🟠 LFI — `src/Controller/UploadSubscriberCsv.php:44` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [second-order stored->read]: taint reaches file

**Suggested fix (diff):**

```diff
--- a/src/Controller/UploadSubscriberCsv.php
+++ b/src/Controller/UploadSubscriberCsv.php
@@ -44 +44 @@
+        // FIX: use an allowlist; validate_file($_FILES['file']) and restrict to a known base dir
         if (empty(file($_FILES['file']['tmp_name']))) {
```

### 🟠 FILE_UPLOAD — `src/Controller/UploadSubscriberCsv.php:63` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [second-order stored->read]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/src/Controller/UploadSubscriberCsv.php
+++ b/src/Controller/UploadSubscriberCsv.php
@@ -63 +63 @@
+        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
         $upload_result    = wp_handle_upload($_FILES['file'], $upload_overrides);
```

### 🟡 XSS — `src/User/MobileFieldHandler/WordPressMobileFieldHandler.php:71` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/User/MobileFieldHandler/WordPressMobileFieldHandler.php
+++ b/src/User/MobileFieldHandler/WordPressMobileFieldHandler.php
@@ -71 +71 @@
+// FIX: esc_html( $args )   /* or esc_attr / wp_kses_post depending on context */
 echo Helper::loadTemplate('mobile-field-register.php', $args); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### 🟢 LFI — `src/Controller/ImportSubscriberCsv.php:30` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [second-order stored->read]: taint reaches file

**Suggested fix (diff):**

```diff
--- a/src/Controller/ImportSubscriberCsv.php
+++ b/src/Controller/ImportSubscriberCsv.php
@@ -30 +30 @@
+// FIX: use an allowlist; validate_file($data) and restrict to a known base dir
 $data        = file($destination);
```

### 🟢 PATH_TRAVERSAL — `src/Controller/ImportSubscriberCsv.php:60` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [second-order stored->read]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/src/Controller/ImportSubscriberCsv.php
+++ b/src/Controller/ImportSubscriberCsv.php
@@ -60 +60 @@
+// FIX: sanitize_file_name( basename( $destination ) ) + base-dir containment check
 unlink($destination);
```

### 🟢 LFI — `src/Helper.php:193` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $userIds)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/src/Helper.php
+++ b/src/Helper.php
@@ -193 +193 @@
+// FIX: use an allowlist; validate_file($args['include']) and restrict to a known base dir
 $args['include'] = $userIds;
```

### ⚪ XSS — `includes/templates/meta-box.php:10` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/templates/meta-box.php
+++ b/includes/templates/meta-box.php
@@ -10 +10 @@
+                // FIX: esc_html( $_GET['post'] )   /* or esc_attr / wp_kses_post depending on context */
                 <option value="0" <?php if (isset($_GET['post']) and !$forceToSend) : echo 'selected';
```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `src/Notice/AbstractNotice.php:27` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Notice/AbstractNotice.php
+++ b/src/Notice/AbstractNotice.php
@@ -27 +27 @@
+            // FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['HTTP_REFERER'], home_url() ) )
             wp_redirect(sanitize_url(wp_unslash($_SERVER['HTTP_REFERER'])));
```

---

```
======================================
Round Summary

Target:          wp-sms
Version:         7.2.5
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      9  FalsePositives(x-verified): 1
Root Cause:      $args['include'] = [intval($search)];
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
