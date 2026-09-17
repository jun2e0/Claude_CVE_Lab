# Vulnerability Scan Report — `wpmake-advance-user-avatar` v2.1.0

- Generated: 2026-09-17 11:24:53Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `af10aa6303227671a9bd698356c5557c6dfe230da9524e9552461976c17ccfa6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 9 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `includes/Admin/WelcomeScreen.php:425` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Admin/WelcomeScreen.php
+++ b/includes/Admin/WelcomeScreen.php
@@ -425 +425 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

### 🟢 FILE_DELETE — `includes/Admin/UserProfile.php:305` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_delete_attachment`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [multi-hop]: taint reaches wp_delete_attachment

**Suggested fix (diff):**

```diff
--- a/includes/Admin/UserProfile.php
+++ b/includes/Admin/UserProfile.php
@@ -305 +305 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 wp_delete_attachment( $attachment_id, true );
```

### 🟢 FILE_UPLOAD — `includes/Ajax.php:395` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [interprocedural (param $file)]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/includes/Ajax.php
+++ b/includes/Ajax.php
@@ -395 +395 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $uploaded = wp_handle_upload( $file, $overrides );
```

### 🟢 FILE_DELETE — `includes/Ajax.php:424` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_delete_file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [interprocedural (param $file)]: taint reaches wp_delete_file

**Suggested fix (diff):**

```diff
--- a/includes/Ajax.php
+++ b/includes/Ajax.php
@@ -424 +424 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 wp_delete_file( $file_path );
```

### 🟢 FILE_DELETE — `includes/Ajax.php:436` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_delete_file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [interprocedural (param $file)]: taint reaches wp_delete_file

**Suggested fix (diff):**

```diff
--- a/includes/Ajax.php
+++ b/includes/Ajax.php
@@ -436 +436 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 wp_delete_file( $file_path );
```

### 🟢 FILE_DELETE — `includes/Ajax.php:451` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_delete_file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [interprocedural (param $file)]: taint reaches wp_delete_file

**Suggested fix (diff):**

```diff
--- a/includes/Ajax.php
+++ b/includes/Ajax.php
@@ -451 +451 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 wp_delete_file( $file_path );
```

### 🟢 FILE_DELETE — `includes/Ajax.php:458` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_delete_file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [interprocedural (param $file)]: taint reaches wp_delete_file

**Suggested fix (diff):**

```diff
--- a/includes/Ajax.php
+++ b/includes/Ajax.php
@@ -458 +458 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 wp_delete_file( $file_path );
```

### 🟢 FILE_UPLOAD — `includes/Ajax.php:484` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_insert_attachment`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [interprocedural (param $file)]: taint reaches wp_insert_attachment

**Suggested fix (diff):**

```diff
--- a/includes/Ajax.php
+++ b/includes/Ajax.php
@@ -484 +484 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $attachment_id = wp_insert_attachment( $attachment, $file_path );
```

### 🟢 FILE_DELETE — `includes/Ajax.php:487` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_delete_file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [interprocedural (param $file)]: taint reaches wp_delete_file

**Suggested fix (diff):**

```diff
--- a/includes/Ajax.php
+++ b/includes/Ajax.php
@@ -487 +487 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 wp_delete_file( $file_path );
```

### 🟢 FILE_DELETE — `includes/Ajax.php:560` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_delete_attachment`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [multi-hop]: taint reaches wp_delete_attachment

**Suggested fix (diff):**

```diff
--- a/includes/Ajax.php
+++ b/includes/Ajax.php
@@ -560 +560 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 wp_delete_attachment( $attachment_id, true );
```

---

```
======================================
Round Summary

Target:          wpmake-advance-user-avatar
Version:         2.1.0
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      10  FalsePositives(x-verified): 0
Root Cause:      $response = wp_remote_post(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
