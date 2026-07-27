# Vulnerability Scan Report — `majestic-support` v1.2.0

- Generated: 2026-07-27 10:19:12Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5ee71a778f23e2aa28a5dac44fa9248e4f707ed12aae09453830bb9f76af752a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 6 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟡 FILE_UPLOAD — `includes/classes/uploads.php:353` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-file-upload`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/classes/uploads.php
+++ b/includes/classes/uploads.php
@@ -353 +353 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $MJTC_result = wp_handle_upload($MJTC_file, array('test_form' => false));
```

### 🟡 FILE_UPLOAD — `includes/classes/uploads.php:405` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-file-upload`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/classes/uploads.php
+++ b/includes/classes/uploads.php
@@ -405 +405 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $MJTC_result = wp_handle_upload($MJTC_file, array('test_form' => false));
```

### 🟡 FILE_UPLOAD — `includes/classes/uploads.php:459` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-file-upload`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/classes/uploads.php
+++ b/includes/classes/uploads.php
@@ -459 +459 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $MJTC_result = wp_handle_upload($MJTC_file, array('test_form' => false));
```

### 🟡 FILE_UPLOAD — `includes/classes/uploads.php:516` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-file-upload`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/classes/uploads.php
+++ b/includes/classes/uploads.php
@@ -516 +516 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $MJTC_result = wp_handle_upload($MJTC_file, array('test_form' => false));
```

### 🟡 FILE_UPLOAD — `includes/classes/uploads.php:569` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-file-upload`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/classes/uploads.php
+++ b/includes/classes/uploads.php
@@ -569 +569 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $MJTC_result = wp_handle_upload($MJTC_file, array('test_form' => false));
```

### 🟡 SQLI — `modules/ticket/model.php:2762` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/modules/ticket/model.php
+++ b/modules/ticket/model.php
@@ -2762 +2762 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $MJTC_ticketid )   /* never interpolate raw */
 $MJTC_ticketid = majesticsupport::$_db->get_var($MJTC_query);
```

## Cross-verified false positives

### ⚫ FILE_UPLOAD — `modules/configuration/model.php:294` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-file-upload`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/modules/configuration/model.php
+++ b/modules/configuration/model.php
@@ -294 +294 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $MJTC_result = wp_handle_upload($MJTC_file, array('test_form' => false));
```

### ⚫ SSRF — `includes/recaptchalib.php:16` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $MJTC_grresponse)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/recaptchalib.php
+++ b/includes/recaptchalib.php
@@ -16 +16 @@
+// FIX: wp_http_validate_url( $MJTC_response ) + host allowlist before the request
 $MJTC_response = wp_remote_post( $MJTC_google_url, array('body' => $MJTC_post_data,'timeout'=>7,'sslverify'=>true));
```

---

```
======================================
Round Summary

Target:          majestic-support
Version:         1.2.0
Finding:         file_upload via rt-wp-file-upload
Status:          likely_true_positive_semgrep
Candidates:      6  FalsePositives(x-verified): 2
Root Cause:      $MJTC_result = wp_handle_upload($MJTC_file, array('test_form' => false));
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
