# Vulnerability Scan Report — `all-in-one-wp-migration` v7.106

- Generated: 2026-07-17 02:22:09Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7be5a827ceb63cb6a3cf1890cc778207d7163dc2ff7a5e6c2ee34866b2b3364d`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 4 |
| ⚪ needs_review | 4 |

> Knowledge base has 8 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟡 XSS — `lib/controller/class-ai1wm-backups-controller.php:393` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/controller/class-ai1wm-backups-controller.php
+++ b/lib/controller/class-ai1wm-backups-controller.php
@@ -393 +393 @@
+// FIX: esc_html( $file_buffer )   /* or esc_attr / wp_kses_post depending on context */
 echo $file_buffer;
```

### 🟡 XSS — `lib/controller/class-ai1wm-backups-controller.php:432` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/controller/class-ai1wm-backups-controller.php
+++ b/lib/controller/class-ai1wm-backups-controller.php
@@ -432 +432 @@
+// FIX: esc_html( $file_buffer )   /* or esc_attr / wp_kses_post depending on context */
 echo $file_buffer;
```

### 🟡 SSRF — `lib/controller/class-ai1wm-export-controller.php:143` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/controller/class-ai1wm-export-controller.php
+++ b/lib/controller/class-ai1wm-export-controller.php
@@ -143 +143 @@
+// FIX: wp_http_validate_url( $input ) + host allowlist before the request
 wp_remote_request(
```

### 🟡 SSRF — `lib/controller/class-ai1wm-import-controller.php:171` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/controller/class-ai1wm-import-controller.php
+++ b/lib/controller/class-ai1wm-import-controller.php
@@ -171 +171 @@
+// FIX: wp_http_validate_url( $input ) + host allowlist before the request
 wp_remote_request(
```

### ⚪ RCE — `lib/controller/class-ai1wm-export-controller.php:84` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/controller/class-ai1wm-export-controller.php
+++ b/lib/controller/class-ai1wm-export-controller.php
@@ -84 +84 @@
+							// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $params ) + allowlist
 							$params = call_user_func_array( $hook['function'], array( $params ) );
```

### ⚪ RCE — `lib/controller/class-ai1wm-import-controller.php:84` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/controller/class-ai1wm-import-controller.php
+++ b/lib/controller/class-ai1wm-import-controller.php
@@ -84 +84 @@
+							// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $params ) + allowlist
 							$params = call_user_func_array( $hook['function'], array( $params ) );
```

### ⚪ OPEN_REDIRECT — `lib/controller/class-ai1wm-rest-controller.php:610` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/controller/class-ai1wm-rest-controller.php
+++ b/lib/controller/class-ai1wm-rest-controller.php
@@ -610 +610 @@
+		// FIX: wp_safe_redirect( wp_validate_redirect( $response, home_url() ) )
 		$response->header( 'Location', rest_url( self::REST_NAMESPACE . '/imports/' . $job_id ) );
```

### ⚪ HEADER_INJECTION — `lib/controller/class-ai1wm-rest-controller.php:610` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/controller/class-ai1wm-rest-controller.php
+++ b/lib/controller/class-ai1wm-rest-controller.php
@@ -610 +610 @@
+		// FIX: strip CR/LF and sanitize before header( $response )
 		$response->header( 'Location', rest_url( self::REST_NAMESPACE . '/imports/' . $job_id ) );
```

---

```
======================================
Round Summary

Target:          all-in-one-wp-migration
Version:         7.106
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      8  FalsePositives(x-verified): 0
Root Cause:      echo $file_buffer;
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
