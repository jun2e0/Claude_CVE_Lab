# Vulnerability Scan Report — `seo-by-rank-math` v1.0.274.1

- Generated: 2026-07-17 02:24:43Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `91ddbbb33e50ee1e889b3cc22f8c62f1fd4e17a7ca76b2eeef49d610ecf008bf`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| ⚪ needs_review | 3 |

> Knowledge base has 5 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟡 SQLI — `includes/modules/analytics/class-objects.php:96` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/modules/analytics/class-objects.php
+++ b/includes/modules/analytics/class-objects.php
@@ -96 +96 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $pages )   /* never interpolate raw */
 $pages = DB_Helper::get_results(
```

### 🟡 SQLI — `includes/modules/analytics/class-objects.php:106` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/modules/analytics/class-objects.php
+++ b/includes/modules/analytics/class-objects.php
@@ -106 +106 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $total_rows )   /* never interpolate raw */
 $total_rows = DB_Helper::get_var(
```

### ⚪ FILE_UPLOAD — `includes/helpers/class-wordpress.php:790` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/class-wordpress.php
+++ b/includes/helpers/class-wordpress.php
@@ -790 +790 @@
+			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 			$file = wp_handle_upload( $_FILES['import-me'], [ 'test_form' => false ] );
```

### ⚪ RCE — `includes/modules/ai-visibility/Api/class-brands-controller.php:454` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/modules/ai-visibility/Api/class-brands-controller.php
+++ b/includes/modules/ai-visibility/Api/class-brands-controller.php
@@ -454 +454 @@
+				// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $body[ $field ] ) + allowlist
 				$body[ $field ] = call_user_func( $sanitizer, $value );
```

### ⚪ LFI — `includes/modules/schema/class-jsonld.php:77` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/modules/schema/class-jsonld.php
+++ b/includes/modules/schema/class-jsonld.php
@@ -77 +77 @@
+		// FIX: use an allowlist; validate_file($schema) and restrict to a known base dir
 		$schema    = \json_decode( file_get_contents( 'php://input' ), true );
```

---

```
======================================
Round Summary

Target:          seo-by-rank-math
Version:         1.0.274.1
Finding:         sqli via rt-wp-sqli-wpdb
Status:          likely_true_positive_semgrep
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      $pages = DB_Helper::get_results(
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
