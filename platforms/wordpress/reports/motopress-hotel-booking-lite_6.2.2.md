# Vulnerability Scan Report — `motopress-hotel-booking-lite` v6.2.2

- Generated: 2026-07-25 10:02:00Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5130a32c653cbb823a3b501531764d661f067f33e58b50948890708deb50f90a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 4 |
| 🟢 likely_true_positive_dataflow | 4 |
| ⚪ needs_review | 2 |

## Findings (candidates / confirmed)

### 🟠 LFI — `includes/advanced/api/controllers/v1/delete-blocks-controller.php:67` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/advanced/api/controllers/v1/delete-blocks-controller.php
+++ b/includes/advanced/api/controllers/v1/delete-blocks-controller.php
@@ -67 +67 @@
+				// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 				'include'  => $request->get_param( 'block_ids' ),
```

### 🟡 XSS — `includes/admin/blocks-list-table.php:71` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/blocks-list-table.php
+++ b/includes/admin/blocks-list-table.php
@@ -71 +71 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo mphb_tmpl_admin_notice(
```

### 🟡 LFI — `includes/csv/csv-export-handler.php:70` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/csv/csv-export-handler.php
+++ b/includes/csv/csv-export-handler.php
@@ -70 +70 @@
+// FIX: use an allowlist; validate_file($content) and restrict to a known base dir
 $content = @file_get_contents( $filePath );
```

### 🟡 SSRF — `includes/libraries/edd-plugin-updater/edd-plugin-updater.php:438` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/libraries/edd-plugin-updater/edd-plugin-updater.php
+++ b/includes/libraries/edd-plugin-updater/edd-plugin-updater.php
@@ -438 +438 @@
+// FIX: wp_http_validate_url( $request ) + host allowlist before the request
 $request = wp_remote_post(
```

### 🟡 DESERIALIZE — `includes/libraries/edd-plugin-updater/edd-plugin-updater.php:452` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/libraries/edd-plugin-updater/edd-plugin-updater.php
+++ b/includes/libraries/edd-plugin-updater/edd-plugin-updater.php
@@ -452 +452 @@
+// FIX: json_decode($version_info) OR unserialize($version_info, ['allowed_classes' => false])
 $version_info->sections = maybe_unserialize( $version_info->sections );
```

### 🟢 HEADER_INJECTION — `functions.php:81` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [interprocedural (param $value)]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/functions.php
+++ b/functions.php
@@ -81 +81 @@
+// FIX: strip CR/LF and sanitize before header( $name )
 setcookie( $name, $value, [
```

### 🟢 HEADER_INJECTION — `functions.php:90` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [interprocedural (param $value)]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/functions.php
+++ b/functions.php
@@ -90 +90 @@
+// FIX: strip CR/LF and sanitize before header( $name )
 setcookie( $name, $value, [
```

### 🟢 OPEN_REDIRECT — `includes/admin/blocks-list-table.php:481` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/includes/admin/blocks-list-table.php
+++ b/includes/admin/blocks-list-table.php
@@ -481 +481 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $isRedirecting, home_url() ) )
 $isRedirecting = wp_redirect( $redirectUrl );
```

### 🟢 OPEN_REDIRECT — `includes/user-actions/booking-cancellation-action.php:201` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/includes/user-actions/booking-cancellation-action.php
+++ b/includes/user-actions/booking-cancellation-action.php
@@ -201 +201 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $redirectUrl, home_url() ) )
 wp_redirect( $redirectUrl );
```

### ⚪ OPEN_REDIRECT — `includes/advanced/api/controllers/abstract-rest-terms-controller.php:483` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/advanced/api/controllers/abstract-rest-terms-controller.php
+++ b/includes/advanced/api/controllers/abstract-rest-terms-controller.php
@@ -483 +483 @@
+		// FIX: wp_safe_redirect( wp_validate_redirect( $response, home_url() ) )
 		$response->header( 'Location', rest_url( $base . '/' . $term->term_id ) );
```

### ⚪ HEADER_INJECTION — `includes/advanced/api/controllers/abstract-rest-terms-controller.php:483` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/advanced/api/controllers/abstract-rest-terms-controller.php
+++ b/includes/advanced/api/controllers/abstract-rest-terms-controller.php
@@ -483 +483 @@
+		// FIX: strip CR/LF and sanitize before header( $response )
 		$response->header( 'Location', rest_url( $base . '/' . $term->term_id ) );
```

---

```
======================================
Round Summary

Target:          motopress-hotel-booking-lite
Version:         6.2.2
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      11  FalsePositives(x-verified): 0
Root Cause:      'include'  => $request->get_param( 'block_ids' ),
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
