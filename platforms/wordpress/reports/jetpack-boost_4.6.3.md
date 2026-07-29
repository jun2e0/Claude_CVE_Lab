# Vulnerability Scan Report — `jetpack-boost` v4.6.3

- Generated: 2026-07-29 11:55:32Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `669551a5a17eefe02a7c85c36901880ac5e727ab404af57c2273528a122c5f9c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 6 |
| ⚫ likely_false_positive | 13 |

## Findings (candidates / confirmed)

### 🟠 XSS — `app/lib/minify/functions-service-fallback.php:73` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/app/lib/minify/functions-service-fallback.php
+++ b/app/lib/minify/functions-service-fallback.php
@@ -73 +73 @@
+// FIX: esc_html( $cache_file )   /* or esc_attr / wp_kses_post depending on context */
 echo file_get_contents( $cache_file ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped, WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- We need to trust this unfortunately.
```

### 🟢 LFI — `app/lib/minify/functions-service-fallback.php:54` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/app/lib/minify/functions-service-fallback.php
+++ b/app/lib/minify/functions-service-fallback.php
@@ -54 +54 @@
+// FIX: use an allowlist; validate_file($meta) and restrict to a known base dir
 $meta = json_decode( file_get_contents( $cache_file_meta ), true );
```

### 🟢 LFI — `app/lib/minify/functions-service-fallback.php:63` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/app/lib/minify/functions-service-fallback.php
+++ b/app/lib/minify/functions-service-fallback.php
@@ -63 +63 @@
+// FIX: use an allowlist; validate_file($etag) and restrict to a known base dir
 $etag = '"' . md5( file_get_contents( $cache_file ) ) . '"';
```

### 🟢 HEADER_INJECTION — `app/lib/minify/functions-service-fallback.php:71` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/app/lib/minify/functions-service-fallback.php
+++ b/app/lib/minify/functions-service-fallback.php
@@ -71 +71 @@
+// FIX: strip CR/LF and sanitize before header( $etag )
 header( 'ETag: ' . $etag );
```

### 🟢 LFI — `app/lib/minify/functions-service-fallback.php:73` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/app/lib/minify/functions-service-fallback.php
+++ b/app/lib/minify/functions-service-fallback.php
@@ -73 +73 @@
+// FIX: use an allowlist; validate_file($cache_file) and restrict to a known base dir
 echo file_get_contents( $cache_file ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped, WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- We need to trust this unfortunately.
```

### 🟢 PATH_TRAVERSAL — `app/lib/minify/functions-service-fallback.php:99` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/app/lib/minify/functions-service-fallback.php
+++ b/app/lib/minify/functions-service-fallback.php
@@ -99 +99 @@
+// FIX: sanitize_file_name( basename( $cache_file ) ) + base-dir containment check
 file_put_contents( $cache_file, $content );
```

### 🟢 LFI — `app/lib/minify/functions-service-fallback.php:208` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/app/lib/minify/functions-service-fallback.php
+++ b/app/lib/minify/functions-service-fallback.php
@@ -208 +208 @@
+// FIX: use an allowlist; validate_file($buf) and restrict to a known base dir
 $buf = file_get_contents( $fullpath );
```

## Cross-verified false positives

### ⚫ LFI — `jetpack_vendor/automattic/jetpack-connection/legacy/class-jetpack-signature.php:103` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('jetpack_vendor'), not plugin-authored attack surface. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/jetpack_vendor/automattic/jetpack-connection/legacy/class-jetpack-signature.php
+++ b/jetpack_vendor/automattic/jetpack-connection/legacy/class-jetpack-signature.php
@@ -103 +103 @@
+			// FIX: use an allowlist; validate_file($raw_put_data) and restrict to a known base dir
 			$raw_put_data = file_get_contents( 'php://input' );
```

### ⚫ HEADER_INJECTION — `jetpack_vendor/automattic/jetpack-connection/legacy/class-jetpack-tracks-client.php:203` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('jetpack_vendor'), not plugin-authored attack surface. 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/jetpack_vendor/automattic/jetpack-connection/legacy/class-jetpack-tracks-client.php
+++ b/jetpack_vendor/automattic/jetpack-connection/legacy/class-jetpack-tracks-client.php
@@ -203 +203 @@
+					// FIX: strip CR/LF and sanitize before header( $anon_id )
 					setcookie( 'tk_ai', $anon_id, 0, COOKIEPATH, COOKIE_DOMAIN, is_ssl(), false ); // phpcs:ignore Jetpack.Functions.SetCookie -- This is a random value and should be fine.
```

### ⚫ LFI — `jetpack_vendor/automattic/jetpack-connection/src/class-manager.php:554` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('jetpack_vendor'), not plugin-authored attack surface. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/jetpack_vendor/automattic/jetpack-connection/src/class-manager.php
+++ b/jetpack_vendor/automattic/jetpack-connection/src/class-manager.php
@@ -554 +554 @@
+			// FIX: use an allowlist; validate_file($body) and restrict to a known base dir
 			$body = file_get_contents( 'php://input' );
```

### ⚫ LFI — `jetpack_vendor/automattic/jetpack-connection/src/class-rest-authentication.php:143` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('jetpack_vendor'), not plugin-authored attack surface. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/jetpack_vendor/automattic/jetpack-connection/src/class-rest-authentication.php
+++ b/jetpack_vendor/automattic/jetpack-connection/src/class-rest-authentication.php
@@ -143 +143 @@
+			// FIX: use an allowlist; validate_file($_SERVER['REQUEST_METHOD']) and restrict to a known base dir
 			if ( 'POST' !== $_SERVER['REQUEST_METHOD'] && ! empty( file_get_contents( 'php://input' ) ) ) {
```

### ⚫ LFI — `jetpack_vendor/automattic/jetpack-sync/src/modules/class-plugins.php:324` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('jetpack_vendor'), not plugin-authored attack surface. 2 independent engines (custom-df, semgrep) agree tainted input reaches fopen with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/jetpack_vendor/automattic/jetpack-sync/src/modules/class-plugins.php
+++ b/jetpack_vendor/automattic/jetpack-sync/src/modules/class-plugins.php
@@ -324 +324 @@
+// FIX: use an allowlist; validate_file($file_pointer) and restrict to a known base dir
 $file_pointer = fopen( $real_file, 'w+' );
```

### ⚫ LFI — `jetpack_vendor/automattic/jetpack-sync/src/modules/class-themes.php:318` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('jetpack_vendor'), not plugin-authored attack surface. 2 independent engines (custom-df, semgrep) agree tainted input reaches fopen with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/jetpack_vendor/automattic/jetpack-sync/src/modules/class-themes.php
+++ b/jetpack_vendor/automattic/jetpack-sync/src/modules/class-themes.php
@@ -318 +318 @@
+// FIX: use an allowlist; validate_file($file_pointer) and restrict to a known base dir
 $file_pointer = fopen( $real_file, 'w+' );
```

### ⚫ SSRF — `jetpack_vendor/automattic/jetpack-connection/src/class-client.php:268` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('jetpack_vendor'), not plugin-authored attack surface. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $args/$url)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/jetpack_vendor/automattic/jetpack-connection/src/class-client.php
+++ b/jetpack_vendor/automattic/jetpack-connection/src/class-client.php
@@ -268 +268 @@
+// FIX: wp_http_validate_url( $url ) + host allowlist before the request
 return wp_remote_request( $url, $args );
```

### ⚫ SSRF — `jetpack_vendor/automattic/jetpack-connection/src/class-client.php:276` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('jetpack_vendor'), not plugin-authored attack surface. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $args/$url)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/jetpack_vendor/automattic/jetpack-connection/src/class-client.php
+++ b/jetpack_vendor/automattic/jetpack-connection/src/class-client.php
@@ -276 +276 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_request( $url, $args );
```

### ⚫ SSRF — `jetpack_vendor/automattic/jetpack-connection/src/class-client.php:313` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('jetpack_vendor'), not plugin-authored attack surface. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $args/$url)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/jetpack_vendor/automattic/jetpack-connection/src/class-client.php
+++ b/jetpack_vendor/automattic/jetpack-connection/src/class-client.php
@@ -313 +313 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response          = wp_remote_request( $url, $args );
```

### ⚫ LFI — `jetpack_vendor/automattic/jetpack-wp-js-data-sync/src/class-registry.php:67` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('jetpack_vendor'), not plugin-authored attack surface. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $key)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/jetpack_vendor/automattic/jetpack-wp-js-data-sync/src/class-registry.php
+++ b/jetpack_vendor/automattic/jetpack-wp-js-data-sync/src/class-registry.php
@@ -67 +67 @@
+// FIX: use an allowlist; validate_file($key) and restrict to a known base dir
 error_log( "Invalid key '$key'. Keys should only include alphanumeric characters and underscores." );
```

### ⚫ LFI — `jetpack_vendor/automattic/jetpack-connection/src/identity-crisis/class-identity-crisis.php:931` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('jetpack_vendor'), not plugin-authored attack surface. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/jetpack_vendor/automattic/jetpack-connection/src/identity-crisis/class-identity-crisis.php
+++ b/jetpack_vendor/automattic/jetpack-connection/src/identity-crisis/class-identity-crisis.php
@@ -931 +931 @@
+		// FIX: use an allowlist; validate_file($wp_config) and restrict to a known base dir
 		$wp_config = $path ? file_get_contents( $path ) : false; // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
```

### ⚫ XSS — `jetpack_vendor/automattic/jetpack-jitm/src/class-jitm.php:328` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/jetpack_vendor/automattic/jetpack-jitm/src/class-jitm.php
+++ b/jetpack_vendor/automattic/jetpack-jitm/src/class-jitm.php
@@ -328 +328 @@
+			// FIX: esc_html( $query_string )   /* or esc_attr / wp_kses_post depending on context */
 			data-query="<?php echo urlencode_deep( $query_string ); ?>"
```

### ⚫ XSS — `jetpack_vendor/automattic/jetpack-jitm/src/class-jitm.php:329` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/jetpack_vendor/automattic/jetpack-jitm/src/class-jitm.php
+++ b/jetpack_vendor/automattic/jetpack-jitm/src/class-jitm.php
@@ -329 +329 @@
+			// FIX: esc_html( $current_screen )   /* or esc_attr / wp_kses_post depending on context */
 			data-redirect="<?php echo urlencode_deep( $current_screen ); ?>"
```

---

```
======================================
Round Summary

Target:          jetpack-boost
Version:         4.6.3
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      7  FalsePositives(x-verified): 13
Root Cause:      echo file_get_contents( $cache_file ); // phpcs:ignore WordPress.Security.Escape
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
