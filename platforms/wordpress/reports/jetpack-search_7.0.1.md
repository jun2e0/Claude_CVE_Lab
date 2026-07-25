# Vulnerability Scan Report — `jetpack-search` v7.0.1

- Generated: 2026-07-25 06:30:11Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `49f18418e4dbf3e7013269ba8866e87419422e4d35a193d95c4275a24fbb050a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| 🟢 likely_true_positive_dataflow | 3 |
| ⚪ needs_review | 5 |
| ⚫ likely_false_positive | 5 |

## Findings (candidates / confirmed)

### 🟠 HEADER_INJECTION — `jetpack_vendor/automattic/jetpack-connection/legacy/class-jetpack-tracks-client.php:203` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/jetpack_vendor/automattic/jetpack-connection/legacy/class-jetpack-tracks-client.php
+++ b/jetpack_vendor/automattic/jetpack-connection/legacy/class-jetpack-tracks-client.php
@@ -203 +203 @@
+					// FIX: strip CR/LF and sanitize before header( $anon_id )
 					setcookie( 'tk_ai', $anon_id, 0, COOKIEPATH, COOKIE_DOMAIN, is_ssl(), false ); // phpcs:ignore Jetpack.Functions.SetCookie -- This is a random value and should be fine.
```

### 🟠 LFI — `jetpack_vendor/automattic/jetpack-sync/src/modules/class-plugins.php:324` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom-df, semgrep) agree tainted input reaches fopen with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/jetpack_vendor/automattic/jetpack-sync/src/modules/class-plugins.php
+++ b/jetpack_vendor/automattic/jetpack-sync/src/modules/class-plugins.php
@@ -324 +324 @@
+// FIX: use an allowlist; validate_file($file_pointer) and restrict to a known base dir
 $file_pointer = fopen( $real_file, 'w+' );
```

### 🟠 LFI — `jetpack_vendor/automattic/jetpack-sync/src/modules/class-themes.php:318` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom-df, semgrep) agree tainted input reaches fopen with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/jetpack_vendor/automattic/jetpack-sync/src/modules/class-themes.php
+++ b/jetpack_vendor/automattic/jetpack-sync/src/modules/class-themes.php
@@ -318 +318 @@
+// FIX: use an allowlist; validate_file($file_pointer) and restrict to a known base dir
 $file_pointer = fopen( $real_file, 'w+' );
```

### 🟢 SSRF — `jetpack_vendor/automattic/jetpack-connection/src/class-client.php:268` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $args/$url)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/jetpack_vendor/automattic/jetpack-connection/src/class-client.php
+++ b/jetpack_vendor/automattic/jetpack-connection/src/class-client.php
@@ -268 +268 @@
+// FIX: wp_http_validate_url( $url ) + host allowlist before the request
 return wp_remote_request( $url, $args );
```

### 🟢 SSRF — `jetpack_vendor/automattic/jetpack-connection/src/class-client.php:276` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $args/$url)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/jetpack_vendor/automattic/jetpack-connection/src/class-client.php
+++ b/jetpack_vendor/automattic/jetpack-connection/src/class-client.php
@@ -276 +276 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_request( $url, $args );
```

### 🟢 SSRF — `jetpack_vendor/automattic/jetpack-connection/src/class-client.php:313` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $args/$url)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/jetpack_vendor/automattic/jetpack-connection/src/class-client.php
+++ b/jetpack_vendor/automattic/jetpack-connection/src/class-client.php
@@ -313 +313 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response          = wp_remote_request( $url, $args );
```

### ⚪ LFI — `jetpack_vendor/automattic/jetpack-connection/src/identity-crisis/class-identity-crisis.php:931` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/jetpack_vendor/automattic/jetpack-connection/src/identity-crisis/class-identity-crisis.php
+++ b/jetpack_vendor/automattic/jetpack-connection/src/identity-crisis/class-identity-crisis.php
@@ -931 +931 @@
+		// FIX: use an allowlist; validate_file($wp_config) and restrict to a known base dir
 		$wp_config = $path ? file_get_contents( $path ) : false; // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
```

### ⚪ LFI — `jetpack_vendor/automattic/jetpack-search/src/search-blocks/class-search-blocks.php:1002` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/jetpack_vendor/automattic/jetpack-search/src/search-blocks/class-search-blocks.php
+++ b/jetpack_vendor/automattic/jetpack-search/src/search-blocks/class-search-blocks.php
@@ -1002 +1002 @@
+		// FIX: use an allowlist; validate_file($raw) and restrict to a known base dir
 		$raw = is_readable( $template_path ) ? (string) file_get_contents( $template_path ) : '';
```

### ⚪ LFI — `jetpack_vendor/automattic/jetpack-search/src/search-blocks/class-search-blocks.php:1020` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/jetpack_vendor/automattic/jetpack-search/src/search-blocks/class-search-blocks.php
+++ b/jetpack_vendor/automattic/jetpack-search/src/search-blocks/class-search-blocks.php
@@ -1020 +1020 @@
+		// FIX: use an allowlist; validate_file($raw) and restrict to a known base dir
 		$raw = is_readable( $template_path ) ? (string) file_get_contents( $template_path ) : '';
```

### ⚪ LFI — `jetpack_vendor/automattic/jetpack-search/src/search-blocks/class-search-blocks.php:1096` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/jetpack_vendor/automattic/jetpack-search/src/search-blocks/class-search-blocks.php
+++ b/jetpack_vendor/automattic/jetpack-search/src/search-blocks/class-search-blocks.php
@@ -1096 +1096 @@
+		// FIX: use an allowlist; validate_file($raw) and restrict to a known base dir
 		$raw = is_readable( $template_path ) ? (string) file_get_contents( $template_path ) : '';
```

### ⚪ LFI — `jetpack_vendor/automattic/jetpack-search/src/search-blocks/class-search-blocks.php:1667` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/jetpack_vendor/automattic/jetpack-search/src/search-blocks/class-search-blocks.php
+++ b/jetpack_vendor/automattic/jetpack-search/src/search-blocks/class-search-blocks.php
@@ -1667 +1667 @@
+		// FIX: use an allowlist; validate_file($raw) and restrict to a known base dir
 		$raw = is_readable( $template_path ) ? (string) file_get_contents( $template_path ) : '';
```

## Cross-verified false positives

### ⚫ LFI — `jetpack_vendor/automattic/jetpack-connection/legacy/class-jetpack-signature.php:103` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/jetpack_vendor/automattic/jetpack-connection/legacy/class-jetpack-signature.php
+++ b/jetpack_vendor/automattic/jetpack-connection/legacy/class-jetpack-signature.php
@@ -103 +103 @@
+			// FIX: use an allowlist; validate_file($raw_put_data) and restrict to a known base dir
 			$raw_put_data = file_get_contents( 'php://input' );
```

### ⚫ LFI — `jetpack_vendor/automattic/jetpack-connection/src/class-manager.php:554` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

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
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/jetpack_vendor/automattic/jetpack-connection/src/class-rest-authentication.php
+++ b/jetpack_vendor/automattic/jetpack-connection/src/class-rest-authentication.php
@@ -143 +143 @@
+			// FIX: use an allowlist; validate_file($_SERVER['REQUEST_METHOD']) and restrict to a known base dir
 			if ( 'POST' !== $_SERVER['REQUEST_METHOD'] && ! empty( file_get_contents( 'php://input' ) ) ) {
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

Target:          jetpack-search
Version:         7.0.1
Finding:         header_injection via setcookie
Status:          likely_true_positive
Candidates:      11  FalsePositives(x-verified): 5
Root Cause:      setcookie( 'tk_ai', $anon_id, 0, COOKIEPATH, COOKIE_DOMAIN, is_ssl(), false ); /
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
