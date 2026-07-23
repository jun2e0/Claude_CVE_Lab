# Vulnerability Scan Report — `automattic-for-agencies-client` v0.8.0

- Generated: 2026-07-23 08:07:49Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2fb416eb9b35cde4037105a1284ce736904683cc52eddcc10b1cba7cd0cfbeae`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 5 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 3 |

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

### 🟢 LFI — `jetpack_vendor/automattic/jetpack-sync/src/modules/class-plugins.php:324` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/jetpack_vendor/automattic/jetpack-sync/src/modules/class-plugins.php
+++ b/jetpack_vendor/automattic/jetpack-sync/src/modules/class-plugins.php
@@ -324 +324 @@
+// FIX: use an allowlist; validate_file($file_pointer) and restrict to a known base dir
 $file_pointer = fopen( $real_file, 'w+' );
```

### 🟢 LFI — `jetpack_vendor/automattic/jetpack-sync/src/modules/class-themes.php:318` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/jetpack_vendor/automattic/jetpack-sync/src/modules/class-themes.php
+++ b/jetpack_vendor/automattic/jetpack-sync/src/modules/class-themes.php
@@ -318 +318 @@
+// FIX: use an allowlist; validate_file($file_pointer) and restrict to a known base dir
 $file_pointer = fopen( $real_file, 'w+' );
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

### ⚫ LFI — `jetpack_vendor/automattic/jetpack-connection/src/class-manager.php:549` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/jetpack_vendor/automattic/jetpack-connection/src/class-manager.php
+++ b/jetpack_vendor/automattic/jetpack-connection/src/class-manager.php
@@ -549 +549 @@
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

---

```
======================================
Round Summary

Target:          automattic-for-agencies-client
Version:         0.8.0
Finding:         header_injection via setcookie
Status:          likely_true_positive
Candidates:      7  FalsePositives(x-verified): 3
Root Cause:      setcookie( 'tk_ai', $anon_id, 0, COOKIEPATH, COOKIE_DOMAIN, is_ssl(), false ); /
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
