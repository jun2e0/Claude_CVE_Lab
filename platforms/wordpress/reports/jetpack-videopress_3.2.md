# Vulnerability Scan Report — `jetpack-videopress` v3.2

- Generated: 2026-08-06 04:42:47Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7ee0a175534d8c8bec379961865a0c6508b76fde3a7e5473b00a15aef60989de`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 21 |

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

### ⚫ OPTIONS_WRITE — `jetpack_vendor/automattic/jetpack-my-jetpack/src/class-rest-recommendations-evaluation.php:127` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('jetpack_vendor'), not plugin-authored attack surface. 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/jetpack_vendor/automattic/jetpack-my-jetpack/src/class-rest-recommendations-evaluation.php
+++ b/jetpack_vendor/automattic/jetpack-my-jetpack/src/class-rest-recommendations-evaluation.php
@@ -127 +127 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		\Jetpack_Options::update_option( 'recommendations_evaluation', $json['recommendations'] );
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

### ⚫ OPTIONS_WRITE — `jetpack_vendor/automattic/jetpack-videopress/src/class-videopress-rest-api-v1-settings.php:134` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('jetpack_vendor'), not plugin-authored attack surface. 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/jetpack_vendor/automattic/jetpack-videopress/src/class-videopress-rest-api-v1-settings.php
+++ b/jetpack_vendor/automattic/jetpack-videopress/src/class-videopress-rest-api-v1-settings.php
@@ -134 +134 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'videopress_private_enabled_for_site', $private_for_site );
```

### ⚫ OPTIONS_WRITE — `jetpack_vendor/automattic/jetpack-videopress/src/class-videopress-rest-api-v1-settings.php:138` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('jetpack_vendor'), not plugin-authored attack surface. 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/jetpack_vendor/automattic/jetpack-videopress/src/class-videopress-rest-api-v1-settings.php
+++ b/jetpack_vendor/automattic/jetpack-videopress/src/class-videopress-rest-api-v1-settings.php
@@ -138 +138 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'videopress_auto_subtitles_disabled', $auto_subtitles_disabled );
```

### ⚫ OPTIONS_WRITE — `jetpack_vendor/automattic/jetpack-connection/legacy/class-jetpack-options.php:319` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('jetpack_vendor'), not plugin-authored attack surface. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $value)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/jetpack_vendor/automattic/jetpack-connection/legacy/class-jetpack-options.php
+++ b/jetpack_vendor/automattic/jetpack-connection/legacy/class-jetpack-options.php
@@ -319 +319 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 return update_option( self::$grouped_options[ $group ], $options );
```

### ⚫ OPTIONS_WRITE — `jetpack_vendor/automattic/jetpack-connection/legacy/class-jetpack-options.php:344` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_site_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('jetpack_vendor'), not plugin-authored attack surface. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $value)]: taint reaches update_site_option

**Suggested fix (diff):**

```diff
--- a/jetpack_vendor/automattic/jetpack-connection/legacy/class-jetpack-options.php
+++ b/jetpack_vendor/automattic/jetpack-connection/legacy/class-jetpack-options.php
@@ -344 +344 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 return update_site_option( "jetpack_$name", $value );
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

### ⚫ OPTIONS_WRITE — `jetpack_vendor/automattic/jetpack-sync/src/class-replicastore.php:546` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('jetpack_vendor'), not plugin-authored attack surface. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $value)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/jetpack_vendor/automattic/jetpack-sync/src/class-replicastore.php
+++ b/jetpack_vendor/automattic/jetpack-sync/src/class-replicastore.php
@@ -546 +546 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 return update_option( $option, $value );
```

### ⚫ OPTIONS_WRITE — `jetpack_vendor/automattic/jetpack-sync/src/class-replicastore.php:886` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('jetpack_vendor'), not plugin-authored attack surface. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $value)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/jetpack_vendor/automattic/jetpack-sync/src/class-replicastore.php
+++ b/jetpack_vendor/automattic/jetpack-sync/src/class-replicastore.php
@@ -886 +886 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 return update_option( 'jetpack_network_' . $option, $value );
```

### ⚫ SSRF — `jetpack_vendor/automattic/jetpack-videopress/src/tus/class-tus-client.php:778` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('jetpack_vendor'), not plugin-authored attack surface. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $url)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/jetpack_vendor/automattic/jetpack-videopress/src/tus/class-tus-client.php
+++ b/jetpack_vendor/automattic/jetpack-videopress/src/tus/class-tus-client.php
@@ -778 +778 @@
+// FIX: wp_http_validate_url( $url ) + host allowlist before the request
 return wp_remote_request( $url, $args );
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

### ⚫ BROKEN_ACCESS_CONTROL — `jetpack_vendor\automattic\jetpack-explat\src\class-rest-controller.php:96` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `REST static::$namespace assignments -> get_assignments`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('jetpack_vendor'), not plugin-authored attack surface. engine8 sweep: entry point REST static::$namespace assignments reaches get_assignments() with NO authorization guard, and that path touches is_user_connected() -> get_access_token() -> credential option. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          jetpack-videopress
Version:         3.2
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 21
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
