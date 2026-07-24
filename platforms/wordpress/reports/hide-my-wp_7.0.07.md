# Vulnerability Scan Report — `hide-my-wp` v7.0.07

- Generated: 2026-07-24 11:07:57Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `429a31eaa42a20afee918e70a22b8b98fdb5b14732ee66f6bd2bfd31db4bffb1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 6 |

## Findings (candidates / confirmed)

### ⚪ SSRF — `models/Files.php:564` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Files.php
+++ b/models/Files.php
@@ -564 +564 @@
+		// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 		$response = wp_remote_post( $url, $options );
```

### ⚪ SSRF — `models/Files.php:602` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Files.php
+++ b/models/Files.php
@@ -602 +602 @@
+		// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 		$response = wp_remote_get( $url, $options );
```

## Cross-verified false positives

### ⚫ XSS — `controllers/Settings.php:896` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/controllers/Settings.php
+++ b/controllers/Settings.php
@@ -896 +896 @@
+					// FIX: esc_html( $options )   /* or esc_attr / wp_kses_post depending on context */
 					echo base64_encode( wp_json_encode( HMWP_Classes_Tools::$options ) ); //phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### ⚫ XSS — `controllers/Settings.php:898` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/controllers/Settings.php
+++ b/controllers/Settings.php
@@ -898 +898 @@
+					// FIX: esc_html( $options )   /* or esc_attr / wp_kses_post depending on context */
 					echo wp_json_encode( HMWP_Classes_Tools::$options );
```

### ⚫ XSS — `models/Rewrite.php:2336` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/models/Rewrite.php
+++ b/models/Rewrite.php
@@ -2336 +2336 @@
+			// FIX: esc_html( $language )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<html lang="' . esc_attr( $language ) . '"><meta<head><title>' . esc_html__( '404 Not Found', 'hide-my-wp' ) . '</title></head><body><h1>' . esc_html__( 'Page Not Found', 'hide-my-wp' ) . '</h1><p>' . sprintf( esc_html__( 'The requested URL %1$s was not found on this server.', 'hide-my-wp' ), ( isset( $_SERVER['REQUEST_URI'] ) ? esc_url( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '' ) ) . ' </p></body></html>'; //phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
```

### ⚫ XSS — `models/Rewrite.php:2376` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/models/Rewrite.php
+++ b/models/Rewrite.php
@@ -2376 +2376 @@
+			// FIX: esc_html( $language )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<html lang="' . esc_attr( $language ) . '"><meta<head><title>' . esc_html__( '403 Forbidden', 'hide-my-wp' ) . '</title></head><body><h1>' . esc_html__( 'Forbidden', 'hide-my-wp' ) . '</h1><p>' . sprintf( esc_html__( 'You don\'t have the permission to access %1$s on this server.', 'hide-my-wp' ), ( isset( $_SERVER['REQUEST_URI'] ) ? esc_url( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '' ) ) . ' </p></body></html>'; //phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
```

### ⚫ XSS — `view/wplogin/footer.php:106` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/view/wplogin/footer.php
+++ b/view/wplogin/footer.php
@@ -106 +106 @@
+                        // FIX: esc_html( $_GET['redirect_to'] )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="hidden" name="redirect_to" value="<?php echo sanitize_url( $_GET['redirect_to'] ); //phpcs:ignore?>" />
```

### ⚫ XSS — `view/wplogin/footer.php:110` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/view/wplogin/footer.php
+++ b/view/wplogin/footer.php
@@ -110 +110 @@
+                        // FIX: esc_html( $_GET['action'] )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="hidden" name="action" value="<?php echo esc_attr( $_GET['action'] );  //phpcs:ignore ?>" />
```

---

```
======================================
Round Summary

Target:          hide-my-wp
Version:         7.0.07
Finding:         ssrf via wp_remote
Status:          needs_review
Candidates:      2  FalsePositives(x-verified): 6
Root Cause:      $response = wp_remote_post( $url, $options );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
