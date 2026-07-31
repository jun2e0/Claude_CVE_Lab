# Vulnerability Scan Report — `ultimate-dashboard` v3.8.17

- Generated: 2026-07-31 07:19:21Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `49e74165a7ae1edd946c8f00cd95c7a67cca45f1af8cc42492a687235b1701cc`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 12 |

> Knowledge base has 12 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### ⚪ OPTIONS_WRITE — `modules/login-customizer/templates/udb-login-page.php:587` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/modules/login-customizer/templates/udb-login-page.php
+++ b/modules/login-customizer/templates/udb-login-page.php
@@ -587 +587 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( 'siteurl', $url );
```

## Cross-verified false positives

### ⚫ HEADER_INJECTION — `modules/login-customizer/templates/udb-login-page.php:836` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (auth, capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/modules/login-customizer/templates/udb-login-page.php
+++ b/modules/login-customizer/templates/udb-login-page.php
@@ -836 +836 @@
+		// FIX: strip CR/LF and sanitize before header( $hasher )
 		setcookie( 'wp-postpass_' . COOKIEHASH, $hasher->HashPassword( wp_unslash( $_POST['post_password'] ) ), $expire, COOKIEPATH, COOKIE_DOMAIN, $secure );
```

### ⚫ HEADER_INJECTION — `modules/login-customizer/templates/udb-login-page.php:976` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (auth, capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/modules/login-customizer/templates/udb-login-page.php
+++ b/modules/login-customizer/templates/udb-login-page.php
@@ -976 +976 @@
+			// FIX: strip CR/LF and sanitize before header( $rp_cookie )
 			setcookie( $rp_cookie, $value, 0, $rp_path, COOKIE_DOMAIN, is_ssl(), true );
```

### ⚫ XSS — `modules/login-customizer/templates/udb-login-page.php:366` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/login-customizer/templates/udb-login-page.php
+++ b/modules/login-customizer/templates/udb-login-page.php
@@ -366 +366 @@
+						// FIX: esc_html( $_GET['redirect_to'] )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="hidden" name="redirect_to" value="<?php echo esc_url_raw( $_GET['redirect_to'] ); ?>" />
```

### ⚫ XSS — `modules/login-customizer/templates/udb-login-page.php:370` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/login-customizer/templates/udb-login-page.php
+++ b/modules/login-customizer/templates/udb-login-page.php
@@ -370 +370 @@
+						// FIX: esc_html( $_GET['action'] )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="hidden" name="action" value="<?php echo esc_attr( $_GET['action'] ); ?>" />
```

### ⚫ XSS — `modules/login-customizer/templates/udb-login-page.php:729` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/login-customizer/templates/udb-login-page.php
+++ b/modules/login-customizer/templates/udb-login-page.php
@@ -729 +729 @@
+			// FIX: esc_html( $redirect_to )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="redirect_to" value="<?php echo esc_attr( $redirect_to ); ?>" />
```

### ⚫ XSS — `modules/login-customizer/templates/udb-login-page.php:931` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/login-customizer/templates/udb-login-page.php
+++ b/modules/login-customizer/templates/udb-login-page.php
@@ -931 +931 @@
+				// FIX: esc_html( $user_login )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="text" name="user_login" id="user_login" class="input" value="<?php echo esc_attr( $user_login ); ?>" size="20" autocapitalize="off" />
```

### ⚫ XSS — `modules/login-customizer/templates/udb-login-page.php:943` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/login-customizer/templates/udb-login-page.php
+++ b/modules/login-customizer/templates/udb-login-page.php
@@ -943 +943 @@
+			// FIX: esc_html( $redirect_to )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="redirect_to" value="<?php echo esc_attr( $redirect_to ); ?>" />
```

### ⚫ XSS — `modules/login-customizer/templates/udb-login-page.php:1163` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/login-customizer/templates/udb-login-page.php
+++ b/modules/login-customizer/templates/udb-login-page.php
@@ -1163 +1163 @@
+				// FIX: esc_html( $user_login )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="text" name="user_login" id="user_login" class="input" value="<?php echo esc_attr( wp_unslash( $user_login ) ); ?>" size="20" autocapitalize="off" />
```

### ⚫ XSS — `modules/login-customizer/templates/udb-login-page.php:1167` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/login-customizer/templates/udb-login-page.php
+++ b/modules/login-customizer/templates/udb-login-page.php
@@ -1167 +1167 @@
+				// FIX: esc_html( $user_email )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="email" name="user_email" id="user_email" class="input" value="<?php echo esc_attr( wp_unslash( $user_email ) ); ?>" size="25" />
```

### ⚫ XSS — `modules/login-customizer/templates/udb-login-page.php:1183` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/login-customizer/templates/udb-login-page.php
+++ b/modules/login-customizer/templates/udb-login-page.php
@@ -1183 +1183 @@
+			// FIX: esc_html( $redirect_to )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="redirect_to" value="<?php echo esc_attr( $redirect_to ); ?>" />
```

### ⚫ XSS — `modules/login-customizer/templates/udb-login-page.php:1260` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/login-customizer/templates/udb-login-page.php
+++ b/modules/login-customizer/templates/udb-login-page.php
@@ -1260 +1260 @@
+			// FIX: esc_html( $aria_describedby_error )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="text" name="log" id="user_login"<?php echo wp_kses_post( $aria_describedby_error ); ?> class="input" value="<?php echo esc_attr( $user_login ); ?>" size="20" autocapitalize="off" />
```

### ⚫ XSS — `modules/login-customizer/templates/udb-login-page.php:1295` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/login-customizer/templates/udb-login-page.php
+++ b/modules/login-customizer/templates/udb-login-page.php
@@ -1295 +1295 @@
+					// FIX: esc_html( $redirect_to )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="hidden" name="redirect_to" value="<?php echo esc_attr( $redirect_to ); ?>" />
```

---

```
======================================
Round Summary

Target:          ultimate-dashboard
Version:         3.8.17
Finding:         options_write via update_option
Status:          needs_review
Candidates:      1  FalsePositives(x-verified): 12
Root Cause:      update_option( 'siteurl', $url );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
