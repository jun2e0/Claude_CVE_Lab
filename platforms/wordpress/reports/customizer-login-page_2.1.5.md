# Vulnerability Scan Report — `customizer-login-page` v2.1.5

- Generated: 2026-07-27 07:12:13Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `51c4ab7788423698b3d93055f022245038240da9a23a94d1943cd1cb391652e7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 10 |

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `login-page-customizer/customize/template-lpc-custom-login-page.php:34` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/login-page-customizer/customize/template-lpc-custom-login-page.php
+++ b/login-page-customizer/customize/template-lpc-custom-login-page.php
@@ -34 +34 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['REQUEST_URI'], home_url() ) )
 			wp_redirect( set_url_scheme( $_SERVER['REQUEST_URI'], 'https' ) );
```

### ⚫ OPEN_REDIRECT — `login-page-customizer/customize/template-lpc-custom-login-page.php:37` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/login-page-customizer/customize/template-lpc-custom-login-page.php
+++ b/login-page-customizer/customize/template-lpc-custom-login-page.php
@@ -37 +37 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['HTTP_HOST'], home_url() ) )
 			wp_redirect( 'https://' . $_SERVER['HTTP_HOST'] . $_SERVER['REQUEST_URI'] );
```

### ⚫ XSS — `login-page-customizer/customize/template-lpc-custom-login-page.php:325` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/login-page-customizer/customize/template-lpc-custom-login-page.php
+++ b/login-page-customizer/customize/template-lpc-custom-login-page.php
@@ -325 +325 @@
+					// FIX: esc_html( $_GET['redirect_to'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="hidden" name="redirect_to" value="<?php echo esc_url_raw( $_GET['redirect_to'] ); ?>" />
```

### ⚫ XSS — `login-page-customizer/customize/template-lpc-custom-login-page.php:329` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/login-page-customizer/customize/template-lpc-custom-login-page.php
+++ b/login-page-customizer/customize/template-lpc-custom-login-page.php
@@ -329 +329 @@
+					// FIX: esc_html( $_GET['action'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="hidden" name="action" value="<?php echo esc_attr( $_GET['action'] ); ?>" />
```

### ⚫ XSS — `login-page-customizer/customize/template-lpc-custom-login-page.php:445` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/login-page-customizer/customize/template-lpc-custom-login-page.php
+++ b/login-page-customizer/customize/template-lpc-custom-login-page.php
@@ -445 +445 @@
+				// FIX: esc_html( $user_login )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="text" name="user_login" id="user_login" class="input" value="<?php echo esc_attr($user_login); ?>" size="20" /></label>
```

### ⚫ XSS — `login-page-customizer/customize/template-lpc-custom-login-page.php:454` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/login-page-customizer/customize/template-lpc-custom-login-page.php
+++ b/login-page-customizer/customize/template-lpc-custom-login-page.php
@@ -454 +454 @@
+			// FIX: esc_html( $redirect_to )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="redirect_to" value="<?php echo esc_attr( $redirect_to ); ?>" />
```

### ⚫ XSS — `login-page-customizer/customize/template-lpc-custom-login-page.php:532` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/login-page-customizer/customize/template-lpc-custom-login-page.php
+++ b/login-page-customizer/customize/template-lpc-custom-login-page.php
@@ -532 +532 @@
+				// FIX: esc_html( $user_login )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="text" name="user_login" id="user_login" class="input" value="<?php echo esc_attr(wp_unslash($user_login)); ?>" size="20" /></label>
```

### ⚫ XSS — `login-page-customizer/customize/template-lpc-custom-login-page.php:536` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/login-page-customizer/customize/template-lpc-custom-login-page.php
+++ b/login-page-customizer/customize/template-lpc-custom-login-page.php
@@ -536 +536 @@
+				// FIX: esc_html( $user_email )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="email" name="user_email" id="user_email" class="input" value="<?php echo esc_attr( wp_unslash( $user_email ) ); ?>" size="25" /></label>
```

### ⚫ XSS — `login-page-customizer/customize/template-lpc-custom-login-page.php:548` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/login-page-customizer/customize/template-lpc-custom-login-page.php
+++ b/login-page-customizer/customize/template-lpc-custom-login-page.php
@@ -548 +548 @@
+			// FIX: esc_html( $redirect_to )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="redirect_to" value="<?php echo esc_attr( $redirect_to ); ?>" />
```

### ⚫ XSS — `login-page-customizer/customize/template-lpc-custom-login-page.php:579` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/login-page-customizer/customize/template-lpc-custom-login-page.php
+++ b/login-page-customizer/customize/template-lpc-custom-login-page.php
@@ -579 +579 @@
+				// FIX: esc_html( $aria_describedby_error )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="text" name="log" id="user_login"<?php echo $aria_describedby_error; ?> class="input" value="<?php echo esc_attr( $user_login ); ?>" size="20"  autocomplete="off"/></label>
```

---

```
======================================
Round Summary

Target:          customizer-login-page
Version:         2.1.5
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 10
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
