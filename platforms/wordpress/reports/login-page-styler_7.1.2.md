# Vulnerability Scan Report — `login-page-styler` v7.1.2

- Generated: 2026-07-19 08:06:25Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7cbaa1f78b77968d69b92b922c416e441b3e0a489006a9fc3759ab23e2516d62`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| ⚫ likely_false_positive | 6 |

## Findings (candidates / confirmed)

### 🟠 XSS — `lpsnewLogin.php:228` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/lpsnewLogin.php
+++ b/lpsnewLogin.php
@@ -228 +228 @@
+						// FIX: esc_html( $_GET['redirect_to'] )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="hidden" name="redirect_to" value="<?php echo sanitize_url( $_GET['redirect_to'] ); ?>" />
```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `loginPageStyler.php:558` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** auth
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/loginPageStyler.php
+++ b/loginPageStyler.php
@@ -558 +558 @@
+	// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['REQUEST_URI'], home_url() ) )
 	wp_redirect( home_url( '/wp-login.php/?redirect_to =' . $_SERVER['REQUEST_URI'] ) );
```

### ⚫ SSRF — `lpsReCaptcha.php:45` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_remote, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/lpsReCaptcha.php
+++ b/lpsReCaptcha.php
@@ -45 +45 @@
+			// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 			$response = wp_remote_get( 'https://www.google.com/recaptcha/api/siteverify?secret=' . $recaptcha_secret . '&response=' . $recaptcha_response );
```

### ⚫ SSRF — `lpsReCaptcha.php:79` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 3 engines agree input reaches wp_remote, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/lpsReCaptcha.php
+++ b/lpsReCaptcha.php
@@ -79 +79 @@
+			// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 			$response         = wp_remote_get( 'https://www.google.com/recaptcha/api/siteverify?secret=' . $recaptcha_secret . '&response=' . $_POST['g-recaptcha-response'] );
```

### ⚫ SSRF — `lpsReCaptcha.php:108` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 3 engines agree input reaches wp_remote, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/lpsReCaptcha.php
+++ b/lpsReCaptcha.php
@@ -108 +108 @@
+			// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 			$response         = wp_remote_get( 'https://www.google.com/recaptcha/api/siteverify?secret=' . $recaptcha_secret . '&response=' . $_POST['g-recaptcha-response'] );
```

### ⚫ XSS — `lpsBlacklistSettings.php:386` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lpsBlacklistSettings.php
+++ b/lpsBlacklistSettings.php
@@ -386 +386 @@
+			// FIX: esc_html( $region )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<li>' . esc_html( $region->region ) . ' ';
```

### ⚫ XSS — `lpsnewLogin.php:232` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lpsnewLogin.php
+++ b/lpsnewLogin.php
@@ -232 +232 @@
+						// FIX: esc_html( $_GET['action'] )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="hidden" name="action" value="<?php echo esc_attr( $_GET['action'] ); ?>" />
```

---

```
======================================
Round Summary

Target:          login-page-styler
Version:         7.1.2
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 6
Root Cause:      <input type="hidden" name="redirect_to" value="<?php echo sanitize_url( $_GET['r
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
