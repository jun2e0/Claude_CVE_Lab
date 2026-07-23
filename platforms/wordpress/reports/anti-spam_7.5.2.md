# Vulnerability Scan Report — `anti-spam` v7.5.2

- Generated: 2026-07-23 03:23:34Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ee5a64c8c0a9e2b6646883e7e51e247c9339c56263a4a2c2f2b22d2e93cb6c22`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 7 |

## Findings (candidates / confirmed)

### 🟠 RCE — `includes/class-http.php:61` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/class-http.php
+++ b/includes/class-http.php
@@ -61 +61 @@
+					// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $sanitize_function_name ) + allowlist
 					return call_user_func( $sanitize_function_name, $source[ $param ] );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/bruteforce/class-limit-login-attempts.php:99` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:limit-login-unlock`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_unlock() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `includes/functions.php:15` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -15 +15 @@
+		// FIX: wp_safe_redirect( wp_validate_redirect( $_GET, home_url() ) )
 		wp_redirect( home_url( add_query_arg( $_GET, $_SERVER['REQUEST_URI'] ), 'https' ) );
```

### ⚫ XSS — `includes/tweaks/password-requirements/login-interstitial/class-login-interstitial.php:349` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/tweaks/password-requirements/login-interstitial/class-login-interstitial.php
+++ b/includes/tweaks/password-requirements/login-interstitial/class-login-interstitial.php
@@ -349 +349 @@
+			// FIX: esc_html( $_REQUEST[ self::SHOW_AFTER_LOGIN ] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="' . esc_attr( self::SHOW_AFTER_LOGIN ) . '" value="' . esc_attr( $_REQUEST[ self::SHOW_AFTER_LOGIN ] ) . '">';
```

### ⚫ XSS — `includes/tweaks/password-requirements/login-interstitial/class-login-interstitial.php:632` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/tweaks/password-requirements/login-interstitial/class-login-interstitial.php
+++ b/includes/tweaks/password-requirements/login-interstitial/class-login-interstitial.php
@@ -632 +632 @@
+		// FIX: esc_html( $action )   /* or esc_attr / wp_kses_post depending on context */
 		<form name="titan-<?php echo esc_attr( $action ); ?>" id="titan-<?php echo esc_attr( $action ); ?>"
```

### ⚫ XSS — `includes/tweaks/password-requirements/login-interstitial/class-login-interstitial.php:633` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/tweaks/password-requirements/login-interstitial/class-login-interstitial.php
+++ b/includes/tweaks/password-requirements/login-interstitial/class-login-interstitial.php
@@ -633 +633 @@
+				// FIX: esc_html( $wp_login_url )   /* or esc_attr / wp_kses_post depending on context */
 				action="<?php echo esc_url( $wp_login_url ); ?>" method="post" autocomplete="off">
```

### ⚫ XSS — `includes/tweaks/password-requirements/login-interstitial/class-login-interstitial.php:637` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/tweaks/password-requirements/login-interstitial/class-login-interstitial.php
+++ b/includes/tweaks/password-requirements/login-interstitial/class-login-interstitial.php
@@ -637 +637 @@
+			// FIX: esc_html( $action )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="action" value="<?php echo esc_attr( "titan-{$action}" ); ?>">
```

### ⚫ XSS — `includes/tweaks/password-requirements/login-interstitial/class-login-interstitial.php:642` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/tweaks/password-requirements/login-interstitial/class-login-interstitial.php
+++ b/includes/tweaks/password-requirements/login-interstitial/class-login-interstitial.php
@@ -642 +642 @@
+					// FIX: esc_html( $session )   /* or esc_attr / wp_kses_post depending on context */
 					value="<?php echo esc_attr( $session->get_signature() ); ?>">
```

### ⚫ XSS — `includes/tweaks/password-requirements/login-interstitial/class-login-interstitial.php:644` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/tweaks/password-requirements/login-interstitial/class-login-interstitial.php
+++ b/includes/tweaks/password-requirements/login-interstitial/class-login-interstitial.php
@@ -644 +644 @@
+					// FIX: esc_html( $session )   /* or esc_attr / wp_kses_post depending on context */
 					value="<?php echo esc_attr( $session->get_id() ); ?>">
```

---

```
======================================
Round Summary

Target:          anti-spam
Version:         7.5.2
Finding:         rce via call_user_func
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 7
Root Cause:      return call_user_func( $sanitize_function_name, $source[ $param ] );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
