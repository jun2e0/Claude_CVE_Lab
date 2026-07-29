# Vulnerability Scan Report — `theme-my-login` v7.1.14

- Generated: 2026-07-29 10:17:33Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `89f4f8b8efbe6b9dbdac6054688773a2713af97335c7e5874b86eabf52dcaabb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🔵 inconclusive_authgated | 1 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 HEADER_INJECTION — `includes/actions.php:693` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/includes/actions.php
+++ b/includes/actions.php
@@ -693 +693 @@
+		// FIX: strip CR/LF and sanitize before header( $rp_cookie )
 		setcookie( $rp_cookie, $value, 0, $rp_path, COOKIE_DOMAIN, is_ssl(), true );
```

### 🟡 XSS — `includes/class-theme-my-login-widget.php:140` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-theme-my-login-widget.php
+++ b/includes/class-theme-my-login-widget.php
@@ -140 +140 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo tml_shortcode( array(
```

### 🔵 OPEN_REDIRECT — `includes/actions.php:475` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** 2 engines agree input reaches wp_redirect, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/actions.php
+++ b/includes/actions.php
@@ -475 +475 @@
+				// FIX: wp_safe_redirect( wp_validate_redirect( $redirect_to, home_url() ) )
 				wp_redirect( $redirect_to );
```

### ⚪ RCE — `includes/functions.php:1159` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -1159 +1159 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $array[ $key ] ) + allowlist
 			$array[ $key ] = call_user_func( $callback, $value );
```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `includes/actions.php:384` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** auth
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/includes/actions.php
+++ b/includes/actions.php
@@ -384 +384 @@
+		// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['REQUEST_URI'], home_url() ) )
 		wp_redirect( wp_login_url( $_SERVER['REQUEST_URI'] ) );
```

---

```
======================================
Round Summary

Target:          theme-my-login
Version:         7.1.14
Finding:         header_injection via setcookie
Status:          likely_true_positive
Candidates:      4  FalsePositives(x-verified): 1
Root Cause:      setcookie( $rp_cookie, $value, 0, $rp_path, COOKIE_DOMAIN, is_ssl(), true );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
