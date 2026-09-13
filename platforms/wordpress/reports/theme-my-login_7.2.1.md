# Vulnerability Scan Report — `theme-my-login` v7.2.1

- Generated: 2026-09-13 02:48:28Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `487cfa1fad8957e8b020369df3543d61e3f59b0a3c956e57f988abefbf9993f1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 2 |
| 🔵 inconclusive_authgated | 2 |
| ⚪ needs_review | 1 |

> Knowledge base has 5 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 HEADER_INJECTION — `includes/actions.php:770` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/includes/actions.php
+++ b/includes/actions.php
@@ -770 +770 @@
+		// FIX: strip CR/LF and sanitize before header( $rp_cookie )
 		setcookie( $rp_cookie, $value, 0, $rp_path, COOKIE_DOMAIN, is_ssl(), true );
```

### 🟠 AUTH_BYPASS — `includes/functions.php:886` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_set_password`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_set_password with no sanitizer/guard on the path. Dataflow: AUTH_BYPASS candidate via dataflow [multi-hop]: taint reaches wp_set_password

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -886 +886 @@
+	// FIX: compare secrets with hash_equals() (never == / !=), and never call wp_set_auth_cookie() on a path the request itself can choose the user for
 	wp_set_password( $_POST['user_pass1'], $user_id );
```

### 🟡 XSS — `includes/class-theme-my-login-widget.php:155` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-theme-my-login-widget.php
+++ b/includes/class-theme-my-login-widget.php
@@ -155 +155 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo tml_shortcode(
```

### 🔵 OPTIONS_WRITE — `admin/settings.php:690` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_site_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/settings.php
+++ b/admin/settings.php
@@ -690 +690 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_site_option( $option, $value );
```

### 🔵 OPEN_REDIRECT — `includes/actions.php:523` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** 2 engines agree input reaches wp_redirect, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/actions.php
+++ b/includes/actions.php
@@ -523 +523 @@
+				// FIX: wp_safe_redirect( wp_validate_redirect( $redirect_to, home_url() ) )
 				wp_redirect( $redirect_to );
```

### ⚪ RCE — `includes/functions.php:1203` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -1203 +1203 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $array[ $key ] ) + allowlist
 			$array[ $key ] = call_user_func( $callback, $value );
```

### 🔶 PHP_OBJECT_INJECTION — `admin/extensions.php:55` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from RAW-BODY reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `admin/functions.php:264` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=tml_login_type, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          theme-my-login
Version:         7.2.1
Finding:         header_injection via setcookie
Status:          likely_true_positive
Candidates:      8  FalsePositives(x-verified): 0
Root Cause:      setcookie( $rp_cookie, $value, 0, $rp_path, COOKIE_DOMAIN, is_ssl(), true );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
