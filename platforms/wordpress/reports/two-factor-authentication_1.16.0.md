# Vulnerability Scan Report — `two-factor-authentication` v1.16.0

- Generated: 2026-07-24 07:20:08Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3baf1fca189b283481bf8f5ab8ae2db30a1cfeb98953dd07677cb166a11de5d9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔵 inconclusive_authgated | 2 |
| ⚫ likely_false_positive | 5 |

## Findings (candidates / confirmed)

### 🟠 XSS — `simba-tfa/simba-tfa.php:945` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches die/exit with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/simba-tfa/simba-tfa.php
+++ b/simba-tfa/simba-tfa.php
@@ -945 +945 @@
+		// FIX: esc_html( $_POST['user'] )   /* or esc_attr / wp_kses_post depending on context */
 		if (empty($_POST['user'])) die('Security check (2).');
```

### 🔵 XSS — `simba-tfa/includes/tfa_frontend.php:38` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches die/exit, but the code path is guarded (auth, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/simba-tfa/includes/tfa_frontend.php
+++ b/simba-tfa/includes/tfa_frontend.php
@@ -38 +38 @@
+		// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 		if (empty($_POST) || empty($_POST['subaction']) || !isset($_POST['nonce']) || !is_user_logged_in() || !wp_verify_nonce($_POST['nonce'], 'tfa_frontend_nonce')) die('Security check');
```

### 🔵 XSS — `simba-tfa/simba-tfa.php:895` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches die/exit, but the code path is guarded (auth, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/simba-tfa/simba-tfa.php
+++ b/simba-tfa/simba-tfa.php
@@ -895 +895 @@
+		// FIX: esc_html( $_POST['subaction'] )   /* or esc_attr / wp_kses_post depending on context */
 		if (empty($_POST['subaction']) || empty($_POST['nonce']) || !is_user_logged_in() || !wp_verify_nonce($_POST['nonce'], 'tfa_shared_nonce')) die('Security check (3).');
```

## Cross-verified false positives

### ⚫ XSS — `simba-tfa/providers/totp/loader.php:250` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/simba-tfa/providers/totp/loader.php
+++ b/simba-tfa/providers/totp/loader.php
@@ -250 +250 @@
+			// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 			<form method="post" action="<?php print esc_url(add_query_arg('settings-updated', 'true', $_SERVER['REQUEST_URI'])); ?>">
```

### ⚫ OPEN_REDIRECT — `simba-tfa/providers/totp/loader.php:321` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/simba-tfa/providers/totp/loader.php
+++ b/simba-tfa/providers/totp/loader.php
@@ -321 +321 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $url, home_url() ) )
 			wp_redirect(esc_url_raw($url));
```

### ⚫ SQLI — `simba-tfa/simba-tfa.php:1258` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/simba-tfa/simba-tfa.php
+++ b/simba-tfa/simba-tfa.php
@@ -1258 +1258 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $user )   /* never interpolate raw */
 			$user = $wpdb->get_row($wpdb->prepare("SELECT ID, user_email from ".$wpdb->users." WHERE user_login=%s", $params['log']));
```

### ⚫ SQLI — `simba-tfa/simba-tfa.php:1473` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/simba-tfa/simba-tfa.php
+++ b/simba-tfa/simba-tfa.php
@@ -1473 +1473 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $response )   /* never interpolate raw */
 			$response = $wpdb->get_row($wpdb->prepare("SELECT ID, user_registered from ".$wpdb->users." WHERE user_login=%s", $params['log']));
```

### ⚫ XSS — `simba-tfa/templates/user-settings.php:32` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/simba-tfa/templates/user-settings.php
+++ b/simba-tfa/templates/user-settings.php
@@ -32 +32 @@
+	// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 	<form method="post" action="<?php print esc_url(add_query_arg('settings-updated', 'true', isset($_SERVER['REQUEST_URI']) ? sanitize_url(wp_unslash($_SERVER['REQUEST_URI'])) : '')); ?>">
```

---

```
======================================
Round Summary

Target:          two-factor-authentication
Version:         1.16.0
Finding:         xss via die/exit
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 5
Root Cause:      if (empty($_POST['user'])) die('Security check (2).');
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
