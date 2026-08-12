# Vulnerability Scan Report — `google-authenticator` v0.56

- Generated: 2026-08-12 05:16:59Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `27d851335e9ccb2bd95dd9cc6a722dff63118f4847383919b3181fa69b134a73`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 6 |
| ⚪ needs_review | 3 |
| ⚫ likely_false_positive | 4 |

> Knowledge base has 10 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `google-authenticator.php:423` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_site_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/google-authenticator.php
+++ b/google-authenticator.php
@@ -423 +423 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_site_option( 'googleauthenticator_mandatory_mfa_roles', $roles );
```

### 🔵 OPTIONS_WRITE — `google-authenticator.php:427` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/google-authenticator.php
+++ b/google-authenticator.php
@@ -427 +427 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option( 'googleauthenticator_mandatory_mfa_roles', $roles );
```

### 🔵 XSS — `google-authenticator.php:749` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/google-authenticator.php
+++ b/google-authenticator.php
@@ -749 +749 @@
+		// FIX: esc_html( $GA_enabled )   /* or esc_attr / wp_kses_post depending on context */
 		echo "<input name=\"GA_enabled\" id=\"GA_enabled\" class=\"tog\" type=\"checkbox\"" . checked( $GA_enabled, 'enabled', false ) . "/>\n";
```

### 🔵 XSS — `google-authenticator.php:758` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/google-authenticator.php
+++ b/google-authenticator.php
@@ -758 +758 @@
+		// FIX: esc_html( $GA_relaxedmode )   /* or esc_attr / wp_kses_post depending on context */
 		echo "<input name=\"GA_relaxedmode\" id=\"GA_relaxedmode\" class=\"tog\" type=\"checkbox\"" . checked( $GA_relaxedmode, 'enabled', false ) . "/><span class=\"description\">" . __( ' Relaxed mode allows for more time drifting on your phone clock (&#177;4 min).', 'google-authenticator' ) . "</span>\n";
```

### 🔵 XSS — `google-authenticator.php:801` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/google-authenticator.php
+++ b/google-authenticator.php
@@ -801 +801 @@
+		// FIX: esc_html( $GA_pwdenabled )   /* or esc_attr / wp_kses_post depending on context */
 		echo "<input name=\"GA_pwdenabled\" id=\"GA_pwdenabled\" class=\"tog\" type=\"checkbox\"" . checked( $GA_pwdenabled, 'enabled', false ) . "/><span class=\"description\">".__(' Enabling an App password will decrease your overall login security.','google-authenticator')."</span>\n";
```

### 🔵 XSS — `google-authenticator.php:808` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/google-authenticator.php
+++ b/google-authenticator.php
@@ -808 +808 @@
+		// FIX: esc_html( $GA_password )   /* or esc_attr / wp_kses_post depending on context */
 		echo "<input name=\"GA_password\" id=\"GA_password\" readonly=\"readonly\" value=\"".$GA_password."\" type=\"text\" size=\"25\" />";
```

### ⚪ AUTH_BYPASS — `google-authenticator.php:720` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `loose_secret_compare`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/google-authenticator.php
+++ b/google-authenticator.php
@@ -720 +720 @@
+	// FIX: compare secrets with hash_equals() (never == / !=), and never call wp_set_auth_cookie() on a path the request itself can choose the user for
 	if ( $GA_password != '' ) {
```

### ⚪ XSS — `google-authenticator.php:968` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/google-authenticator.php
+++ b/google-authenticator.php
@@ -968 +968 @@
+	// FIX: esc_html( $GA_hidefromuser )   /* or esc_attr / wp_kses_post depending on context */
 	echo "<div><input name=\"GA_hidefromuser\" id=\"GA_hidefromuser\"  class=\"tog\" type=\"checkbox\"" . checked( $GA_hidefromuser, 'enabled', false ) . "/>\n";
```

### ⚪ XSS — `google-authenticator.php:975` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/google-authenticator.php
+++ b/google-authenticator.php
@@ -975 +975 @@
+	// FIX: esc_html( $GA_enabled )   /* or esc_attr / wp_kses_post depending on context */
 	echo "<div><input name=\"GA_enabled\" id=\"GA_enabled\"  class=\"tog\" type=\"checkbox\"" . checked( $GA_enabled, 'enabled', false ) . "/>\n";
```

## Cross-verified false positives

### ⚫ XSS — `google-authenticator.php:669` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/google-authenticator.php
+++ b/google-authenticator.php
@@ -669 +669 @@
+		// FIX: esc_html( $_REQUEST['log'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="hidden" name="log" value="<?php echo esc_attr( isset( $_REQUEST['log'] ) ? $_REQUEST['log'] : '' ); ?>" />
```

### ⚫ XSS — `google-authenticator.php:670` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/google-authenticator.php
+++ b/google-authenticator.php
@@ -670 +670 @@
+		// FIX: esc_html( $_REQUEST['pwd'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="hidden" name="pwd" value="<?php echo esc_attr( isset( $_REQUEST['pwd'] ) ? $_REQUEST['pwd'] : '' ); ?>" />
```

### ⚫ XSS — `google-authenticator.php:671` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/google-authenticator.php
+++ b/google-authenticator.php
@@ -671 +671 @@
+		// FIX: esc_html( $_REQUEST['wp-submit'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="hidden" name="wp-submit" value="<?php echo esc_attr( isset( $_REQUEST['wp-submit'] ) ? $_REQUEST['wp-submit'] : '' ); ?>" />
```

### ⚫ XSS — `google-authenticator.php:679` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/google-authenticator.php
+++ b/google-authenticator.php
@@ -679 +679 @@
+			// FIX: esc_html( $redirect_to )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="redirect_to" value="<?php echo esc_attr($redirect_to); ?>" />
```

---

```
======================================
Round Summary

Target:          google-authenticator
Version:         0.56
Finding:         options_write via update_site_option
Status:          inconclusive_authgated
Candidates:      9  FalsePositives(x-verified): 4
Root Cause:      update_site_option( 'googleauthenticator_mandatory_mfa_roles', $roles );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
