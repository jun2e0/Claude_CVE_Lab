# Vulnerability Scan Report — `wp-2fa` v4.1.0

- Generated: 2026-07-30 08:23:55Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d81a85c005dcc556ec74e5bf5d7bbc6d3cd0b15698322615b1494635bbc666d4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 3 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 LFI — `includes/classes/Admin/Methods/passkeys/class-ajax-passkeys.php:106` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/classes/Admin/Methods/passkeys/class-ajax-passkeys.php
+++ b/includes/classes/Admin/Methods/passkeys/class-ajax-passkeys.php
@@ -106 +106 @@
+			// FIX: use an allowlist; validate_file($_POST['user']) and restrict to a known base dir
 			if ( ! empty( $_POST['user'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Public sign-in endpoint cannot require nonce
```

### 🟠 LFI — `includes/classes/Admin/Methods/passkeys/class-ajax-passkeys.php:266` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/classes/Admin/Methods/passkeys/class-ajax-passkeys.php
+++ b/includes/classes/Admin/Methods/passkeys/class-ajax-passkeys.php
@@ -266 +266 @@
+			// FIX: use an allowlist; validate_file($_POST['user']) and restrict to a known base dir
 			if ( ! empty( $_POST['user'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Public sign-in endpoint cannot require nonce
```

### 🟡 XSS — `includes/classes/Authenticator/class-reset-password.php:171` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/classes/Authenticator/class-reset-password.php
+++ b/includes/classes/Authenticator/class-reset-password.php
@@ -171 +171 @@
+// FIX: esc_html( $redirect_to )   /* or esc_attr / wp_kses_post depending on context */
 <input type="hidden" name="redirect_to" value="<?php echo \esc_attr( $redirect_to ); ?>" />
```

### 🟢 OPTIONS_WRITE — `includes/classes/Utils/class-settings-utils.php:80` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $new_value)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/classes/Utils/class-settings-utils.php
+++ b/includes/classes/Utils/class-settings-utils.php
@@ -80 +80 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 return ( WP_Helper::is_multisite() ) ? \update_network_option( null, $prefixed_setting_name, $new_value ) : \update_option( $prefixed_setting_name, $new_value, false );
```

### 🟢 OPTIONS_WRITE — `includes/classes/class-wp2fa.php:1259` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $settings)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/classes/class-wp2fa.php
+++ b/includes/classes/class-wp2fa.php
@@ -1259 +1259 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 Settings_Utils::update_option( $settings_name, $settings );
```

### 🔵 OPTIONS_WRITE — `includes/classes/Admin/SettingsPages/class-settings-page-email.php:81` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/classes/Admin/SettingsPages/class-settings-page-email.php
+++ b/includes/classes/Admin/SettingsPages/class-settings-page-email.php
@@ -81 +81 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				Settings_Utils::update_option( WP_2FA_EMAIL_SETTINGS_NAME, $options );
```

### 🔵 OPTIONS_WRITE — `includes/classes/Admin/SettingsPages/class-settings-page-new.php:281` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/classes/Admin/SettingsPages/class-settings-page-new.php
+++ b/includes/classes/Admin/SettingsPages/class-settings-page-new.php
@@ -281 +281 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				Settings_Utils::update_option( WP_2FA_EMAIL_SETTINGS_NAME, $options );
```

### 🔵 OPTIONS_WRITE — `includes/classes/Admin/SettingsPages/class-settings-page-new.php:415` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/classes/Admin/SettingsPages/class-settings-page-new.php
+++ b/includes/classes/Admin/SettingsPages/class-settings-page-new.php
@@ -415 +415 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				Settings_Utils::update_option( WP_2FA_NEW_SETTINGS_NAME, $options );
```

---

```
======================================
Round Summary

Target:          wp-2fa
Version:         4.1.0
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      8  FalsePositives(x-verified): 0
Root Cause:      if ( ! empty( $_POST['user'] ) ) { // phpcs:ignore WordPress.Security.NonceVerif
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
