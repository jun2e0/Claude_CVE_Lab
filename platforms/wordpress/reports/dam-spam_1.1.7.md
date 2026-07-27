# Vulnerability Scan Report — `dam-spam` v1.1.7

- Generated: 2026-07-27 11:15:01Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6329d98617b471948a8630ddeb66215b2bc927a198cdb586ec57f5732f22fa36`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 7 |

## Cross-verified false positives

### ⚫ DESERIALIZE — `settings/cleanup.php:45` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/settings/cleanup.php
+++ b/settings/cleanup.php
@@ -45 +45 @@
+// FIX: json_decode($v) OR unserialize($v, ['allowed_classes' => false])
 if ( is_serialized( $v ) && false !== @unserialize( $v ) ) {
```

### ⚫ XSS — `dam-spam.php:89` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/dam-spam.php
+++ b/dam-spam.php
@@ -89 +89 @@
+			// FIX: esc_html( $admin_url )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<div class="notice notice-info"><p style="color:#c77dff"><a href="' . esc_url( wp_nonce_url( $admin_url . $param . 'dam-spam-wc-dismiss', 'dismiss_wc_notice' ) ) . '" class="alignright" style="text-decoration:none"><big>✕</big></a><big><strong>' . esc_html__( 'WooCommerce Detected', 'dam-spam' ) . '</strong></big> | ' . sprintf( esc_html__( 'We recommend %1$sadjusting these options%2$s if you experience any issues using WooCommerce and Dam Spam together.', 'dam-spam' ), '<a href="admin.php?page=dam-spam-protections">', '</a>' ) . '</p></div>';
```

### ⚫ XSS — `settings/protections.php:376` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/protections.php
+++ b/settings/protections.php
@@ -376 +376 @@
+		// FIX: esc_html( $cf_configured )   /* or esc_attr / wp_kses_post depending on context */
 		<fieldset class="dam-spam-country-list" <?php if ( !$cf_configured ) { echo 'disabled'; } ?> data-admin-country="<?php echo isset( $_SERVER['HTTP_CF_IPCOUNTRY'] ) ? esc_attr( sanitize_text_field( wp_unslash( $_SERVER['HTTP_CF_IPCOUNTRY'] ) ) ) : ''; ?>" data-own-country="<?php esc_attr_e( 'Your own country cannot be blocked.', 'dam-spam' ); ?>">
```

### ⚫ XSS — `templates/forgot.php:36` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/forgot.php
+++ b/templates/forgot.php
@@ -36 +36 @@
+		// FIX: esc_html( $_POST['user_login'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="text" name="user_login" id="user_login" class="input" value="<?php echo ( isset( $_POST['user_login'] ) ? esc_attr( sanitize_text_field( wp_unslash( $_POST['user_login'] ) ) ) : '' ); ?>" size="20" autocapitalize="off">
```

### ⚫ XSS — `templates/login.php:32` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/login.php
+++ b/templates/login.php
@@ -32 +32 @@
+			// FIX: esc_html( $_GET['redirect_to'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="redirect_to" value="<?php echo isset( $_GET['redirect_to'] ) ? esc_url( sanitize_text_field( wp_unslash( $_GET['redirect_to'] ) ) ) : ''; ?>">
```

### ⚫ XSS — `templates/register.php:13` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/register.php
+++ b/templates/register.php
@@ -13 +13 @@
+		// FIX: esc_html( $_POST['user_login'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="text" name="user_login" id="user_login" class="input" size="20" autocapitalize="off" value="<?php echo ( isset( $_POST['user_login'] ) ? esc_attr( sanitize_text_field( wp_unslash( $_POST['user_login'] ) ) ) : '' ); ?>">
```

### ⚫ XSS — `templates/register.php:17` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/register.php
+++ b/templates/register.php
@@ -17 +17 @@
+		// FIX: esc_html( $_POST['user_email'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="email" name="user_email" id="user_email" class="input" value="<?php echo ( isset( $_POST['user_email'] ) ? esc_attr( sanitize_email( wp_unslash( $_POST['user_email'] ) ) ) : '' ); ?>" size="25">
```

---

```
======================================
Round Summary

Target:          dam-spam
Version:         1.1.7
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 7
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
