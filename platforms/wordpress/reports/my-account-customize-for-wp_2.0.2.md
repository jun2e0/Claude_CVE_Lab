# Vulnerability Scan Report — `my-account-customize-for-wp` v2.0.2

- Generated: 2026-07-17 16:13:33Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `563c4c97cec0d8786b8480e5551efcaea39a8062a2b955e393cc220f1ff9b292`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 3 |
| ⚫ likely_false_positive | 5 |

## Findings (candidates / confirmed)

### 🔵 LFI — `admin/class-cits-customize-woocommerce-my-account-page-admin.php:287` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/class-cits-customize-woocommerce-my-account-page-admin.php
+++ b/admin/class-cits-customize-woocommerce-my-account-page-admin.php
@@ -287 +287 @@
+		// FIX: use an allowlist; validate_file($raw) and restrict to a known base dir
 		$raw    = file_get_contents( $_FILES['macfw_import_file']['tmp_name'] ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput
```

### 🔵 FILE_UPLOAD — `includes/class-macfw-avatar.php:174` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (auth, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/class-macfw-avatar.php
+++ b/includes/class-macfw-avatar.php
@@ -174 +174 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		$uploaded = wp_handle_upload( $_FILES['macfw_avatar'], array( 'test_form' => false ) );
```

### 🔵 LFI — `includes/class-macfw-import-export.php:129` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/class-macfw-import-export.php
+++ b/includes/class-macfw-import-export.php
@@ -129 +129 @@
+		// FIX: use an allowlist; validate_file($raw) and restrict to a known base dir
 		$raw = file_get_contents( $tmp );
```

## Cross-verified false positives

### ⚫ XSS — `includes/class-macfw-shortcodes.php:398` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-macfw-shortcodes.php
+++ b/includes/class-macfw-shortcodes.php
@@ -398 +398 @@
+							// FIX: esc_html( $_POST['username'] )   /* or esc_attr / wp_kses_post depending on context */
 							value="<?php echo ! empty( $_POST['username'] ) ? esc_attr( wp_unslash( $_POST['username'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing ?>"
```

### ⚫ XSS — `includes/class-macfw-shortcodes.php:513` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-macfw-shortcodes.php
+++ b/includes/class-macfw-shortcodes.php
@@ -513 +513 @@
+					// FIX: esc_html( $_POST['username'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="text" class="woocommerce-Input woocommerce-Input--text input-text" name="username" id="reg_username" autocomplete="username" value="<?php echo ! empty( $_POST['username'] ) ? esc_attr( wp_unslash( $_POST['username'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing ?>">
```

### ⚫ XSS — `includes/class-macfw-shortcodes.php:518` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-macfw-shortcodes.php
+++ b/includes/class-macfw-shortcodes.php
@@ -518 +518 @@
+					// FIX: esc_html( $_POST['email'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="email" class="woocommerce-Input woocommerce-Input--text input-text" name="email" id="reg_email" autocomplete="email" value="<?php echo ! empty( $_POST['email'] ) ? esc_attr( wp_unslash( $_POST['email'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing ?>">
```

### ⚫ XSS — `includes/class-macfw-shortcodes.php:647` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-macfw-shortcodes.php
+++ b/includes/class-macfw-shortcodes.php
@@ -647 +647 @@
+								// FIX: esc_html( $uid )   /* or esc_attr / wp_kses_post depending on context */
 								<input type="text" class="woocommerce-Input woocommerce-Input--text input-text" name="username" id="<?php echo esc_attr( $uid ); ?>-username" autocomplete="username" value="<?php echo ! empty( $_POST['username'] ) ? esc_attr( wp_unslash( $_POST['username'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing ?>">
```

### ⚫ XSS — `includes/class-macfw-shortcodes.php:657` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-macfw-shortcodes.php
+++ b/includes/class-macfw-shortcodes.php
@@ -657 +657 @@
+								// FIX: esc_html( $uid )   /* or esc_attr / wp_kses_post depending on context */
 								<input type="email" class="woocommerce-Input woocommerce-Input--text input-text" name="email" id="<?php echo esc_attr( $uid ); ?>-email" autocomplete="email" value="<?php echo ! empty( $_POST['email'] ) ? esc_attr( wp_unslash( $_POST['email'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing ?>">
```

---

```
======================================
Round Summary

Target:          my-account-customize-for-wp
Version:         2.0.2
Finding:         lfi via file_get_contents
Status:          inconclusive_authgated
Candidates:      3  FalsePositives(x-verified): 5
Root Cause:      $raw    = file_get_contents( $_FILES['macfw_import_file']['tmp_name'] ); // phpc
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
