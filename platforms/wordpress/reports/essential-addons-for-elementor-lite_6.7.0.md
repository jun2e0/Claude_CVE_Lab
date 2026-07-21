# Vulnerability Scan Report — `essential-addons-for-elementor-lite` v6.7.0

- Generated: 2026-07-17 02:34:59Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8bba886d363d81ff9c65941bdb6c06cbbe31edc6a91548ec2672ca50a82bad56`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 6 |
| ⚫ likely_false_positive | 4 |

> Knowledge base has 10 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟡 SSRF — `includes/Classes/WPDeveloper_Plugin_Installer.php:170` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Classes/WPDeveloper_Plugin_Installer.php
+++ b/includes/Classes/WPDeveloper_Plugin_Installer.php
@@ -170 +170 @@
+// FIX: wp_http_validate_url( $remote_urls[ $promotype ] ) + host allowlist before the request
 wp_remote_get( $remote_urls[ $promotype ][ $slug ] );
```

### 🟡 XSS — `includes/Traits/Ajax_Handler.php:397` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Traits/Ajax_Handler.php
+++ b/includes/Traits/Ajax_Handler.php
@@ -397 +397 @@
+// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 echo $response;
```

### 🟡 XSS — `includes/Traits/Ajax_Handler.php:1281` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Traits/Ajax_Handler.php
+++ b/includes/Traits/Ajax_Handler.php
@@ -1281 +1281 @@
+// FIX: esc_html( $html )   /* or esc_attr / wp_kses_post depending on context */
 echo $html;
```

### 🟡 SSRF — `includes/Traits/Facebook_Feed.php:76` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Traits/Facebook_Feed.php
+++ b/includes/Traits/Facebook_Feed.php
@@ -76 +76 @@
+// FIX: wp_http_validate_url( $facebook_data ) + host allowlist before the request
 $facebook_data = wp_remote_retrieve_body( wp_remote_get( $this->get_url($page_id, $token, $source, $display_comment), [
```

### 🟡 SSRF — `includes/Traits/Login_Registration.php:2060` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Traits/Login_Registration.php
+++ b/includes/Traits/Login_Registration.php
@@ -2060 +2060 @@
+// FIX: wp_http_validate_url( $res ) + host allowlist before the request
 $res = json_decode( wp_remote_retrieve_body( wp_remote_post( $endpoint, [ 'body' => $data ] ) ), 1 );
```

### 🟡 SSRF — `includes/Traits/Login_Registration.php:2090` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Traits/Login_Registration.php
+++ b/includes/Traits/Login_Registration.php
@@ -2090 +2090 @@
+// FIX: wp_http_validate_url( $res ) + host allowlist before the request
 $res = json_decode( wp_remote_retrieve_body( wp_remote_post( $endpoint, [ 'body' => $data ] ) ), 1 );
```

## Cross-verified false positives

### ⚫ XSS — `includes/Elements/Login_Register.php:6896` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Elements/Login_Register.php
+++ b/includes/Elements/Login_Register.php
@@ -6896 +6896 @@
+            // FIX: esc_html( $default_hide_class )   /* or esc_attr / wp_kses_post depending on context */
             <section id="eael-login-form-wrapper" class="<?php echo esc_attr( trim( $default_hide_class . $otp_active_class ) ); ?>" data-recaptcha-theme="<?php echo esc_attr( $rc_theme ); ?>" data-recaptcha-size="<?php echo esc_attr( $rc_size ); ?>">
```

### ⚫ XSS — `includes/Elements/Login_Register.php:7185` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Elements/Login_Register.php
+++ b/includes/Elements/Login_Register.php
@@ -7185 +7185 @@
+                    // FIX: esc_html( $default_hide_class )   /* or esc_attr / wp_kses_post depending on context */
                     class="<?php echo esc_attr( trim( $default_hide_class . $otp_active_class ) ); ?>"
```

### ⚫ XSS — `includes/Elements/Login_Register.php:7551` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Elements/Login_Register.php
+++ b/includes/Elements/Login_Register.php
@@ -7551 +7551 @@
+                    // FIX: esc_html( $default_hide_class )   /* or esc_attr / wp_kses_post depending on context */
                     class="<?php echo esc_attr( $default_hide_class ); ?>"
```

### ⚫ XSS — `includes/Elements/Login_Register.php:7728` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Elements/Login_Register.php
+++ b/includes/Elements/Login_Register.php
@@ -7728 +7728 @@
+            // FIX: esc_html( $default_hide_class )   /* or esc_attr / wp_kses_post depending on context */
             <section id="eael-resetpassword-form-wrapper" class="<?php echo esc_attr( $default_hide_class ); ?>" >
```

---

```
======================================
Round Summary

Target:          essential-addons-for-elementor-lite
Version:         6.7.0
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      6  FalsePositives(x-verified): 4
Root Cause:      wp_remote_get( $remote_urls[ $promotype ][ $slug ] );
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
