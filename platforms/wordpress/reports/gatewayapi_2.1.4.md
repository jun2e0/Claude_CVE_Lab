# Vulnerability Scan Report — `gatewayapi` v2.1.4

- Generated: 2026-07-18 07:08:10Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6ba785af14f54d66c21ee64dccd163ad1e749a6ffcf4aa147c4d773966819d29`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 3 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `inc/admin-ajax.php:127` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/admin-ajax.php
+++ b/inc/admin-ajax.php
@@ -127 +127 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get($baseUrl . '/rest/me', [
```

### 🟡 SSRF — `inc/shortcodes.php:89` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/shortcodes.php
+++ b/inc/shortcodes.php
@@ -89 +89 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post($verify_url, [
```

### 🟡 XSS — `inc/shortcodes.php:992` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/shortcodes.php
+++ b/inc/shortcodes.php
@@ -992 +992 @@
+// FIX: esc_html( $res )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div class="alert alert-danger">' . $res->get_error_message() . '</div>';
```

### ⚪ HEADER_INJECTION — `inc/two-fa.php:181` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/two-fa.php
+++ b/inc/two-fa.php
@@ -181 +181 @@
+    // FIX: strip CR/LF and sanitize before header( $token )
     setcookie('gwapi_2fa_pending', $token, time() + 15 * MINUTE_IN_SECONDS, COOKIEPATH, COOKIE_DOMAIN, is_ssl(), true);
```

### ⚪ OPEN_REDIRECT — `inc/two-fa.php:268` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/two-fa.php
+++ b/inc/two-fa.php
@@ -268 +268 @@
+            // FIX: wp_safe_redirect( wp_validate_redirect( $redirect_to, home_url() ) )
             wp_redirect($redirect_to);
```

## Cross-verified false positives

### ⚫ XSS — `inc/shortcodes.php:301` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/shortcodes.php
+++ b/inc/shortcodes.php
@@ -301 +301 @@
+			// FIX: esc_html( $_POST['gatewayapi'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="gatewayapi[name]" value="' . esc_attr(sanitize_text_field($_POST['gatewayapi']['name'])) . '">';
```

---

```
======================================
Round Summary

Target:          gatewayapi
Version:         2.1.4
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      5  FalsePositives(x-verified): 1
Root Cause:      $response = wp_remote_get($baseUrl . '/rest/me', [
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
