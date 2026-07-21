# Vulnerability Scan Report — `advanced-country-blocker` v2.3.2

- Generated: 2026-07-19 08:04:02Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f3d4deabeb4ba1bc00defa29d5511ac15e1580c08e5c1c3b92e12a6649c2d622`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🔵 LFI — `advanced-country-blocking.php:3838` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/advanced-country-blocking.php
+++ b/advanced-country-blocking.php
@@ -3838 +3838 @@
+        // FIX: use an allowlist; validate_file($file_content) and restrict to a known base dir
         $file_content = file_get_contents( $file['tmp_name'] );
```

## Cross-verified false positives

### ⚫ SSRF — `advanced-country-blocking.php:2626` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/advanced-country-blocking.php
+++ b/advanced-country-blocking.php
@@ -2626 +2626 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( 'https://www.google.com/recaptcha/api/siteverify', array(
```

### ⚫ SSRF — `advanced-country-blocking.php:2658` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/advanced-country-blocking.php
+++ b/advanced-country-blocking.php
@@ -2658 +2658 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( 'https://api.hcaptcha.com/siteverify', array(
```

### ⚫ SSRF — `advanced-country-blocking.php:2680` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/advanced-country-blocking.php
+++ b/advanced-country-blocking.php
@@ -2680 +2680 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( 'https://challenges.cloudflare.com/turnstile/v0/siteverify', array(
```

### ⚫ XSS — `advanced-country-blocking.php:1272` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/advanced-country-blocking.php
+++ b/advanced-country-blocking.php
@@ -1272 +1272 @@
+									// FIX: esc_html( $_POST['advcb_captcha_secret_key'] )   /* or esc_attr / wp_kses_post depending on context */
 									echo esc_attr( sanitize_text_field( wp_unslash( $_POST['advcb_captcha_secret_key'] ) ) );
```

---

```
======================================
Round Summary

Target:          advanced-country-blocker
Version:         2.3.2
Finding:         lfi via file_get_contents
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 4
Root Cause:      $file_content = file_get_contents( $file['tmp_name'] );
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
