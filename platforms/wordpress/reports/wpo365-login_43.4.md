# Vulnerability Scan Report — `wpo365-login` v43.4

- Generated: 2026-07-25 12:10:58Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6f884192f42985a68a1c0bd6152ed87362b7962ce7b4b275f12a9a649635b5cb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 5 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `Graph/Request.php:553` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/Graph/Request.php
+++ b/Graph/Request.php
@@ -553 +553 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_request(
```

### 🟡 SSRF — `Pages/License_Page.php:132` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/Pages/License_Page.php
+++ b/Pages/License_Page.php
@@ -132 +132 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( \sprintf( 'https://www.wpo365.com/?edd_action=activate_license&license=%s&item_id=%s&url=%s', $license_key, $extension['store_item_id'], $url ), array( 'sslverify' => false ) );
```

### 🟡 SSRF — `Pages/License_Page.php:288` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/Pages/License_Page.php
+++ b/Pages/License_Page.php
@@ -288 +288 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( \sprintf( 'https://www.wpo365.com/?edd_action=deactivate_license&license=%s&item_id=%s&url=%s', $license_key, $extension['store_item_id'], $url ), array( 'sslverify' => false ) );
```

### 🟡 SSRF — `Services/Ajax_Service.php:527` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/Services/Ajax_Service.php
+++ b/Services/Ajax_Service.php
@@ -527 +527 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get(
```

### 🟡 SSRF — `Services/Ajax_Service.php:536` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/Services/Ajax_Service.php
+++ b/Services/Ajax_Service.php
@@ -536 +536 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

### 🟢 XSS — `Services/Log_Service.php:42` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $log)]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/Services/Log_Service.php
+++ b/Services/Log_Service.php
@@ -42 +42 @@
+// FIX: esc_html( $body )   /* or esc_attr / wp_kses_post depending on context */
 $body = is_array( $log ) || is_object( $log ) ? print_r( $log, true ) : $log; // phpcs:ignore
```

### 🟢 XSS — `Services/Log_Service.php:53` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $log)]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/Services/Log_Service.php
+++ b/Services/Log_Service.php
@@ -53 +53 @@
+// FIX: esc_html( $body )   /* or esc_attr / wp_kses_post depending on context */
 $body = is_array( $log ) || is_object( $log ) ? print_r( $log, true ) : $log; // phpcs:ignore
```

### 🔵 XSS — `Pages/License_Page.php:510` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/Pages/License_Page.php
+++ b/Pages/License_Page.php
@@ -510 +510 @@
+								// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 								<input type="hidden" name="request_url" value="<?php echo $_SERVER['REQUEST_URI']; ?>">
```

---

```
======================================
Round Summary

Target:          wpo365-login
Version:         43.4
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      8  FalsePositives(x-verified): 0
Root Cause:      $response = wp_remote_request(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
