# Vulnerability Scan Report — `lifterlms` v10.0.10

- Generated: 2026-07-22 09:45:44Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4a8e1120d7059480b06bdda95aad841acb7f39c87e7aab2936c3a18cf0c4d1cf`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `includes/spam/class-llms-recaptcha.php:142` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/spam/class-llms-recaptcha.php
+++ b/includes/spam/class-llms-recaptcha.php
@@ -142 +142 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

### 🟢 HEADER_INJECTION — `includes/functions/llms-functions-wrappers.php:166` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [interprocedural (param $path)]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/includes/functions/llms-functions-wrappers.php
+++ b/includes/functions/llms-functions-wrappers.php
@@ -166 +166 @@
+// FIX: strip CR/LF and sanitize before header( $name )
 return setcookie( $name, $value, $expires, $path, $domain, $secure, $httponly );
```

### 🟢 RCE — `includes/shortcodes/class.llms.shortcodes.php:204` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $atts)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/shortcodes/class.llms.shortcodes.php
+++ b/includes/shortcodes/class.llms.shortcodes.php
@@ -204 +204 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $function ) + allowlist
 call_user_func( $function, $atts );
```

### 🔵 RCE — `includes/class.llms.ajax.php:98` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches call_user_func, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class.llms.ajax.php
+++ b/includes/class.llms.ajax.php
@@ -98 +98 @@
+		// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $response ) + allowlist
 		$response = call_user_func( 'LLMS_AJAX_Handler::' . $request['action'], $request );
```

## Cross-verified false positives

### ⚫ LFI — `includes/admin/class.llms.admin.import.php:296` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class.llms.admin.import.php
+++ b/includes/admin/class.llms.admin.import.php
@@ -296 +296 @@
+		// FIX: use an allowlist; validate_file($raw) and restrict to a known base dir
 		$raw = ! empty( $_FILES['llms_import']['tmp_name'] ) ? file_get_contents( sanitize_text_field( $_FILES['llms_import']['tmp_name'] ) ) : array(); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
```

---

```
======================================
Round Summary

Target:          lifterlms
Version:         10.0.10
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      4  FalsePositives(x-verified): 1
Root Cause:      $response = wp_remote_post(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
