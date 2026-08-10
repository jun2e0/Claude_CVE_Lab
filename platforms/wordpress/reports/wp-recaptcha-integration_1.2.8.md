# Vulnerability Scan Report — `wp-recaptcha-integration` v1.2.8

- Generated: 2026-08-09 22:34:30Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d4f1b0d79041212940dc698905a9fa58e9cdbd2d55f4858f5a09b7018b977222`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🔵 RCE — `inc/class-wp_recaptcha_options.php:76` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches call_user_func, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/class-wp_recaptcha_options.php
+++ b/inc/class-wp_recaptcha_options.php
@@ -76 +76 @@
+						// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $option_value ) + allowlist
 						$option_value = call_user_func($sanitize_cb,$_POST[$option_name]);
```

## Cross-verified false positives

### ⚫ SSRF — `inc/class-wp_recaptcha_nocaptcha.php:282` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom-df, semgrep) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/inc/class-wp_recaptcha_nocaptcha.php
+++ b/inc/class-wp_recaptcha_nocaptcha.php
@@ -282 +282 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( $url );
```

### ⚫ XSS — `inc/class-wp_recaptcha_options.php:612` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-wp_recaptcha_options.php
+++ b/inc/class-wp_recaptcha_options.php
@@ -612 +612 @@
+				// FIX: esc_html( $flavor )   /* or esc_attr / wp_kses_post depending on context */
 				?><select class="flavor-<?php echo esc_attr( $flavor ) ?>" name="<?php echo esc_attr( $option_name ) ?>[<?php echo esc_attr( $flavor ) ?>]"><?php
```

### ⚫ XSS — `inc/class-wp_recaptcha_options.php:645` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-wp_recaptcha_options.php
+++ b/inc/class-wp_recaptcha_options.php
@@ -645 +645 @@
+			// FIX: esc_html( $flavor )   /* or esc_attr / wp_kses_post depending on context */
 			?><div class="theme-item flavor-<?php echo esc_attr( $flavor ) ?>"><?php
```

---

```
======================================
Round Summary

Target:          wp-recaptcha-integration
Version:         1.2.8
Finding:         rce via call_user_func
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 3
Root Cause:      $option_value = call_user_func($sanitize_cb,$_POST[$option_name]);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
