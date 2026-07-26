# Vulnerability Scan Report — `thim-elementor-kit` v1.4.5

- Generated: 2026-07-26 04:29:42Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b254eecc6ecdbaeed8d7aec7721c0c33336eaec656761b2f2a73683c56b6dc9a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 3 |

## Cross-verified false positives

### ⚫ SSRF — `inc/elementor/library/class-rest-api.php:49` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/elementor/library/class-rest-api.php
+++ b/inc/elementor/library/class-rest-api.php
@@ -49 +49 @@
+		// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 		$response = wp_remote_get( 'https://updates.thimpress.com/wp-json/thim_em/v1/thim-kit/get-library?theme=' . $theme->get( 'TextDomain' ) );
```

### ⚫ XSS — `inc/elementor/widgets/global/login-form.php:1129` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/elementor/widgets/global/login-form.php
+++ b/inc/elementor/widgets/global/login-form.php
@@ -1129 +1129 @@
+					// FIX: esc_html( $_GET['login'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo isset( $_GET['login'] ) ? esc_attr( $_GET['login'] ) : ''; ?>" autocomplete="off"/>
```

### ⚫ XSS — `inc/elementor/widgets/global/login-form.php:1131` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/elementor/widgets/global/login-form.php
+++ b/inc/elementor/widgets/global/login-form.php
@@ -1131 +1131 @@
+					// FIX: esc_html( $_GET['key'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo isset( $_GET['key'] ) ? esc_attr( $_GET['key'] ) : ''; ?>"/>
```

---

```
======================================
Round Summary

Target:          thim-elementor-kit
Version:         1.4.5
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 3
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
