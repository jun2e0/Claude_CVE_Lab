# Vulnerability Scan Report — `two-factor` v0.16.0

- Generated: 2026-07-24 14:08:24Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `449f004f43bcd87a5bdfa3d358758a4f301aa9fb7e8a46bf2f826d2e7463d0df`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 3 |

## Cross-verified false positives

### ⚫ XSS — `class-two-factor-core.php:1130` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class-two-factor-core.php
+++ b/class-two-factor-core.php
@@ -1130 +1130 @@
+		// FIX: esc_html( $action )   /* or esc_attr / wp_kses_post depending on context */
 		<form name="validate_2fa_form" id="loginform" action="<?php echo esc_url( self::login_url( array( 'action' => $action ), 'login_post' ) ); ?>" method="post" autocomplete="off">
```

### ⚫ XSS — `class-two-factor-core.php:1137` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class-two-factor-core.php
+++ b/class-two-factor-core.php
@@ -1137 +1137 @@
+					// FIX: esc_html( $redirect_to )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="hidden" name="redirect_to" value="<?php echo esc_attr( $redirect_to ); ?>" />
```

### ⚫ XSS — `class-two-factor-core.php:2251` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class-two-factor-core.php
+++ b/class-two-factor-core.php
@@ -2251 +2251 @@
+		// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="hidden" name="<?php echo esc_attr( self::ENABLED_PROVIDERS_USER_META_KEY ); ?>[]" value="<?php /* Dummy input so $_POST value is passed when no providers are enabled. */ ?>" />
```

---

```
======================================
Round Summary

Target:          two-factor
Version:         0.16.0
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 3
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
