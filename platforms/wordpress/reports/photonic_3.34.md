# Vulnerability Scan Report — `photonic` v3.34

- Generated: 2026-07-24 04:20:37Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a0883645020ab274bb8196cfc0248356b3c37f846bd355b14f20b7a26992d0bd`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 6 |

## Cross-verified false positives

### ⚫ XSS — `Admin/Authentication.php:167` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/Admin/Authentication.php
+++ b/Admin/Authentication.php
@@ -167 +167 @@
+				// FIX: esc_html( $parameters['code'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<input type="hidden" value="' . esc_attr($parameters['code']) . '" id="photonic-deviantart-oauth-code"/>';
```

### ⚫ XSS — `Admin/Authentication.php:168` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/Admin/Authentication.php
+++ b/Admin/Authentication.php
@@ -168 +168 @@
+				// FIX: esc_html( $parameters['state'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<input type="hidden" value="' . esc_attr($parameters['state']) . '" id="photonic-deviantart-oauth-state"/>';
```

### ⚫ XSS — `Admin/Authentication.php:317` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/Admin/Authentication.php
+++ b/Admin/Authentication.php
@@ -317 +317 @@
+					// FIX: esc_html( $response['error'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo wp_kses_post($response['error']);
```

### ⚫ XSS — `Admin/Options_Manager.php:576` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/Admin/Options_Manager.php
+++ b/Admin/Options_Manager.php
@@ -576 +576 @@
+		// FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo "<input type='hidden' name='page' value='" . esc_attr(sanitize_text_field($_REQUEST['page'] ?? '')) . "' />\n"; // phpcs:ignore WordPress.Security.NonceVerification
```

### ⚫ XSS — `Admin/Wizard/Screen_Flow.php:55` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/Admin/Wizard/Screen_Flow.php
+++ b/Admin/Wizard/Screen_Flow.php
@@ -55 +55 @@
+				// FIX: esc_html( $_REQUEST['post_id'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" name="post_id" value="<?php echo esc_attr(sanitize_text_field(wp_unslash($_REQUEST['post_id'] ?? 0))); ?>"/>
```

### ⚫ XSS — `Admin/Wizard/Screen_Flow.php:59` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/Admin/Wizard/Screen_Flow.php
+++ b/Admin/Wizard/Screen_Flow.php
@@ -59 +59 @@
+					   // FIX: esc_html( $_REQUEST['shortcode'] )   /* or esc_attr / wp_kses_post depending on context */
 					   value="<?php echo !empty($_REQUEST['shortcode']) ? esc_attr($_REQUEST['shortcode']) : ''; ?>"/>
```

---

```
======================================
Round Summary

Target:          photonic
Version:         3.34
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 6
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
