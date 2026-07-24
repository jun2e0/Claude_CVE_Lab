# Vulnerability Scan Report — `magic-login` v2.8

- Generated: 2026-07-24 18:30:19Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `90f52ff3c149be5356869f06968ac4420cd89de8786b3b4deb4829405224ca73`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 4 |

## Cross-verified false positives

### ⚫ XSS — `includes/classes/CodeLogin.php:212` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/classes/CodeLogin.php
+++ b/includes/classes/CodeLogin.php
@@ -212 +212 @@
+					// FIX: esc_html( $_POST['redirect_to'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="hidden" name="redirect_to" value="<?php echo esc_url( $_POST['redirect_to'] ); // phpcs:ignore ?>">
```

### ⚫ XSS — `includes/classes/CodeLogin.php:214` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/classes/CodeLogin.php
+++ b/includes/classes/CodeLogin.php
@@ -214 +214 @@
+				// FIX: esc_html( $log )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" name="log" value="<?php echo esc_attr( $log ); ?>" />
```

### ⚫ XSS — `includes/classes/LoginManager.php:964` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/classes/LoginManager.php
+++ b/includes/classes/LoginManager.php
@@ -964 +964 @@
+				// FIX: esc_html( $user_login )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="text" name="log" id="user_login" class="input" value="<?php echo esc_attr( $user_login ); ?>" size="20" autocapitalize="off" autocomplete="username" required />
```

### ⚫ XSS — `includes/classes/LoginManager.php:979` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/classes/LoginManager.php
+++ b/includes/classes/LoginManager.php
@@ -979 +979 @@
+					// FIX: esc_html( $_GET['redirect_to'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="hidden" name="redirect_to" value="<?php echo esc_url( $_GET['redirect_to'] ); // phpcs:ignore ?>">
```

---

```
======================================
Round Summary

Target:          magic-login
Version:         2.8
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 4
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
