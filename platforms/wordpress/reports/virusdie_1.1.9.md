# Vulnerability Scan Report — `virusdie` v1.1.9

- Generated: 2026-07-27 01:42:31Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `59b2d6ce462a96aacd49f467a97a266d05a6cfeffa231932c3995c68ad97d623`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 3 |

## Cross-verified false positives

### ⚫ XSS — `views/auth-pass.php:20` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/auth-pass.php
+++ b/views/auth-pass.php
@@ -20 +20 @@
+				// FIX: esc_html( $_POST['vd_email'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" name="vd_email" value="<?php echo isset($_POST['vd_email']) ? esc_attr($_POST['vd_email']) : ''; ?>" />
```

### ⚫ XSS — `views/auth-pass.php:24` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/auth-pass.php
+++ b/views/auth-pass.php
@@ -24 +24 @@
+					// FIX: esc_html( $_POST['vd_email'] )   /* or esc_attr / wp_kses_post depending on context */
 					<strong><?php echo isset($_POST['vd_email']) ? esc_html($_POST['vd_email']) : ''; ?></strong>
```

### ⚫ XSS — `views/auth.php:20` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/auth.php
+++ b/views/auth.php
@@ -20 +20 @@
+				// FIX: esc_html( $_POST['vd_email'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input class="form-control --mb-16" placeholder="Enter your Email" name="vd_email" value="<?php echo isset($_POST['vd_email']) ? esc_attr($_POST['vd_email']) : ''; ?>" />
```

---

```
======================================
Round Summary

Target:          virusdie
Version:         1.1.9
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 3
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
