# Vulnerability Scan Report — `admin-custom-login` v3.6.7

- Generated: 2026-07-23 04:37:05Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3ff4943c5f96dd3d1224ec692a6fdf1e6da82844645dc393c7b2e6dcb1a328c3`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `includes/login-form-setting/login-form-background.php:681` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/login-form-setting/login-form-background.php
+++ b/includes/login-form-setting/login-form-background.php
@@ -681 +681 @@
+						// FIX: esc_html( $login_custom_css )   /* or esc_attr / wp_kses_post depending on context */
 						<textarea id="login_custom_css" name="login_custom_css" placeholder="<?php esc_attr_e('Custom CSS', 'admin-custom-login') ?>" type="text" class="login_custom_css w-80" rows="10" cols="75"><?php echo esc_html($login_custom_css); ?></textarea>
```

---

```
======================================
Round Summary

Target:          admin-custom-login
Version:         3.6.7
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
