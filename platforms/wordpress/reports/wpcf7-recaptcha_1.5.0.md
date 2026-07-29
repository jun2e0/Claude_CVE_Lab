# Vulnerability Scan Report — `wpcf7-recaptcha` v1.5.0

- Generated: 2026-07-29 08:12:43Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d3711672e39817740f715e61c1135d50dd5451598829d96f3f2607c04458645d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

## Cross-verified false positives

### ⚫ XSS — `wpcf7-recaptcha.php:302` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wpcf7-recaptcha.php
+++ b/wpcf7-recaptcha.php
@@ -302 +302 @@
+									// FIX: esc_html( $sitekey )   /* or esc_attr / wp_kses_post depending on context */
 									<td><input type="text" name="wpcf7_recaptcha_network[sitekey]" class="regular-text" value="<?php echo esc_attr( $sitekey ); ?>" /></td>
```

### ⚫ XSS — `wpcf7-recaptcha.php:306` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wpcf7-recaptcha.php
+++ b/wpcf7-recaptcha.php
@@ -306 +306 @@
+									// FIX: esc_html( $secretkey )   /* or esc_attr / wp_kses_post depending on context */
 									<td><input type="password" name="wpcf7_recaptcha_network[secretkey]" class="regular-text" value="<?php echo esc_attr( $secretkey ); ?>" /></td>
```

---

```
======================================
Round Summary

Target:          wpcf7-recaptcha
Version:         1.5.0
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
