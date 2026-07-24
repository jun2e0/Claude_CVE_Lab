# Vulnerability Scan Report — `aweber-web-form-widget` v7.3.35

- Generated: 2026-07-24 04:47:49Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7ccc8cdf0adae09cd8c0a197c1574e45e50d3329da93b680528a7a4450307fc0`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

## Cross-verified false positives

### ⚫ XSS — `php/aweber_forms_import_admin.php:532` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/php/aweber_forms_import_admin.php
+++ b/php/aweber_forms_import_admin.php
@@ -532 +532 @@
+                                // FIX: esc_html( $_SERVER['HTTP_X_FORWARDED_FOR'] )   /* or esc_attr / wp_kses_post depending on context */
                                 <td><?php echo isset($_SERVER['HTTP_X_FORWARDED_FOR']) ? esc_html($_SERVER['HTTP_X_FORWARDED_FOR']) : '-' ?></td>
```

### ⚫ XSS — `php/aweber_forms_import_admin.php:537` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/php/aweber_forms_import_admin.php
+++ b/php/aweber_forms_import_admin.php
@@ -537 +537 @@
+                                // FIX: esc_html( $_SERVER['HTTP_X_REAL_IP'] )   /* or esc_attr / wp_kses_post depending on context */
                                 <td><?php echo isset($_SERVER['HTTP_X_REAL_IP']) ? esc_html($_SERVER['HTTP_X_REAL_IP']) : '-' ?></td>
```

---

```
======================================
Round Summary

Target:          aweber-web-form-widget
Version:         7.3.35
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
