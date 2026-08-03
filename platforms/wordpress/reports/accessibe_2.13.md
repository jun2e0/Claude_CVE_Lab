# Vulnerability Scan Report — `accessibe` v2.13

- Generated: 2026-08-03 02:37:48Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `91336e05f896aa2cba367801b76e857288b9ef3723247c77686b9fd8b6d48120`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

## Cross-verified false positives

### ⚫ XSS — `class.accessibeforwp.php:524` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/class.accessibeforwp.php
+++ b/class.accessibeforwp.php
@@ -524 +524 @@
+// FIX: esc_html( $data_decoded )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode($data_decoded);
```

### ⚫ XSS — `class.accessibeforwp.php:796` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class.accessibeforwp.php
+++ b/class.accessibeforwp.php
@@ -796 +796 @@
+        // FIX: esc_html( $_SERVER['QUERY_STRING'] )   /* or esc_attr / wp_kses_post depending on context */
         <iframe id='accessibe-universal-iframe' src='<?php echo esc_url_raw(ACCESSIBE_WP_UNIVERSAL_URL . (!empty($_SERVER['QUERY_STRING']) ? '?' . $_SERVER['QUERY_STRING'] : '')); ?>'></iframe>
```

---

```
======================================
Round Summary

Target:          accessibe
Version:         2.13
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
