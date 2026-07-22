# Vulnerability Scan Report — `wpc-estimated-delivery-date` v3.0.0

- Generated: 2026-07-22 07:05:39Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0b69ae0f6213785521eb1d98482088bfde33a8d255fc1f719dba13561c11d680`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `includes/class-backend.php:465` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-backend.php
+++ b/includes/class-backend.php
@@ -465 +465 @@
+            // FIX: esc_html( $_POST['date_format'] )   /* or esc_attr / wp_kses_post depending on context */
             echo sprintf( esc_html__( 'Preview: %s', 'wpc-estimated-delivery-date' ), esc_html( current_time( sanitize_text_field( wp_unslash( $_POST['date_format'] ?? '' ) ) ) ) ); // phpcs:ignore WordPress.Security.NonceVerification.Missing -- read-only AJAX handler that only previews date format, does not write to DB
```

---

```
======================================
Round Summary

Target:          wpc-estimated-delivery-date
Version:         3.0.0
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
