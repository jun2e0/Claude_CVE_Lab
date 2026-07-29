# Vulnerability Scan Report — `login-ip-country-restriction` v6.8.2

- Generated: 2026-07-29 01:55:16Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d5071bc9673acae48a285249bbb79fc2702cde7b725b7a319f285a840331e681`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `inc/setup-debug.php:188` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/setup-debug.php
+++ b/inc/setup-debug.php
@@ -188 +188 @@
+	// FIX: esc_html( $details )   /* or esc_attr / wp_kses_post depending on context */
 	<textarea aria-labelledby="status_debug_title" rows="2" readonly><?php echo esc_html( $details ); ?></textarea>
```

---

```
======================================
Round Summary

Target:          login-ip-country-restriction
Version:         6.8.2
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
