# Vulnerability Scan Report — `wpgetapi` v2.25.5

- Generated: 2026-08-02 09:01:34Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `92e342cb580fe70172b86ca5addd6561f65dffad8a4a7a0e9a36ca8b6dad6fc2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `includes/class-wpgetapi-license-handler.php:123` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wpgetapi-license-handler.php
+++ b/includes/class-wpgetapi-license-handler.php
@@ -123 +123 @@
+						// FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
 						<p><?php echo wp_kses_post( $message ); ?></p>
```

---

```
======================================
Round Summary

Target:          wpgetapi
Version:         2.25.5
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
