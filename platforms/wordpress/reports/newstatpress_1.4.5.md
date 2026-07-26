# Vulnerability Scan Report — `newstatpress` v1.4.5

- Generated: 2026-07-26 14:10:34Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `351bbc18aa9b9d62e56ba415b9c89d0753bc7df561693b0ea2f010879e6f6412`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `includes/nsp-search.php:104` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/nsp-search.php
+++ b/includes/nsp-search.php
@@ -104 +104 @@
+					// FIX: esc_html( $_POST['limitquery'] )   /* or esc_attr / wp_kses_post depending on context */
 					print '<option>' . esc_html( sanitize_text_field( wp_unslash( $_POST['limitquery'] ) ) ) . '</option>';}
```

---

```
======================================
Round Summary

Target:          newstatpress
Version:         1.4.5
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
