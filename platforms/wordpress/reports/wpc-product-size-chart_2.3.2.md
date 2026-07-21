# Vulnerability Scan Report — `wpc-product-size-chart` v2.3.2

- Generated: 2026-07-19 07:51:12Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7a3adbae3ae8a7bc05435271ed89eaf9ad6791d2ea374723359abc8b5434b132`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

## Cross-verified false positives

### ⚫ XSS — `wpc-product-size-chart.php:889` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wpc-product-size-chart.php
+++ b/wpc-product-size-chart.php
@@ -889 +889 @@
+                    // FIX: esc_html( $_POST['id'] )   /* or esc_attr / wp_kses_post depending on context */
                     echo self::size_chart( sanitize_text_field( wp_unslash( $_POST['id'] ?? 0 ) ) );
```

### ⚫ XSS — `wpc-product-size-chart.php:898` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wpc-product-size-chart.php
+++ b/wpc-product-size-chart.php
@@ -898 +898 @@
+                    // FIX: esc_html( $_POST['id'] )   /* or esc_attr / wp_kses_post depending on context */
                     echo self::size_charts( sanitize_text_field( wp_unslash( $_POST['id'] ?? 0 ) ) );
```

---

```
======================================
Round Summary

Target:          wpc-product-size-chart
Version:         2.3.2
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/failed.json updated
Next Step:       no candidates; move on
======================================
```
