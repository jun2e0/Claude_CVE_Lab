# Vulnerability Scan Report — `wpmelon-advanced-bulk-edit-for-woocommerce` v1.0.0

- Generated: 2026-07-17 17:42:56Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `bd0dd99057c28d6cfae7e0e70decea3d5b1fa8c50cc5a5a68d702007ecf59d51`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `includes/REST/Export_Controller.php:263` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/REST/Export_Controller.php
+++ b/includes/REST/Export_Controller.php
@@ -263 +263 @@
+// FIX: esc_html( $csv )   /* or esc_attr / wp_kses_post depending on context */
 echo $csv;
```

---

```
======================================
Round Summary

Target:          wpmelon-advanced-bulk-edit-for-woocommerce
Version:         1.0.0
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      echo $csv;
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
