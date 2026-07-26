# Vulnerability Scan Report — `ultimate-store-kit` v3.0.7

- Generated: 2026-07-26 04:21:32Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9eb1c39927c8c98be2798c28442d02215b5771be6abd98b149a4c9f20d7898d2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `templates/shiny-grid.php:508` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/templates/shiny-grid.php
+++ b/templates/shiny-grid.php
@@ -508 +508 @@
+// FIX: esc_html( $swatches_html )   /* or esc_attr / wp_kses_post depending on context */
 echo $swatches_html;
```

---

```
======================================
Round Summary

Target:          ultimate-store-kit
Version:         3.0.7
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      echo $swatches_html;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
