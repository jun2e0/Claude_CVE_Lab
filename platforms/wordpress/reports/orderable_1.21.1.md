# Vulnerability Scan Report — `orderable` v1.21.1

- Generated: 2026-07-27 05:19:42Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3dad4844c75bfea466bdde828151a00e526c010da8fee33b58b3ab17732d5f48`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 XSS — `inc/modules/receipt-layouts/class-receipt-layouts.php:198` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $layout/$order)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/modules/receipt-layouts/class-receipt-layouts.php
+++ b/inc/modules/receipt-layouts/class-receipt-layouts.php
@@ -198 +198 @@
+// FIX: esc_html( $data['css'] )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_strip_all_tags( $data['css'] );
```

---

```
======================================
Round Summary

Target:          orderable
Version:         1.21.1
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      echo wp_strip_all_tags( $data['css'] );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
