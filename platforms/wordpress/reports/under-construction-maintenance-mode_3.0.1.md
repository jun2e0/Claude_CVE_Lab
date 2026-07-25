# Vulnerability Scan Report — `under-construction-maintenance-mode` v3.0.1

- Generated: 2026-07-25 06:28:54Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7555554dceb22d8a59283a7ec081565f3de9b6cc5b063a102932652545c84308`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 XSS — `classes/ucmm-logs.php:44` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/classes/ucmm-logs.php
+++ b/classes/ucmm-logs.php
@@ -44 +44 @@
+// FIX: esc_html( $html )   /* or esc_attr / wp_kses_post depending on context */
 $html .= 'Plugin Settings:          ' . print_r( $ucmm_setting_options, true ) . "\n";
```

---

```
======================================
Round Summary

Target:          under-construction-maintenance-mode
Version:         3.0.1
Finding:         xss via print_r
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $html .= 'Plugin Settings:          ' . print_r( $ucmm_setting_options, true ) .
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
