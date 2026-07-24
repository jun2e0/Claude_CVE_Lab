# Vulnerability Scan Report — `addfunc-head-footer-code` v2.5

- Generated: 2026-07-24 07:19:40Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `66b528c541d5cec00ae53613ec5417b9fbe341b8ec0118cd52d00fec1a7247d7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |

## Findings (candidates / confirmed)

### 🟢 XSS — `addfunc-head-footer-code.php:72` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/addfunc-head-footer-code.php
+++ b/addfunc-head-footer-code.php
@@ -72 +72 @@
+// FIX: esc_html( $meta_head_code )   /* or esc_attr / wp_kses_post depending on context */
 echo $meta_head_code."\n";
```

### 🟢 XSS — `addfunc-head-footer-code.php:92` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/addfunc-head-footer-code.php
+++ b/addfunc-head-footer-code.php
@@ -92 +92 @@
+// FIX: esc_html( $meta_footer_code )   /* or esc_attr / wp_kses_post depending on context */
 echo $meta_footer_code."\n";
```

---

```
======================================
Round Summary

Target:          addfunc-head-footer-code
Version:         2.5
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      echo $meta_head_code."\n";
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
