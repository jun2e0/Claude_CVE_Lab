# Vulnerability Scan Report — `header-and-footer-script-adder` v2.1.1

- Generated: 2026-07-25 06:00:18Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2761178dfd2909852d36d4b7e062a627c60654bb87c5ab24ed78bc10e786795c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 3 |

## Findings (candidates / confirmed)

### 🟢 XSS — `pro/class-pro-admin.php:297` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/pro/class-pro-admin.php
+++ b/pro/class-pro-admin.php
@@ -297 +297 @@
+// FIX: esc_html( $pages_type )   /* or esc_attr / wp_kses_post depending on context */
 <div id="asm_cpt_selection" style="margin-top:15px; display:<?php echo ( 'cpts' === $pages_type ? 'block' : 'none' ); ?>;">
```

### 🟢 XSS — `pro/class-pro-admin.php:312` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/pro/class-pro-admin.php
+++ b/pro/class-pro-admin.php
@@ -312 +312 @@
+// FIX: esc_html( $pages_type )   /* or esc_attr / wp_kses_post depending on context */
 <div id="asm_woo_selection" style="margin-top:15px; display:<?php echo ( 'woocommerce' === $pages_type ? 'block' : 'none' ); ?>;">
```

### 🟢 XSS — `pro/class-pro-public.php:158` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/pro/class-pro-public.php
+++ b/pro/class-pro-public.php
@@ -158 +158 @@
+// FIX: esc_html( $code )   /* or esc_attr / wp_kses_post depending on context */
 echo $code . "\n"; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

---

```
======================================
Round Summary

Target:          header-and-footer-script-adder
Version:         2.1.1
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      <div id="asm_cpt_selection" style="margin-top:15px; display:<?php echo ( 'cpts' 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
