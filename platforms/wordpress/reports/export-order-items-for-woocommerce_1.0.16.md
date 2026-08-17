# Vulnerability Scan Report — `export-order-items-for-woocommerce` v1.0.16

- Generated: 2026-08-17 06:24:24Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e46e238ef70c78d9175c54d0d5fd5ad8d76b3fd9c5506ca69dab94672f90a1fd`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `export-order-items-for-woocommerce.php:159` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/export-order-items-for-woocommerce.php
+++ b/export-order-items-for-woocommerce.php
@@ -159 +159 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('hm_xoiwc_report_settings', $savedReportSettings, false);
```

### 🟢 HEADER_INJECTION — `export-order-items-for-woocommerce.php:176` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [second-order stored->read]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/export-order-items-for-woocommerce.php
+++ b/export-order-items-for-woocommerce.php
@@ -176 +176 @@
+// FIX: strip CR/LF and sanitize before header( $filename )
 header('Content-Disposition: attachment; filename="' . $filename . '"');
```

---

```
======================================
Round Summary

Target:          export-order-items-for-woocommerce
Version:         1.0.16
Finding:         options_write via update_option
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      update_option('hm_xoiwc_report_settings', $savedReportSettings, false);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
