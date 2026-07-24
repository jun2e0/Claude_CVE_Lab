# Vulnerability Scan Report — `wp-table-builder` v2.1.18

- Generated: 2026-07-24 08:51:06Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `922df161ad8cb6f0bb92065c6549df47a877464ac5f7a3f7fc9878e2043b1aaf`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |

## Findings (candidates / confirmed)

### 🟢 XSS — `inc/Admin/Api/Export.php:76` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $file_extension)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/Admin/Api/Export.php
+++ b/inc/Admin/Api/Export.php
@@ -76 +76 @@
+// FIX: esc_html( $content )   /* or esc_attr / wp_kses_post depending on context */
 echo $content;
```

### 🟢 HEADER_INJECTION — `inc/Admin/Api/Export.php:151` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [interprocedural (param $filename)]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/inc/Admin/Api/Export.php
+++ b/inc/Admin/Api/Export.php
@@ -151 +151 @@
+// FIX: strip CR/LF and sanitize before header( $filename )
 header('Content-Disposition: attachment; filename="' . esc_attr($filename) . '"');
```

---

```
======================================
Round Summary

Target:          wp-table-builder
Version:         2.1.18
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      echo $content;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
