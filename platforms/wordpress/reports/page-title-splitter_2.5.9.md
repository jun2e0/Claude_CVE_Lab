# Vulnerability Scan Report — `page-title-splitter` v2.5.9

- Generated: 2026-08-17 04:38:56Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3c3b5160c12c222d1b07ff8f2b7721241bf7a453840a8eb192866a34cc5a7512`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 XSS — `pts.php:56` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/pts.php
+++ b/pts.php
@@ -56 +56 @@
+// FIX: esc_html( $val )   /* or esc_attr / wp_kses_post depending on context */
 echo '<script language="javascript">var _pts_output = "'.$val.'";</script>';
```

---

```
======================================
Round Summary

Target:          page-title-splitter
Version:         2.5.9
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      echo '<script language="javascript">var _pts_output = "'.$val.'";</script>';
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
