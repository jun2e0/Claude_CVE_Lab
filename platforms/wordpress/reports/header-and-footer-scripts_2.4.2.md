# Vulnerability Scan Report — `header-and-footer-scripts` v2.4.2

- Generated: 2026-07-29 11:53:18Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c4f37294e57cfe3053a8513d37206fc39108b89afb8d7ef3f61328e1c551fe40`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 XSS — `shfs.php:179` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/shfs.php
+++ b/shfs.php
@@ -179 +179 @@
+// FIX: esc_html( $shfs_post_meta['synth_header_script'] )   /* or esc_attr / wp_kses_post depending on context */
 echo $shfs_post_meta['synth_header_script'], "\n"; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

---

```
======================================
Round Summary

Target:          header-and-footer-scripts
Version:         2.4.2
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      echo $shfs_post_meta['synth_header_script'], "\n"; // phpcs:ignore WordPress.Sec
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
