# Vulnerability Scan Report — `wpc-badge-management` v3.1.9

- Generated: 2026-07-29 04:30:56Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `21b1746fc5131fd4037e6df1caec9070dcd803d68b923379a64d27db6fec3824`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 XSS — `wpc-badge-management.php:2222` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/wpc-badge-management.php
+++ b/wpc-badge-management.php
@@ -2222 +2222 @@
+// FIX: esc_html( $text )   /* or esc_attr / wp_kses_post depending on context */
 echo html_entity_decode( preg_replace( '/\[(.+?)\]/i', '[#]', $text ) );
```

---

```
======================================
Round Summary

Target:          wpc-badge-management
Version:         3.1.9
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      echo html_entity_decode( preg_replace( '/\[(.+?)\]/i', '[#]', $text ) );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
