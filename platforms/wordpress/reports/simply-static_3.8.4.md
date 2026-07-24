# Vulnerability Scan Report — `simply-static` v3.8.4

- Generated: 2026-07-24 08:14:24Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `222ac0af9bd91695f5d3787457caac8510520fa9a4668faf8a8d4c3583238cfe`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 XSS — `src/class-ss-util.php:1593` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $object)]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/src/class-ss-util.php
+++ b/src/class-ss-util.php
@@ -1593 +1593 @@
+// FIX: esc_html( $encoded )   /* or esc_attr / wp_kses_post depending on context */
 $encoded = print_r( $object, true );
```

---

```
======================================
Round Summary

Target:          simply-static
Version:         3.8.4
Finding:         xss via print_r
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $encoded = print_r( $object, true );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
