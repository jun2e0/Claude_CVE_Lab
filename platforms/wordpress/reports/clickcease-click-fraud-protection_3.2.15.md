# Vulnerability Scan Report — `clickcease-click-fraud-protection` v3.2.15

- Generated: 2026-07-23 09:14:14Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c332874da6271cd8abfa3a121c2b516ee23b9f7148e30014ecac0b640c17cdcd`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 XSS — `classes/rtiService.php:233` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/classes/rtiService.php
+++ b/classes/rtiService.php
@@ -233 +233 @@
+// FIX: esc_html( $msg )   /* or esc_attr / wp_kses_post depending on context */
 $msg = "Secret =" . $secret_key . ",Output=" . print_r($output, true);
```

---

```
======================================
Round Summary

Target:          clickcease-click-fraud-protection
Version:         3.2.15
Finding:         xss via print_r
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $msg = "Secret =" . $secret_key . ",Output=" . print_r($output, true);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
