# Vulnerability Scan Report — `mortgage-calculator` v1.3.0

- Generated: 2026-07-28 04:20:56Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d48c65e24cde00cacfbba544103ae356326bf262382b69cbc5d5cbf672b4a22c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟢 DESERIALIZE — `mortgage-calculator.php:374` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/mortgage-calculator.php
+++ b/mortgage-calculator.php
@@ -374 +374 @@
+// FIX: json_decode($options) OR unserialize($options, ['allowed_classes' => false])
 $options = unserialize($options);
```

---

```
======================================
Round Summary

Target:          mortgage-calculator
Version:         1.3.0
Finding:         deserialize via unserialize
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $options = unserialize($options);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
