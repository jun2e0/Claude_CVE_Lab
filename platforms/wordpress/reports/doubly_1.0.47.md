# Vulnerability Scan Report — `doubly` v1.0.47

- Generated: 2026-08-06 00:26:25Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `ff427a7c56729041db253fa91f75885f7a9db9fd204aac886e3b7a08965d5324`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 LFI — `inc_php/operations.class.php:559` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/inc_php/operations.class.php
+++ b/inc_php/operations.class.php
@@ -559 +559 @@
+// FIX: use an allowlist; validate_file($zipContent) and restrict to a known base dir
 $zipContent = file_get_contents($pathFile);
```

---

```
======================================
Round Summary

Target:          doubly
Version:         1.0.47
Finding:         lfi via file_get_contents
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $zipContent = file_get_contents($pathFile);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
