# Vulnerability Scan Report — `ag-custom-admin` v7.2.6

- Generated: 2026-07-23 13:00:17Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0d194e05f6104d1cc37f1b6929148db18ef4cdcf280e04c2ad26dd1737218379`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 LFI — `plugin.php:485` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches fopen with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/plugin.php
+++ b/plugin.php
@@ -485 +485 @@
+                                // FIX: use an allowlist; validate_file($fh) and restrict to a known base dir
                                 $fh = fopen($file['tmp_name'], 'r');
```

---

```
======================================
Round Summary

Target:          ag-custom-admin
Version:         7.2.6
Finding:         lfi via fopen
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $fh = fopen($file['tmp_name'], 'r');
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
