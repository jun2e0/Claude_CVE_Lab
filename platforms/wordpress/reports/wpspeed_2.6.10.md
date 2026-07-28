# Vulnerability Scan Report — `wpspeed` v2.6.10

- Generated: 2026-07-28 05:20:59Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7af4209b27e60eed507fdd14edc3eddb5321623ac4bc390bb663798ed394cdb5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 LFI — `src/Core/FileRetriever.php:106` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/Core/FileRetriever.php
+++ b/src/Core/FileRetriever.php
@@ -106 +106 @@
+// FIX: use an allowlist; validate_file($sContents) and restrict to a known base dir
 $sContents = @file_get_contents($sPath);
```

---

```
======================================
Round Summary

Target:          wpspeed
Version:         2.6.10
Finding:         lfi via file_get_contents
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $sContents = @file_get_contents($sPath);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
