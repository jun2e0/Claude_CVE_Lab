# Vulnerability Scan Report — `better-robots-txt` v3.1.2

- Generated: 2026-07-26 13:22:56Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ea5da2990b48b68d6ac311859154b25bcb0d4d04742dacaaef2e2d4c8cd08754`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 LFI — `admin/controllers/ImportController.php:268` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/controllers/ImportController.php
+++ b/admin/controllers/ImportController.php
@@ -268 +268 @@
+            // FIX: use an allowlist; validate_file($contents) and restrict to a known base dir
             $contents = file_get_contents($_FILES['config_file']['tmp_name']);
```

---

```
======================================
Round Summary

Target:          better-robots-txt
Version:         3.1.2
Finding:         lfi via file_get_contents
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $contents = file_get_contents($_FILES['config_file']['tmp_name']);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
