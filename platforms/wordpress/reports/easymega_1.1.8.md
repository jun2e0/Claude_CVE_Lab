# Vulnerability Scan Report — `easymega` v1.1.8

- Generated: 2026-08-04 07:34:04Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4a55f3ed86a2672f45da077990585e3142c0056ed5e269429f6003a1558e8f52`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 LFI — `inc/class-mega-item.php:340` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $query_args)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/inc/class-mega-item.php
+++ b/inc/class-mega-item.php
@@ -340 +340 @@
+// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 include $file;
```

---

```
======================================
Round Summary

Target:          easymega
Version:         1.1.8
Finding:         lfi via include/require
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      include $file;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
