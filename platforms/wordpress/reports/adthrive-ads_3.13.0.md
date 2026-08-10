# Vulnerability Scan Report — `adthrive-ads` v3.13.0

- Generated: 2026-08-10 03:29:11Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `67c6b1c4ce96248548f08cf672a772c7c936089a86e50f19d46899e1899a76a2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 LFI — `components/static-files/class-main.php:50` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `readfile`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches readfile

**Suggested fix (diff):**

```diff
--- a/components/static-files/class-main.php
+++ b/components/static-files/class-main.php
@@ -50 +50 @@
+// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 readfile( $file );
```

---

```
======================================
Round Summary

Target:          adthrive-ads
Version:         3.13.0
Finding:         lfi via readfile
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      readfile( $file );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
