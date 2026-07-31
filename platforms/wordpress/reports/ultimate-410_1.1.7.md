# Vulnerability Scan Report — `ultimate-410` v1.1.7

- Generated: 2026-07-31 14:53:14Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `08666782388b0c68cb2fc6010d3343bcc3590eec483795751e3b9780f133e7d3`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🟠 LFI — `src/UploadOption.php:108` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches fopen with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/src/UploadOption.php
+++ b/src/UploadOption.php
@@ -108 +108 @@
+        // FIX: use an allowlist; validate_file($f) and restrict to a known base dir
         $f        = fopen($file['tmp_name'], 'rb');
```

### 🔵 LFI — `src/UploadOption.php:57` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches fopen, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/UploadOption.php
+++ b/src/UploadOption.php
@@ -57 +57 @@
+        // FIX: use an allowlist; validate_file($f) and restrict to a known base dir
         $f         = fopen($file['tmp_name'], 'r');
```

---

```
======================================
Round Summary

Target:          ultimate-410
Version:         1.1.7
Finding:         lfi via fopen
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $f        = fopen($file['tmp_name'], 'rb');
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
