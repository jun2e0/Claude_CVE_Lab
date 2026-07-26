# Vulnerability Scan Report — `yookassa` v2.16.2

- Generated: 2026-07-26 04:19:55Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6a77b9226effe1a8b696571d850e0a5e5498cd074cec2e1d27ff12d9d4b54534`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 LFI — `includes/YooKassaFileCache.php:33` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $key)]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/includes/YooKassaFileCache.php
+++ b/includes/YooKassaFileCache.php
@@ -33 +33 @@
+// FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
 $handle = fopen($files[0], 'rb');
```

## Cross-verified false positives

### ⚫ LFI — `includes/YooKassaPayment.php:174` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/YooKassaPayment.php
+++ b/includes/YooKassaPayment.php
@@ -174 +174 @@
+            // FIX: use an allowlist; validate_file($body) and restrict to a known base dir
             $body           = @file_get_contents('php://input');
```

---

```
======================================
Round Summary

Target:          yookassa
Version:         2.16.2
Finding:         lfi via fopen
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      $handle = fopen($files[0], 'rb');
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
