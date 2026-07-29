# Vulnerability Scan Report — `woo-address-book` v3.1.1

- Generated: 2026-07-29 07:25:53Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4d18f9547f3c56d2b893f9c7156a25a39cd666344eb5f98fdf89168dc9e5e98e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 LFI — `includes/import.php:172` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $file)]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/includes/import.php
+++ b/includes/import.php
@@ -172 +172 @@
+// FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
 $handle = fopen( $file, 'r' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
```

---

```
======================================
Round Summary

Target:          woo-address-book
Version:         3.1.1
Finding:         lfi via fopen
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $handle = fopen( $file, 'r' ); // phpcs:ignore WordPress.WP.AlternativeFunctions
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
