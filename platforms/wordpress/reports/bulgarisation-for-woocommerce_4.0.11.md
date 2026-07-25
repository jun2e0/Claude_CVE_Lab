# Vulnerability Scan Report — `bulgarisation-for-woocommerce` v4.0.11

- Generated: 2026-07-25 06:28:36Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `05288c25ba7fa7f77c5e175cc4b358e726f7d1d13c94708a878fb50dda412115`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟡 LFI — `app/Admin/Tabs/Export_Tab.php:172` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/app/Admin/Tabs/Export_Tab.php
+++ b/app/Admin/Tabs/Export_Tab.php
@@ -172 +172 @@
+// FIX: use an allowlist; validate_file($generated_file['temp_file']) and restrict to a known base dir
 readfile( $generated_file['temp_file'] );
```

---

```
======================================
Round Summary

Target:          bulgarisation-for-woocommerce
Version:         4.0.11
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      readfile( $generated_file['temp_file'] );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
