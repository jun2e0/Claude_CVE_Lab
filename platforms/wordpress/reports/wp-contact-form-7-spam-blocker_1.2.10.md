# Vulnerability Scan Report — `wp-contact-form-7-spam-blocker` v1.2.10

- Generated: 2026-08-03 01:23:43Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3b0a5df488c7a45be0a0336e3784af51d907e0c5cb0f7df7ef69dea493a795b5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟡 LFI — `admin/class-admin.php:294` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-admin.php
+++ b/admin/class-admin.php
@@ -294 +294 @@
+// FIX: use an allowlist; validate_file($log_handle) and restrict to a known base dir
 $log_handle = fopen("../wp-content/".$wpcf7_block_log_filename, "w");
```

---

```
======================================
Round Summary

Target:          wp-contact-form-7-spam-blocker
Version:         1.2.10
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $log_handle = fopen("../wp-content/".$wpcf7_block_log_filename, "w");
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
