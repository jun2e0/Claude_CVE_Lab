# Vulnerability Scan Report — `lana-downloads-manager` v1.12.0

- Generated: 2026-08-03 10:13:38Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5bef847e0bebc45ac5ca47940c88aaadf0f72f85b33d59a48a123872be961f87`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |

## Findings (candidates / confirmed)

### 🟡 LFI — `lana-downloads-manager.php:1378` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lana-downloads-manager.php
+++ b/lana-downloads-manager.php
@@ -1378 +1378 @@
+// FIX: use an allowlist; validate_file($file_path) and restrict to a known base dir
 readfile( $file_path );
```

### 🟡 LFI — `lana-downloads-manager.php:1414` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lana-downloads-manager.php
+++ b/lana-downloads-manager.php
@@ -1414 +1414 @@
+// FIX: use an allowlist; validate_file($file_path) and restrict to a known base dir
 readfile( $file_path );
```

---

```
======================================
Round Summary

Target:          lana-downloads-manager
Version:         1.12.0
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      readfile( $file_path );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
