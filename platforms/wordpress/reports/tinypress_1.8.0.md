# Vulnerability Scan Report — `tinypress` v1.8.0

- Generated: 2026-07-17 17:18:58Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `70a5893c7c84a3319114036847f9807ab07085b909f055554f703ac65a6cbbd5`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 2 |

## Findings (candidates / confirmed)

### 🔵 LFI — `includes/classes/class-import-export.php:564` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/classes/class-import-export.php
+++ b/includes/classes/class-import-export.php
@@ -564 +564 @@
+            // FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
             $handle = fopen($file['tmp_name'], 'r');
```

### 🔵 LFI — `includes/classes/class-import-export.php:925` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/classes/class-import-export.php
+++ b/includes/classes/class-import-export.php
@@ -925 +925 @@
+            // FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
             $handle = fopen($file['tmp_name'], 'r');
```

---

```
======================================
Round Summary

Target:          tinypress
Version:         1.8.0
Finding:         lfi via fopen
Status:          inconclusive_authgated
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $handle = fopen($file['tmp_name'], 'r');
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
