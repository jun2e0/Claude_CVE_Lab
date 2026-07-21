# Vulnerability Scan Report — `melapress-role-editor` v1.3.0

- Generated: 2026-07-17 17:20:08Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f0f8c25d994e2d8c20b786ae886aebbc08107e8fb689c6f3ff4e3edae1e10309`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🔵 LFI — `classes/includes/class-post-caps.php:377` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classes/includes/class-post-caps.php
+++ b/classes/includes/class-post-caps.php
@@ -377 +377 @@
+					// FIX: use an allowlist; validate_file($raw) and restrict to a known base dir
 					$raw = file_get_contents( 'php://input' );
```

---

```
======================================
Round Summary

Target:          melapress-role-editor
Version:         1.3.0
Finding:         lfi via file_get_contents
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $raw = file_get_contents( 'php://input' );
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
