# Vulnerability Scan Report — `seo-automated-link-building` v3.1.0

- Generated: 2026-07-22 09:00:04Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7727a16dc73fb20809f12f7a1bb3201a78323a74d9c17dbd08ff19324e8e7954`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🔵 LFI — `src/Plugin.php:734` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/Plugin.php
+++ b/src/Plugin.php
@@ -734 +734 @@
+        // FIX: use an allowlist; validate_file($fileContent) and restrict to a known base dir
         $fileContent = file_get_contents($filePath);
```

---

```
======================================
Round Summary

Target:          seo-automated-link-building
Version:         3.1.0
Finding:         lfi via file_get_contents
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $fileContent = file_get_contents($filePath);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
