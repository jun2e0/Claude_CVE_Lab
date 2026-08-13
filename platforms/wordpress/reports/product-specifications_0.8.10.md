# Vulnerability Scan Report — `product-specifications` v0.8.10

- Generated: 2026-08-13 01:04:56Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b338328e54c738524197767ca9cae996ca15589a1aedb2e82bd0604d8483271d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🔵 LFI — `src/ImportExport/ImportDataAjaxHandler.php:32` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/ImportExport/ImportDataAjaxHandler.php
+++ b/src/ImportExport/ImportDataAjaxHandler.php
@@ -32 +32 @@
+        // FIX: use an allowlist; validate_file($data) and restrict to a known base dir
         $data = json_decode((string) file_get_contents($fileInput['tmp_name']), \true);
```

---

```
======================================
Round Summary

Target:          product-specifications
Version:         0.8.10
Finding:         lfi via file_get_contents
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $data = json_decode((string) file_get_contents($fileInput['tmp_name']), \true);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
