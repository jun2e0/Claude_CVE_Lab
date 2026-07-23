# Vulnerability Scan Report — `header-footer-code-manager` v1.1.46

- Generated: 2026-07-23 00:38:38Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `9007f43d76bde7c426bc5117e0e01b5607fc64223fe4ad26c3e3c61e53221618`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🔵 LFI — `99robots-header-footer-code-manager.php:1336` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/99robots-header-footer-code-manager.php
+++ b/99robots-header-footer-code-manager.php
@@ -1336 +1336 @@
+                // FIX: use an allowlist; validate_file($nnr_hfcm_snippets_json) and restrict to a known base dir
                 $nnr_hfcm_snippets_json = file_get_contents($_FILES['nnr_hfcm_import_file']['tmp_name']);
```

---

```
======================================
Round Summary

Target:          header-footer-code-manager
Version:         1.1.46
Finding:         lfi via file_get_contents
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $nnr_hfcm_snippets_json = file_get_contents($_FILES['nnr_hfcm_import_file']['tmp
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
