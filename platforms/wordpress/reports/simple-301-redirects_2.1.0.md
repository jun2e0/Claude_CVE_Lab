# Vulnerability Scan Report — `simple-301-redirects` v2.1.0

- Generated: 2026-07-24 13:29:44Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5bc447237b5f8461952d42433d0dd95bd02ee7ad38048ad4ec3126862f4e96bf`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🔵 LFI — `includes/Admin/Tools.php:53` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches fopen, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/Admin/Tools.php
+++ b/includes/Admin/Tools.php
@@ -53 +53 @@
+                // FIX: use an allowlist; validate_file($fileContent) and restrict to a known base dir
                 $fileContent = fopen($file['tmp_name'], "r");
```

---

```
======================================
Round Summary

Target:          simple-301-redirects
Version:         2.1.0
Finding:         lfi via fopen
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $fileContent = fopen($file['tmp_name'], "r");
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
