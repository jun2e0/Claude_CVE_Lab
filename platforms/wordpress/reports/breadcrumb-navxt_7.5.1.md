# Vulnerability Scan Report — `breadcrumb-navxt` v7.5.1

- Generated: 2026-07-22 13:03:28Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7891a50c849962e6aff48e56f434a2e8cf5f221a1f46ac1f8c76076b9aa870ea`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🔵 LFI — `includes/adminKit/class-mtekk_adminkit.php:760` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/adminKit/class-mtekk_adminkit.php
+++ b/includes/adminKit/class-mtekk_adminkit.php
@@ -760 +760 @@
+				// FIX: use an allowlist; validate_file($settings_upload) and restrict to a known base dir
 				$settings_upload = json_decode(file_get_contents($_FILES[$this->unique_prefix . '_admin_import_file']['tmp_name']), true);
```

---

```
======================================
Round Summary

Target:          breadcrumb-navxt
Version:         7.5.1
Finding:         lfi via file_get_contents
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $settings_upload = json_decode(file_get_contents($_FILES[$this->unique_prefix . 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
