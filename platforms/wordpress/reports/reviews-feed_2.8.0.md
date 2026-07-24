# Vulnerability Scan Report — `reviews-feed` v2.8.0

- Generated: 2026-07-24 13:28:37Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3348a3b8f376c78d5652fb149a4e7085f21ab5fa373c8293abfb89b23ec67c7f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 2 |

## Findings (candidates / confirmed)

### 🔵 LFI — `class/Common/Builder/SBR_Feed_Saver_Manager.php:731` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/class/Common/Builder/SBR_Feed_Saver_Manager.php
+++ b/class/Common/Builder/SBR_Feed_Saver_Manager.php
@@ -731 +731 @@
+		// FIX: use an allowlist; validate_file($imported_settings) and restrict to a known base dir
 		$imported_settings = file_get_contents($_FILES['feedFile']['tmp_name']);
```

### 🔵 LFI — `class/Common/Builder/SBR_Feed_Saver_Manager.php:2352` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/class/Common/Builder/SBR_Feed_Saver_Manager.php
+++ b/class/Common/Builder/SBR_Feed_Saver_Manager.php
@@ -2352 +2352 @@
+		// FIX: use an allowlist; validate_file($imported_file) and restrict to a known base dir
 		$imported_file = file_get_contents($_FILES['feedFile']['tmp_name']);
```

---

```
======================================
Round Summary

Target:          reviews-feed
Version:         2.8.0
Finding:         lfi via file_get_contents
Status:          inconclusive_authgated
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $imported_settings = file_get_contents($_FILES['feedFile']['tmp_name']);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
