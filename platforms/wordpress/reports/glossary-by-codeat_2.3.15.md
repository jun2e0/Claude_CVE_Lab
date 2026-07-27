# Vulnerability Scan Report — `glossary-by-codeat` v2.3.15

- Generated: 2026-07-27 10:21:01Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `934caff2042b1e8b1e4e0aad3cf42ce6792291de9266ed1b099e1b857b6cf1a3`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🔵 LFI — `backend/ImpExp.php:116` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/backend/ImpExp.php
+++ b/backend/ImpExp.php
@@ -116 +116 @@
+		// FIX: use an allowlist; validate_file($settings_file) and restrict to a known base dir
 		$settings_file = file_get_contents( $import_file );// phpcs:ignore
```

---

```
======================================
Round Summary

Target:          glossary-by-codeat
Version:         2.3.15
Finding:         lfi via file_get_contents
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $settings_file = file_get_contents( $import_file );// phpcs:ignore
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
