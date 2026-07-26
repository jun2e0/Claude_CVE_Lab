# Vulnerability Scan Report — `cf7-smtp` v1.1.2

- Generated: 2026-07-26 15:05:35Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d66b14f95f0cab0752d7485fe76eabe9f5b44674163cb7fc2b6e820c017a0361`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🔵 LFI — `backend/ImpExp.php:109` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/backend/ImpExp.php
+++ b/backend/ImpExp.php
@@ -109 +109 @@
+		// FIX: use an allowlist; validate_file($settings_file) and restrict to a known base dir
 		$settings_file = file_get_contents( $import_file );// phpcs:ignore
```

---

```
======================================
Round Summary

Target:          cf7-smtp
Version:         1.1.2
Finding:         lfi via file_get_contents
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $settings_file = file_get_contents( $import_file );// phpcs:ignore
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
