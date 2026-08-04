# Vulnerability Scan Report — `responder` v4.4.4

- Generated: 2026-08-04 00:52:16Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b5dc97b6c9fed966f3c4191c82adb655490defec33df39f6b494a774709a80f6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### ⚪ LFI — `api/Responder/sdk/OAuthResponder.php:322` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/api/Responder/sdk/OAuthResponder.php
+++ b/api/Responder/sdk/OAuthResponder.php
@@ -322 +322 @@
+					// FIX: use an allowlist; validate_file($POST_INPUT) and restrict to a known base dir
 					file_get_contents( self::$POST_INPUT )
```

---

```
======================================
Round Summary

Target:          responder
Version:         4.4.4
Finding:         lfi via file_get_contents
Status:          needs_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      file_get_contents( self::$POST_INPUT )
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
