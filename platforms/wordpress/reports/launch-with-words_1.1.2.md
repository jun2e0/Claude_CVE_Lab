# Vulnerability Scan Report — `launch-with-words` v1.1.2

- Generated: 2026-08-26 22:34:31Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `cc5626542138153bed4fa4767bad54431128aa84743084cb8ca7f9a8c527f2f1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🔵 LFI — `includes/templates/class-import.php:76` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/templates/class-import.php
+++ b/includes/templates/class-import.php
@@ -76 +76 @@
+						// FIX: use an allowlist; validate_file($json_content) and restrict to a known base dir
 						$json_content = json_decode( file_get_contents( $_FILES['lww-file']['tmp_name'] ), true );
```

---

```
======================================
Round Summary

Target:          launch-with-words
Version:         1.1.2
Finding:         lfi via file_get_contents
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $json_content = json_decode( file_get_contents( $_FILES['lww-file']['tmp_name'] 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
