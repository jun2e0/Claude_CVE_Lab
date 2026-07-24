# Vulnerability Scan Report — `wp-analytify` v9.1.0

- Generated: 2026-07-24 07:27:33Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d387f1a39c49703191c484011ad230b9a4168bcbc70b2aad9742dd954fe8e605`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🔵 LFI — `inc/ajax-traits/utility.php:698` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/ajax-traits/utility.php
+++ b/inc/ajax-traits/utility.php
@@ -698 +698 @@
+		// FIX: use an allowlist; validate_file($file_content) and restrict to a known base dir
 		$file_content  = $imp_tmp_name ? file_get_contents( $imp_tmp_name ) : '';
```

---

```
======================================
Round Summary

Target:          wp-analytify
Version:         9.1.0
Finding:         lfi via file_get_contents
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $file_content  = $imp_tmp_name ? file_get_contents( $imp_tmp_name ) : '';
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
