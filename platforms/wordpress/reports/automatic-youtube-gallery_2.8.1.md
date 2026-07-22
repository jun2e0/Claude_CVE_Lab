# Vulnerability Scan Report — `automatic-youtube-gallery` v2.8.1

- Generated: 2026-07-22 07:16:09Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a49022a9b22471680fa02207fe3b67f1ed9222813bd197b5529e40c203fe15c8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🔵 RCE — `admin/admin.php:478` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches call_user_func, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/admin.php
+++ b/admin/admin.php
@@ -478 +478 @@
+					// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $params[ $name ] ) + allowlist
 					$params[ $name ]   = call_user_func( $sanitize_callback, $_POST[ $name ] );
```

---

```
======================================
Round Summary

Target:          automatic-youtube-gallery
Version:         2.8.1
Finding:         rce via call_user_func
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $params[ $name ]   = call_user_func( $sanitize_callback, $_POST[ $name ] );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
