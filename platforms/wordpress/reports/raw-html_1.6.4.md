# Vulnerability Scan Report — `raw-html` v1.6.4

- Generated: 2026-07-24 04:20:25Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f2cfaf226788dddd8744e723fe1ef53ef0984f956c4fa2678f932f0d8b72116c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🔵 RCE — `include/screen-options/screen-options.php:207` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches call_user_func, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/include/screen-options/screen-options.php
+++ b/include/screen-options/screen-options.php
@@ -207 +207 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $panel['save_callback'] ) + allowlist
 			call_user_func($panel['save_callback'], $_POST);
```

---

```
======================================
Round Summary

Target:          raw-html
Version:         1.6.4
Finding:         rce via call_user_func
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      call_user_func($panel['save_callback'], $_POST);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
