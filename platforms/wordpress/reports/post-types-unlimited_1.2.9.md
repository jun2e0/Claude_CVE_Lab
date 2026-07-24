# Vulnerability Scan Report — `post-types-unlimited` v1.2.9

- Generated: 2026-07-24 06:41:04Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b4f89fef91a010e9715bd00b97ecfa785dab77530c3974ba577d6bee30258c87`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🔵 RCE — `inc/Metaboxes.php:696` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches call_user_func, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/Metaboxes.php
+++ b/inc/Metaboxes.php
@@ -696 +696 @@
+					// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $value ) + allowlist
 					$value = \call_user_func( $field['sanitize_callback'], $field, $_POST[ $field_id ] );
```

---

```
======================================
Round Summary

Target:          post-types-unlimited
Version:         1.2.9
Finding:         rce via call_user_func
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $value = \call_user_func( $field['sanitize_callback'], $field, $_POST[ $field_id
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
