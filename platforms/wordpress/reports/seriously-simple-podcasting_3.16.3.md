# Vulnerability Scan Report — `seriously-simple-podcasting` v3.16.3

- Generated: 2026-07-24 08:14:12Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0e65eeb682bc2dea67e865c23958e3748c5ef35da630badac750d176806156a5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🔵 RCE — `php/classes/controllers/class-podcast-post-types-controller.php:515` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches call_user_func, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/php/classes/controllers/class-podcast-post-types-controller.php
+++ b/php/classes/controllers/class-podcast-post-types-controller.php
@@ -515 +515 @@
+					// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $val ) + allowlist
 					$val = call_user_func( $field['callback'], $_POST[ $k ] );
```

---

```
======================================
Round Summary

Target:          seriously-simple-podcasting
Version:         3.16.3
Finding:         rce via call_user_func
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $val = call_user_func( $field['callback'], $_POST[ $k ] );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
