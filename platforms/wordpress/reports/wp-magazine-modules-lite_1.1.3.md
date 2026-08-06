# Vulnerability Scan Report — `wp-magazine-modules-lite` v1.1.3

- Generated: 2026-08-06 00:24:24Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `1bde0f64505ed2946a2df4035d52cad73b0e819310d0f349d826abbdc7b820b1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🔵 RCE — `includes/class-wpmagazine-modules-lite.php:154` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 engines agree input reaches extract, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-wpmagazine-modules-lite.php
+++ b/includes/class-wpmagazine-modules-lite.php
@@ -154 +154 @@
+            // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $attributes ) + allowlist
             extract( $attributes );
```

---

```
======================================
Round Summary

Target:          wp-magazine-modules-lite
Version:         1.1.3
Finding:         rce via extract
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      extract( $attributes );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
