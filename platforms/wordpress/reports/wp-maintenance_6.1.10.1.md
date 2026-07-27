# Vulnerability Scan Report — `wp-maintenance` v6.1.10.1

- Generated: 2026-07-27 01:40:16Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `32cbbdcd62b3ef46fb2d1c9da6010a351523d4e2fcd4787a7fbf24d21c613b9d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ FILE_UPLOAD — `classes/wp-maintenance.php:729` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_handle_sideload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches wp_handle_sideload, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/wp-maintenance.php
+++ b/classes/wp-maintenance.php
@@ -729 +729 @@
+        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
         $file            = wp_handle_sideload( $import, array( 'mimes' => array( 'json' => 'application/json' ) ) );
```

---

```
======================================
Round Summary

Target:          wp-maintenance
Version:         6.1.10.1
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
