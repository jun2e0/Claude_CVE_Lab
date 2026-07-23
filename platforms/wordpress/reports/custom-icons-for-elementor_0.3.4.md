# Vulnerability Scan Report — `custom-icons-for-elementor` v0.3.4

- Generated: 2026-07-23 13:01:42Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `46e545e937bd2b4dd62b35717908e8f3ce4845a4a116aaa921adc091e8619c92`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ PATH_TRAVERSAL — `includes/save.font.php:126` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `copy`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches copy, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/save.font.php
+++ b/includes/save.font.php
@@ -126 +126 @@
+							// FIX: sanitize_file_name( basename( $tmp_file ) ) + base-dir containment check
 							if ( ! copy( 'zip://' . $tmp_file . '#' . $file_name_in_zip, $target_path ) ) {
```

---

```
======================================
Round Summary

Target:          custom-icons-for-elementor
Version:         0.3.4
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
