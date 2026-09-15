# Vulnerability Scan Report — `safe-svg` v2.5.0

- Generated: 2026-09-15 22:49:35Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5f54fcfd4c764521595503bac94f7cd819b26df99169196152dc6734c4eec0e5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ PATH_TRAVERSAL — `includes/optimizer.php:186` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/includes/optimizer.php
+++ b/includes/optimizer.php
@@ -186 +186 @@
+// FIX: sanitize_file_name( basename( $svg_path ) ) + base-dir containment check
 file_put_contents( $svg_path, $sanitized ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
```

---

```
======================================
Round Summary

Target:          safe-svg
Version:         2.5.0
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
