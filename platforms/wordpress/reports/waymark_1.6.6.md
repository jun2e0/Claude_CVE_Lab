# Vulnerability Scan Report — `waymark` v1.6.6

- Generated: 2026-09-17 12:02:27Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ca26d3ff27383de3a8e74d1b9c328a1390f30c2e16c9c52f6e30fffaf815f8fe`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `inc/Front/Waymark_HTTP.php:161` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/Front/Waymark_HTTP.php
+++ b/inc/Front/Waymark_HTTP.php
@@ -161 +161 @@
+// FIX: esc_html( $map_data )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode($map_data);
```

---

```
======================================
Round Summary

Target:          waymark
Version:         1.6.6
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
