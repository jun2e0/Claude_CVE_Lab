# Vulnerability Scan Report — `gmap-embed` v1.9.6

- Generated: 2026-07-22 10:17:09Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a07db3a9825f732b8b808a9cd4950da7ab73a97899204a748d3eeddf93ae17bc`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `includes/Traits/ImportExport.php:155` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Traits/ImportExport.php
+++ b/includes/Traits/ImportExport.php
@@ -155 +155 @@
+// FIX: esc_html( $export_data )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode($export_data, JSON_PRETTY_PRINT);
```

---

```
======================================
Round Summary

Target:          gmap-embed
Version:         1.9.6
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
