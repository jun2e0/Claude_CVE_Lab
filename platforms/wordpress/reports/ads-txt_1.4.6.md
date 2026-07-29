# Vulnerability Scan Report — `ads-txt` v1.4.6

- Generated: 2026-07-29 03:12:46Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ad07a1387fb94d778015f36f8baf2b2a3a6a120f4dc943f4fe1bd650614bd4a4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `inc/save.php:103` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/save.php
+++ b/inc/save.php
@@ -103 +103 @@
+// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( $response );
```

---

```
======================================
Round Summary

Target:          ads-txt
Version:         1.4.6
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
