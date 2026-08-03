# Vulnerability Scan Report — `debug-bar` v1.1.8

- Generated: 2026-08-03 00:06:01Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `87cf53e30d39616317571a36abd457289069a90218bdd72c648c77d2179b1995`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `panels/class-debug-bar-wp-http.php:188` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/panels/class-debug-bar-wp-http.php
+++ b/panels/class-debug-bar-wp-http.php
@@ -188 +188 @@
+// FIX: esc_html( $start )   /* or esc_attr / wp_kses_post depending on context */
 <td><?php /* translators: %s = duration in milliseconds. */ printf( esc_html__( '%s ms', 'debug-bar' ), $start ); ?></td>
```

---

```
======================================
Round Summary

Target:          debug-bar
Version:         1.1.8
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
