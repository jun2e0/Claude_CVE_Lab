# Vulnerability Scan Report — `republish-old-posts` v1.27

- Generated: 2026-07-27 06:14:23Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `53e058509c98682ea559b1c01715d34fe5ad4ba2c767a7440d49d9b2aad52149`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `republish-old-posts.php:335` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/republish-old-posts.php
+++ b/republish-old-posts.php
@@ -335 +335 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 print('
```

---

```
======================================
Round Summary

Target:          republish-old-posts
Version:         1.27
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      print('
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
