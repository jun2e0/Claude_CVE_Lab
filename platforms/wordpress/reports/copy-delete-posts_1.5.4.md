# Vulnerability Scan Report — `copy-delete-posts` v1.5.4

- Generated: 2026-07-30 05:16:21Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `af5d5edd836fd3c4d4f537cbe1ded56d4b68c24b2110fd2e07a0be5dff06e8bb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `post/handler.php:1505` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/post/handler.php
+++ b/post/handler.php
@@ -1505 +1505 @@
+// FIX: esc_html( $stat )   /* or esc_attr / wp_kses_post depending on context */
 echo cdp_sanitize_array($stat);
```

---

```
======================================
Round Summary

Target:          copy-delete-posts
Version:         1.5.4
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      echo cdp_sanitize_array($stat);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
