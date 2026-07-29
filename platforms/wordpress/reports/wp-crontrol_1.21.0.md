# Vulnerability Scan Report — `wp-crontrol` v1.21.0

- Generated: 2026-07-29 09:44:26Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a397bf3cf60d2067f8e155ff91a7c68687b67ea57452c1520e0eb41161c1b2e4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `src/bootstrap.php:1715` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/bootstrap.php
+++ b/src/bootstrap.php
@@ -1715 +1715 @@
+// FIX: esc_html( $other_fields )   /* or esc_attr / wp_kses_post depending on context */
 echo $other_fields;
```

---

```
======================================
Round Summary

Target:          wp-crontrol
Version:         1.21.0
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      echo $other_fields;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
