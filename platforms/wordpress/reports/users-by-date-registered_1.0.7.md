# Vulnerability Scan Report — `users-by-date-registered` v1.0.7

- Generated: 2026-08-19 10:07:53Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `460a748d5a002e76066a0e388b38f524ee8f66fc24db9cd3f7ebf577845e6244`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `users-by-date-registered.php:164` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/users-by-date-registered.php
+++ b/users-by-date-registered.php
@@ -164 +164 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo sprintf( __( 'Filtered by: <strong>%s</strong>', 'users-by-date-registered' ),
```

---

```
======================================
Round Summary

Target:          users-by-date-registered
Version:         1.0.7
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      echo sprintf( __( 'Filtered by: <strong>%s</strong>', 'users-by-date-registered'
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
