# Vulnerability Scan Report — `yoast-test-helper` v1.19

- Generated: 2026-07-29 07:10:50Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7775e0ff808209ebfc2cb27f2052aee7390ec98c575265c9bc08619a3b60eff4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `src/plugin-toggler.php:201` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/plugin-toggler.php
+++ b/src/plugin-toggler.php
@@ -201 +201 @@
+// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 echo WPSEO_Utils::format_json_encode( $response );
```

---

```
======================================
Round Summary

Target:          yoast-test-helper
Version:         1.19
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      echo WPSEO_Utils::format_json_encode( $response );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
