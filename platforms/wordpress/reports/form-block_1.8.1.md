# Vulnerability Scan Report — `form-block` v1.8.1

- Generated: 2026-08-22 18:12:07Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4760320235f7d7022f6956bcd2415bd9e8cbe3e18b1dd00c2379d87b67f89084`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `inc/class-admin.php:160` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/class-admin.php
+++ b/inc/class-admin.php
@@ -160 +160 @@
+// FIX: esc_html( $referer )   /* or esc_attr / wp_kses_post depending on context */
 echo '<input type="hidden" name="_wp_http_referer" value="' . \esc_url( $referer ) . '" />';
```

---

```
======================================
Round Summary

Target:          form-block
Version:         1.8.1
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      echo '<input type="hidden" name="_wp_http_referer" value="' . \esc_url( $referer
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
