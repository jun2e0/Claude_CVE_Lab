# Vulnerability Scan Report — `yoco-payment-gateway` v3.9.4

- Generated: 2026-07-27 02:01:01Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `82b21f965552333a7a0e7ab727ebd83161d488ca082a6c1ddeff74124f15a5c1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `src/Helpers/Logs.php:83` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/Helpers/Logs.php
+++ b/src/Helpers/Logs.php
@@ -83 +83 @@
+// FIX: esc_html( $log_data )   /* or esc_attr / wp_kses_post depending on context */
 echo $log_data;
```

---

```
======================================
Round Summary

Target:          yoco-payment-gateway
Version:         3.9.4
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      echo $log_data;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
