# Vulnerability Scan Report — `shipping-simulator-for-woocommerce` v2.4.4

- Generated: 2026-07-31 14:53:49Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7d6ec5931f0011fe803d8123470c7ab9f948011366ec2bffa7d41664bf5791ab`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `classes/Admin/Notices.php:22` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/Admin/Notices.php
+++ b/classes/Admin/Notices.php
@@ -22 +22 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo h::get_template( 'notice-donation', [
```

---

```
======================================
Round Summary

Target:          shipping-simulator-for-woocommerce
Version:         2.4.4
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      echo h::get_template( 'notice-donation', [
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
