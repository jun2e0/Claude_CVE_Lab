# Vulnerability Scan Report — `smartbill-facturare-si-gestiune` v3.4.10

- Generated: 2026-07-27 11:09:49Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3492efaf6021793dd1d2849314ba48a26d4ec3b66ace2f1c2db064d833cf399f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `includes/woocommerce-functions.php:174` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/woocommerce-functions.php
+++ b/includes/woocommerce-functions.php
@@ -174 +174 @@
+// FIX: esc_html( $return )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( $return );
```

---

```
======================================
Round Summary

Target:          smartbill-facturare-si-gestiune
Version:         3.4.10
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
