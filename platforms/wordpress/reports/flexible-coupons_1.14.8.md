# Vulnerability Scan Report — `flexible-coupons` v1.14.8

- Generated: 2026-07-29 05:50:05Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1dbca1ddbd845242242ac1bc30db6988f7ab4092252ff292ea8f99078b7ea9c1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `vendor_prefixed/wpdesk/wp-coupons-core/src/Coupons/PDF/Download.php:92` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('vendor_prefixed'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/vendor_prefixed/wpdesk/wp-coupons-core/src/Coupons/PDF/Download.php
+++ b/vendor_prefixed/wpdesk/wp-coupons-core/src/Coupons/PDF/Download.php
@@ -92 +92 @@
+// FIX: esc_html( $pdf )   /* or esc_attr / wp_kses_post depending on context */
 echo $pdf;
```

---

```
======================================
Round Summary

Target:          flexible-coupons
Version:         1.14.8
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
