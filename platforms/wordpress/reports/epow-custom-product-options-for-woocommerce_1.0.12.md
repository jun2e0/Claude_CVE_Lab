# Vulnerability Scan Report — `epow-custom-product-options-for-woocommerce` v1.0.12

- Generated: 2026-08-24 00:55:41Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `cec89b64fdfaf971c8ba18236dddea736f88c88df04c32d81f7e4d139d93c0f6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `admin/settings-helper.php:382` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches printf with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/admin/settings-helper.php
+++ b/admin/settings-helper.php
@@ -382 +382 @@
+				// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 				printf( "<option value='%s' %s>%s</option>", esc_attr( $value ), selected( $saved, $value ), esc_html( $text ) );
```

---

```
======================================
Round Summary

Target:          epow-custom-product-options-for-woocommerce
Version:         1.0.12
Finding:         xss via printf
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      printf( "<option value='%s' %s>%s</option>", esc_attr( $value ), selected( $save
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
