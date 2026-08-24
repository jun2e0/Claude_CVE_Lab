# Vulnerability Scan Report — `epow-custom-product-options-for-woocommerce` v1.0.12

- Generated: 2026-08-24 08:19:02Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `cec89b64fdfaf971c8ba18236dddea736f88c88df04c32d81f7e4d139d93c0f6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ XSS — `admin/settings-helper.php:382` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 independent engines (custom, semgrep) agree tainted input reaches printf with no sanitizer/guard on the path.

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
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
