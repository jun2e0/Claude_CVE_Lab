# Vulnerability Scan Report — `fluid-checkout` v4.2.6

- Generated: 2026-08-05 02:07:13Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `fffbc2460eb33dd5af836bb27ece286cc2d80170e888f123f1d642d5bd09bc90`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

> Knowledge base has 3 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ XSS — `inc/compat/plugins/compat-plugin-gls-shipping-for-woocommerce.php:423` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/compat/plugins/compat-plugin-gls-shipping-for-woocommerce.php
+++ b/inc/compat/plugins/compat-plugin-gls-shipping-for-woocommerce.php
@@ -423 +423 @@
+		// FIX: esc_html( $terminal_data )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<input type="hidden" id="gls_shipping-terminal" name="gls_shipping-terminal" value="'. esc_attr( $terminal_data ) .'" class="validate-gls-shipping">';
```

### ⚫ XSS — `inc/compat/themes/compat-theme-Impreza.php:162` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=optimize_assets)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          fluid-checkout
Version:         4.2.6
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
