# Vulnerability Scan Report — `fluid-checkout` v4.2.6

- Generated: 2026-08-04 07:36:53Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `fffbc2460eb33dd5af836bb27ece286cc2d80170e888f123f1d642d5bd09bc90`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🔶 XSS — `inc/compat/themes/compat-theme-Impreza.php:162` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=optimize_assets)

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `inc/checkout-login.php:165` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `login after lookup, nothing verified`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: login after lookup, nothing verified (HIGH) from LOOKUP in maybe_process_login - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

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

---

```
======================================
Round Summary

Target:          fluid-checkout
Version:         4.2.6
Finding:         xss via echo
Status:          axis_review
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      <style id="us-custom-css"><?php echo us_minify_css( $us_custom_css ) ?></style>
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
