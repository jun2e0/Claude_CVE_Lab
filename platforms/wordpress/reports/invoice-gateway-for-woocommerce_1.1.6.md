# Vulnerability Scan Report — `invoice-gateway-for-woocommerce` v1.1.6

- Generated: 2026-08-18 00:42:36Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1667aff868e6b4d2172f0ccb12ab00df7bbab07eb57e944af769ec85b05805ed`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `Models/WPAY_Pointer.php:271` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/Models/WPAY_Pointer.php
+++ b/Models/WPAY_Pointer.php
@@ -271 +271 @@
+                            // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
                             var redirectUrl = '<?php echo admin_url( 'admin-ajax.php?action=igfw_dismiss_pointer&key=igfw_dismiss_pointer&nonce=' . wp_create_nonce( 'igfw_dismiss_pointer' ) . '&redirect=' . basename( $_SERVER['REQUEST_URI'] ) ); // phpcs:ignore ?>';
```

---

```
======================================
Round Summary

Target:          invoice-gateway-for-woocommerce
Version:         1.1.6
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      var redirectUrl = '<?php echo admin_url( 'admin-ajax.php?action=igfw_dismiss_poi
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
