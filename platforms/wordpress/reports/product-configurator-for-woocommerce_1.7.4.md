# Vulnerability Scan Report — `product-configurator-for-woocommerce` v1.7.4

- Generated: 2026-07-27 05:16:23Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `703d11c5ba4ff4fe8404b39b2afb521e2b449014cd5aad08a340015201e15816`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `inc/admin/product.php:35` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mkl_pc_hide_addon_setting`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax hide_addon_setting() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `inc/admin/settings-page.php:1185` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/settings-page.php
+++ b/inc/admin/settings-page.php
@@ -1185 +1185 @@
+			// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 			<p><a href="<?php echo esc_url( add_query_arg( [ 'autofocus[section]' => 'mlk_pc', 'return' => urlencode( esc_url_raw( remove_query_arg( wp_removable_query_args(), wp_unslash( $_SERVER['REQUEST_URI'] ) ) ) ) ], wp_customize_url() ) ); ?>"><?php esc_html_e( 'Edit the theme settings in the customizer', 'product-configurator-for-woocommerce' ); ?></a></p>
```

---

```
======================================
Round Summary

Target:          product-configurator-for-woocommerce
Version:         1.7.4
Finding:         broken_access_control via authed-ajax:mkl_pc_hide_addon_setting
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      wp_ajax_mkl_pc_hide_addon_setting -> hide_addon_setting()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
