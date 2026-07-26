# Vulnerability Scan Report — `order-on-mobile-for-woocommerce` v2.3

- Generated: 2026-07-26 15:04:37Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `611428ebbeb577de771dbc6309784b5322902adf602590140df1f693a26e7df8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `admin/class-woocommerce-order-on-whatsapp-admin.php:140` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/class-woocommerce-order-on-whatsapp-admin.php
+++ b/admin/class-woocommerce-order-on-whatsapp-admin.php
@@ -140 +140 @@
+	   // FIX: esc_html( $current_tab )   /* or esc_attr / wp_kses_post depending on context */
 	   echo '<a href="'.admin_url().'admin.php?page=wc-settings&amp;tab=woow_settings_tab" class="nav-tab '.$current_tab.'">'.__( "Woocommerce Order On Whatsapp", "woocommerce-order-on-whatsapp" ).'</a>';
```

---

```
======================================
Round Summary

Target:          order-on-mobile-for-woocommerce
Version:         2.3
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      echo '<a href="'.admin_url().'admin.php?page=wc-settings&amp;tab=woow_settings_t
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
