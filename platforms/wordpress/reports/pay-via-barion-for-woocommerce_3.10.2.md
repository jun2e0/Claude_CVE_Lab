# Vulnerability Scan Report — `pay-via-barion-for-woocommerce` v3.10.2

- Generated: 2026-07-25 05:11:47Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2cf03701f1574552e22968ad9eafca6c2c0bdf7271d993ff26797a4273a25360`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟠 OPEN_REDIRECT — `includes/class-wc-gateway-barion-return-from-payment.php:58` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-gateway-barion-return-from-payment.php
+++ b/includes/class-wc-gateway-barion-return-from-payment.php
@@ -58 +58 @@
+                // FIX: wp_safe_redirect( wp_validate_redirect( $this, home_url() ) )
                 wp_redirect($this->gateway->get_return_url($order));
```

### 🟠 OPEN_REDIRECT — `includes/class-wc-gateway-barion-return-from-payment.php:64` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-gateway-barion-return-from-payment.php
+++ b/includes/class-wc-gateway-barion-return-from-payment.php
@@ -64 +64 @@
+                // FIX: wp_safe_redirect( wp_validate_redirect( $order, home_url() ) )
                 wp_redirect( $order->get_cancel_order_url() );
```

### 🟠 OPEN_REDIRECT — `includes/class-wc-gateway-barion-return-from-payment.php:83` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-gateway-barion-return-from-payment.php
+++ b/includes/class-wc-gateway-barion-return-from-payment.php
@@ -83 +83 @@
+        // FIX: wp_safe_redirect( wp_validate_redirect( $this, home_url() ) )
         wp_redirect($this->gateway->get_return_url($order));
```

### 🟣 BROKEN_ACCESS_CONTROL — `index.php:63` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:custom_admin_ad_dismiss`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax custom_admin_ad_dismiss() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          pay-via-barion-for-woocommerce
Version:         3.10.2
Finding:         open_redirect via wp_redirect
Status:          likely_true_positive
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      wp_redirect($this->gateway->get_return_url($order));
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
