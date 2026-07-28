# Vulnerability Scan Report — `activecampaign-for-woocommerce` v2.10.5

- Generated: 2026-07-28 08:26:02Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6094c7824db6a20e98a46f0e0a536b3a4db8f1058a52916d1843010e98b1ea53`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `admin/views/activecampaign-for-woocommerce-abandoned-cart-display.php:337` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/views/activecampaign-for-woocommerce-abandoned-cart-display.php
+++ b/admin/views/activecampaign-for-woocommerce-abandoned-cart-display.php
@@ -337 +337 @@
+// FIX: json_decode($activecampaign_for_woocommerce_ab_cart) OR unserialize($activecampaign_for_woocommerce_ab_cart, ['allowed_classes' => false])
 echo esc_html( maybe_unserialize( $activecampaign_for_woocommerce_ab_cart->cart_ref_json ) );
```

---

```
======================================
Round Summary

Target:          activecampaign-for-woocommerce
Version:         2.10.5
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      echo esc_html( maybe_unserialize( $activecampaign_for_woocommerce_ab_cart->cart_
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
