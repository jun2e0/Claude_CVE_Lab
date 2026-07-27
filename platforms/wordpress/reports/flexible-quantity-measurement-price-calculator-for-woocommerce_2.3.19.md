# Vulnerability Scan Report — `flexible-quantity-measurement-price-calculator-for-woocommerce` v2.3.19

- Generated: 2026-07-27 00:31:26Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `108ad595a198378d30b0b8ac281cf6b52c7d26b97dc85f2d27f70982966575af`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ DESERIALIZE — `vendor_prefixed/wpdesk/flexible-quantity-core/src/WooCommerce/Inventory.php:449` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('vendor_prefixed'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/vendor_prefixed/wpdesk/flexible-quantity-core/src/WooCommerce/Inventory.php
+++ b/vendor_prefixed/wpdesk/flexible-quantity-core/src/WooCommerce/Inventory.php
@@ -449 +449 @@
+// FIX: json_decode($measurement_data) OR unserialize($measurement_data, ['allowed_classes' => false])
 $measurement_data = maybe_unserialize($order_items[$item_id]['measurement_data']);
```

---

```
======================================
Round Summary

Target:          flexible-quantity-measurement-price-calculator-for-woocommerce
Version:         2.3.19
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
