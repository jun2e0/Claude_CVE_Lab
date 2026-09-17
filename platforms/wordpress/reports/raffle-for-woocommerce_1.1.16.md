# Vulnerability Scan Report — `raffle-for-woocommerce` v1.1.16

- Generated: 2026-09-17 12:04:25Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0a34cb956fe156d4458e196f126f9534a8f0c5418a89a3fcf8dde7e9b47ab270`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🔶 PHP_OBJECT_INJECTION — `includes/class-rfwc-instant-win-evaluator.php:250` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/class-rfwc-gift-checkout.php:172` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-rfwc-gift-checkout.php
+++ b/includes/class-rfwc-gift-checkout.php
@@ -172 +172 @@
+					// FIX: esc_html( $cart_item_key )   /* or esc_attr / wp_kses_post depending on context */
 					<div class="rfwc-gift-item-group" data-cart-key="<?php echo esc_attr( $cart_item_key ); ?>" data-is-preflagged="<?php echo $is_gift ? '1' : '0'; ?>">
```

---

```
======================================
Round Summary

Target:          raffle-for-woocommerce
Version:         1.1.16
Finding:         php_object_injection via WRITER
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      update_option( $option_key, $position, false );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
