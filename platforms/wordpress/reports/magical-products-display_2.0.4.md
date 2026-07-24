# Vulnerability Scan Report — `magical-products-display` v2.0.4

- Generated: 2026-07-24 18:28:50Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f6875aa2e6bb44f091d76286be01dc21d56025bf5042a6e229d6b610a3bd2e54`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟢 RCE — `includes/templates/class-mpd-template-builder.php:405` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/templates/class-mpd-template-builder.php
+++ b/includes/templates/class-mpd-template-builder.php
@@ -405 +405 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $options ) + allowlist
 $options = call_user_func( array( $this->conditions, $options_callback ) );
```

## Cross-verified false positives

### ⚫ XSS — `includes/functions/woocommerce-functions.php:602` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions/woocommerce-functions.php
+++ b/includes/functions/woocommerce-functions.php
@@ -602 +602 @@
+					// FIX: esc_html( $price )   /* or esc_attr / wp_kses_post depending on context */
 					<span class="mpd-mini-cart-product-price"><?php echo wp_kses_post( $price ); ?> &times; <?php echo esc_html( $quantity ); ?></span>
```

### ⚫ XSS — `includes/widgets/shop-archive/class-mpd-widget-ordering.php:469` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/widgets/shop-archive/class-mpd-widget-ordering.php
+++ b/includes/widgets/shop-archive/class-mpd-widget-ordering.php
@@ -469 +469 @@
+						// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 						<option value="<?php echo esc_attr( $value ); ?>" <?php selected( $current_orderby, $value ); ?>>
```

---

```
======================================
Round Summary

Target:          magical-products-display
Version:         2.0.4
Finding:         rce via call_user_func
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 2
Root Cause:      $options = call_user_func( array( $this->conditions, $options_callback ) );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
