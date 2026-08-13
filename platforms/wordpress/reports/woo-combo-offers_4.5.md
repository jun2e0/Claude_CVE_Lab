# Vulnerability Scan Report — `woo-combo-offers` v4.5

- Generated: 2026-08-13 06:21:08Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0fc1a79a632546693bd1d6e2cc51a75a600b2dacb42bb53909f565e4201b60a0`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 XSS — `woo-combo-offers.php:1463` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/woo-combo-offers.php
+++ b/woo-combo-offers.php
@@ -1463 +1463 @@
+// FIX: esc_html( $post_id )   /* or esc_attr / wp_kses_post depending on context */
 value="<?php echo( get_post_meta( $post_id, 'wooco_limit_each_min', true ) ?: '' ); ?>"
```

### 🟢 XSS — `woo-combo-offers.php:1645` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/woo-combo-offers.php
+++ b/woo-combo-offers.php
@@ -1645 +1645 @@
+// FIX: esc_html( $product )   /* or esc_attr / wp_kses_post depending on context */
 echo '<input name="wooco_ids" class="wooco_ids wooco-ids" type="hidden" value="' . get_post_meta( $product->get_id(), 'wooco_ids', true ) . '"/>';
```

## Cross-verified false positives

### ⚫ SQLI — `woo-combo-offers.php:1292` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_col`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/woo-combo-offers.php
+++ b/woo-combo-offers.php
@@ -1292 +1292 @@
+						// FIX: $wpdb->prepare( "... WHERE col = %s", $ids )   /* never interpolate raw */
 						$ids = $wpdb->get_col( $wpdb->prepare( "SELECT post_id FROM $wpdb->postmeta WHERE meta_key='_sku' AND meta_value = %s;", $sku ) );
```

---

```
======================================
Round Summary

Target:          woo-combo-offers
Version:         4.5
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      value="<?php echo( get_post_meta( $post_id, 'wooco_limit_each_min', true ) ?: ''
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
