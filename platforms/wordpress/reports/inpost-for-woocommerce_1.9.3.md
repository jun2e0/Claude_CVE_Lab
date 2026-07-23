# Vulnerability Scan Report — `inpost-for-woocommerce` v1.9.3

- Generated: 2026-07-23 10:43:37Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `703d86af418ad03dac272fa44bc3ad9b409df5ea40eece144f20fb40ed0b6f6d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 6 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 XSS — `src/InspireLabs/WoocommerceInpost/EasyPack_Webhook.php:79` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/src/InspireLabs/WoocommerceInpost/EasyPack_Webhook.php
+++ b/src/InspireLabs/WoocommerceInpost/EasyPack_Webhook.php
@@ -79 +79 @@
+				// FIX: esc_html( $request )   /* or esc_attr / wp_kses_post depending on context */
 				\wc_get_logger()->debug( print_r( $request->get_body(), true ), array( 'source' => 'inpost-pl-webhook' ) );
```

### 🟠 XSS — `src/InspireLabs/WoocommerceInpost/EasyPack_Webhook.php:127` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/src/InspireLabs/WoocommerceInpost/EasyPack_Webhook.php
+++ b/src/InspireLabs/WoocommerceInpost/EasyPack_Webhook.php
@@ -127 +127 @@
+				// FIX: esc_html( $webhook_body )   /* or esc_attr / wp_kses_post depending on context */
 				\wc_get_logger()->debug( print_r( $webhook_body, true ), array( 'source' => 'inpost-pl-webhook' ) );
```

### 🟠 XSS — `src/InspireLabs/WoocommerceInpost/EasyPack_Webhook.php:146` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/src/InspireLabs/WoocommerceInpost/EasyPack_Webhook.php
+++ b/src/InspireLabs/WoocommerceInpost/EasyPack_Webhook.php
@@ -146 +146 @@
+				// FIX: esc_html( $webhook_body )   /* or esc_attr / wp_kses_post depending on context */
 				\wc_get_logger()->debug( print_r( $webhook_body, true ), array( 'source' => 'inpost-pl-webhook' ) );
```

### 🟠 XSS — `src/InspireLabs/WoocommerceInpost/EasyPack_Webhook.php:158` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/src/InspireLabs/WoocommerceInpost/EasyPack_Webhook.php
+++ b/src/InspireLabs/WoocommerceInpost/EasyPack_Webhook.php
@@ -158 +158 @@
+				// FIX: esc_html( $webhook_body )   /* or esc_attr / wp_kses_post depending on context */
 				\wc_get_logger()->debug( print_r( $webhook_body, true ), array( 'source' => 'inpost-pl-webhook' ) );
```

### 🟠 XSS — `src/InspireLabs/WoocommerceInpost/EasyPack_Webhook.php:166` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/src/InspireLabs/WoocommerceInpost/EasyPack_Webhook.php
+++ b/src/InspireLabs/WoocommerceInpost/EasyPack_Webhook.php
@@ -166 +166 @@
+			// FIX: esc_html( $webhook_body )   /* or esc_attr / wp_kses_post depending on context */
 			\wc_get_logger()->debug( print_r( $webhook_body, true ), array( 'source' => 'inpost-pl-webhook-order-' . $this->debud_order_id ) );
```

### 🟠 XSS — `src/InspireLabs/WoocommerceInpost/EasyPack_Webhook.php:184` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/src/InspireLabs/WoocommerceInpost/EasyPack_Webhook.php
+++ b/src/InspireLabs/WoocommerceInpost/EasyPack_Webhook.php
@@ -184 +184 @@
+				// FIX: esc_html( $webhook_body )   /* or esc_attr / wp_kses_post depending on context */
 				\wc_get_logger()->debug( print_r( $webhook_body, true ), array( 'source' => 'inpost-pl-webhook-order-' . $this->debud_order_id ) );
```

### 🟢 XSS — `src/InspireLabs/WoocommerceInpost/EasyPack_Webhook.php:200` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/src/InspireLabs/WoocommerceInpost/EasyPack_Webhook.php
+++ b/src/InspireLabs/WoocommerceInpost/EasyPack_Webhook.php
@@ -200 +200 @@
+// FIX: esc_html( $wc_order )   /* or esc_attr / wp_kses_post depending on context */
 \wc_get_logger()->debug( print_r( $wc_order, true ), array( 'source' => 'inpost-pl-webhook-order-' . $this->debud_order_id ) );
```

### 🟣 BROKEN_ACCESS_CONTROL — `src/InspireLabs/WoocommerceInpost/EasyPack.php:195` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:inpost_product_table`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax inpost_product_table_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `src/InspireLabs/WoocommerceInpost/EasyPack.php:1257` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/InspireLabs/WoocommerceInpost/EasyPack.php
+++ b/src/InspireLabs/WoocommerceInpost/EasyPack.php
@@ -1257 +1257 @@
+		// FIX: esc_html( $data_return )   /* or esc_attr / wp_kses_post depending on context */
 		echo wp_json_encode( $data_return );
```

### ⚫ XSS — `src/InspireLabs/WoocommerceInpost/admin/EasyPack_Custom_Product_List_Table.php:502` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/InspireLabs/WoocommerceInpost/admin/EasyPack_Custom_Product_List_Table.php
+++ b/src/InspireLabs/WoocommerceInpost/admin/EasyPack_Custom_Product_List_Table.php
@@ -502 +502 @@
+				// FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" name="page" value="<?php echo esc_attr( $_REQUEST['page'] ); ?>" />
```

---

```
======================================
Round Summary

Target:          inpost-for-woocommerce
Version:         1.9.3
Finding:         xss via print_r
Status:          likely_true_positive
Candidates:      8  FalsePositives(x-verified): 2
Root Cause:      \wc_get_logger()->debug( print_r( $request->get_body(), true ), array( 'source' 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
