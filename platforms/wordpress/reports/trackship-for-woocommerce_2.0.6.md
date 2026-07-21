# Vulnerability Scan Report — `trackship-for-woocommerce` v2.0.6

- Generated: 2026-07-20 16:34:46Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `32444706162761cc546ad8a6a99fa4fe231278961a7424514ea7545d0962ecc2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 3 |
| ⚫ likely_false_positive | 10 |

## Findings (candidates / confirmed)

### 🟠 LFI — `includes/analytics/class-trackship-analytics-rest-api-controller.php:359` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/analytics/class-trackship-analytics-rest-api-controller.php
+++ b/includes/analytics/class-trackship-analytics-rest-api-controller.php
@@ -359 +359 @@
+		// FIX: use an allowlist; validate_file($ids_param) and restrict to a known base dir
 		$ids_param = $request->get_param('include');
```

### 🟢 XSS — `includes/smswoo/class-smswoo-admin.php:500` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/smswoo/class-smswoo-admin.php
+++ b/includes/smswoo/class-smswoo-admin.php
@@ -500 +500 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 <input name="all-shipment-status-sms-delivered" type="checkbox" id="all-shipment-status-sms-delivered" value="yes" <?php echo get_option( 'all-shipment-status-sms-delivered' ) == 1 ? 'checked' : ''; ?> >
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wc-trackship-actions.php:98` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:update_all_shipment_status_delivered`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax update_all_shipment_status_delivered_cb() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/smswoo/class-smswoo-admin.php:47` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:smswoo_settings_tab_save`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax smswoo_settings_tab_save_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/smswoo/class-smswoo-admin.php:53` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:update_all_shipment_status_sms_delivered`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax update_all_shipment_status_sms_delivered() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/class-wc-trackship-actions.php:423` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-trackship-actions.php
+++ b/includes/class-wc-trackship-actions.php
@@ -423 +423 @@
+												// FIX: esc_html( $status )   /* or esc_attr / wp_kses_post depending on context */
 												<a href="https://docs.trackship.com/docs/resources/shipment-status-reference/#trackship-status-messages" class="<?php echo 'pending_trackship' == $status ? 'trackship-tip' : ''; ?> <?php echo esc_html( $class ); ?>" title="<?php echo esc_attr($tip_text); ?>" target="_blank"><?php esc_html_e( 'more info', 'trackship-for-woocommerce' ); ?></a>
```

### ⚫ XSS — `includes/class-wc-trackship-actions.php:639` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-trackship-actions.php
+++ b/includes/class-wc-trackship-actions.php
@@ -639 +639 @@
+				// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 				<option value="<?php echo esc_attr( $value ); ?>" <?php echo esc_attr( isset( $_GET['_shop_order_shipment_status'] ) ? selected( $value, sanitize_text_field( $_GET['_shop_order_shipment_status'] ), false ) : '' ); ?>>
```

### ⚫ XSS — `includes/class-wc-trackship-actions.php:919` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-trackship-actions.php
+++ b/includes/class-wc-trackship-actions.php
@@ -919 +919 @@
+				// FIX: esc_html( $status )   /* or esc_attr / wp_kses_post depending on context */
 				<span class="ts-shipment-status shipment-<?php echo esc_html( sanitize_title($status) ); ?>">
```

### ⚫ XSS — `includes/class-wc-trackship-actions.php:922` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-trackship-actions.php
+++ b/includes/class-wc-trackship-actions.php
@@ -922 +922 @@
+						// FIX: esc_html( $status )   /* or esc_attr / wp_kses_post depending on context */
 						<strong><?php echo esc_html( apply_filters('trackship_status_filter', $status) ); ?></strong>
```

### ⚫ XSS — `includes/class-wc-trackship-actions.php:936` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-trackship-actions.php
+++ b/includes/class-wc-trackship-actions.php
@@ -936 +936 @@
-									<a href="https://docs.trackship.com/docs/resources/shipment-status-reference/#trackship-status-messages" class="<?php echo 'pending_trackship' == $status ? 'trackship-tip' : ''; ?> <?php echo esc_html( $class ); ?>" title="<?php echo esc_html($tip_text); ?>" target="_blank"><?php esc_html_e( 'more info', 'trackship-for-woocommerce' ); ?></a>	
+									// FIX: esc_html( $status )   /* or esc_attr / wp_kses_post depending on context */
+									<a href="https://docs.trackship.com/docs/resources/shipment-status-reference/#trackship-status-messages" class="<?php echo 'pending_trackship' == $status ? 'trackship-tip' : ''; ?> <?php echo esc_html( $class ); ?>" title="<?php echo esc_html($tip_text); ?>" target="_blank"><?php esc_html_e( 'more info', 'trackship-for-woocommerce' ); ?></a>
```

### ⚫ SQLI — `includes/class-wc-trackship-front.php:233` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-trackship-front.php
+++ b/includes/class-wc-trackship-front.php
@@ -233 +233 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $order_id )   /* never interpolate raw */
 			$order_id = $wpdb->get_var( $wpdb->prepare( "SELECT order_id FROM {$wpdb->prefix}trackship_shipment WHERE tracking_number = %s ORDER BY id DESC", $tracking_number ) );
```

### ⚫ XSS — `includes/class-wc-trackship-front.php:257` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-trackship-front.php
+++ b/includes/class-wc-trackship-front.php
@@ -257 +257 @@
+				// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 				echo esc_html( $this->display_tracking_page( $order_id, $tracking_items ) );
```

### ⚫ SQLI — `includes/class-wc-trackship-front.php:285` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-trackship-front.php
+++ b/includes/class-wc-trackship-front.php
@@ -285 +285 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
 			$row = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}trackship_shipment WHERE tracking_number = %s", $tracking_number ) );
```

### ⚫ XSS — `includes/class-wc-trackship-front.php:370` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-trackship-front.php
+++ b/includes/class-wc-trackship-front.php
@@ -370 +370 @@
+							// FIX: esc_html( $order )   /* or esc_attr / wp_kses_post depending on context */
 							<a href="<?php echo esc_url( $order->get_view_order_url() ); ?>" target="_blank">#<?php echo esc_html($order_id); ?></a>
```

### ⚫ XSS — `includes/class-wc-trackship-front.php:985` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-trackship-front.php
+++ b/includes/class-wc-trackship-front.php
@@ -985 +985 @@
+			// FIX: esc_html( $order_id )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" class="order_id_field" value="<?php echo esc_attr( $order_id ); ?>">
```

---

```
======================================
Round Summary

Target:          trackship-for-woocommerce
Version:         2.0.6
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      5  FalsePositives(x-verified): 10
Root Cause:      $ids_param = $request->get_param('include');
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
