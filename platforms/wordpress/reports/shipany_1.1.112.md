# Vulnerability Scan Report — `shipany` v1.1.112

- Generated: 2026-09-18 06:17:33Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9a5e12d401900bbb68f2b0813ae82556dc7bd59bfa96d09b0acd1b532e566819`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 7 |
| 🟡 likely_true_positive_semgrep | 2 |
| 🔶 axis_review | 12 |
| 🟣 authz_review | 2 |
| 🟢 likely_true_positive_dataflow | 4 |
| 🟣 authz_review | 2 |
| ⚪ needs_review | 12 |

## Findings (candidates / confirmed)

### 🟠 SSRF — `includes/abstract-shipany-wc-order.php:187` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom-df, semgrep) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/abstract-shipany-wc-order.php
+++ b/includes/abstract-shipany-wc-order.php
@@ -187 +187 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response= wp_remote_get($lab_url);
```

### 🟠 SSRF — `includes/abstract-shipany-wc-order.php:1630` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom-df, semgrep) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/abstract-shipany-wc-order.php
+++ b/includes/abstract-shipany-wc-order.php
@@ -1630 +1630 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response= wp_remote_get($label_url);
```

### 🟠 SSRF — `includes/abstract-shipany-wc-order.php:1958` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom-df, semgrep) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/abstract-shipany-wc-order.php
+++ b/includes/abstract-shipany-wc-order.php
@@ -1958 +1958 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response= wp_remote_get($lab_url);
```

### 🟠 SSRF — `includes/abstract-shipany-wc-order.php:1996` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom-df, semgrep) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/abstract-shipany-wc-order.php
+++ b/includes/abstract-shipany-wc-order.php
@@ -1996 +1996 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response= wp_remote_get($lab_url);
```

### 🟠 SSRF — `shipany-woocommerce.php:845` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom-df, semgrep) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/shipany-woocommerce.php
+++ b/shipany-woocommerce.php
@@ -845 +845 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get($temp_api_endpoint . 'merchants/self/', array(
```

### 🟠 SSRF — `shipany-woocommerce.php:1220` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom-df, semgrep) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/shipany-woocommerce.php
+++ b/shipany-woocommerce.php
@@ -1220 +1220 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get($temp_api_endpoint . 'couriers/', array(
```

### 🟠 SSRF — `shipany-woocommerce.php:1267` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom-df, semgrep) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/shipany-woocommerce.php
+++ b/shipany-woocommerce.php
@@ -1267 +1267 @@
+// FIX: wp_http_validate_url( $response_merchant ) + host allowlist before the request
 $response_merchant = wp_remote_get($temp_api_endpoint . 'merchants/self/', array(
```

### 🟡 SSRF — `includes/abstract-shipany-wc-order.php:176` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/abstract-shipany-wc-order.php
+++ b/includes/abstract-shipany-wc-order.php
@@ -176 +176 @@
+// FIX: wp_http_validate_url( $wp_shipany_rest_response ) + host allowlist before the request
 $wp_shipany_rest_response = wp_remote_request(
```

### 🟡 SSRF — `includes/abstract-shipany-wc-order.php:1590` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/abstract-shipany-wc-order.php
+++ b/includes/abstract-shipany-wc-order.php
@@ -1590 +1590 @@
+// FIX: wp_http_validate_url( $wp_shipany_rest_response ) + host allowlist before the request
 $wp_shipany_rest_response = wp_remote_post(
```

### 🟢 RCE — `includes/Utils/Args_Parser.php:71` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $s_scheme)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/Utils/Args_Parser.php
+++ b/includes/Utils/Args_Parser.php
@@ -71 +71 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $s_scheme['validate'] ) + allowlist
 call_user_func_array( $s_scheme['validate'], array( $value, $args, $scheme ) );
```

### 🟢 SSRF — `includes/Utils/ShipanyHelper.php:759` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $payload/$wc_order_id)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/Utils/ShipanyHelper.php
+++ b/includes/Utils/ShipanyHelper.php
@@ -759 +759 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get($lab_url);
```

### 🟢 SSRF — `includes/abstract-shipany-wc-order.php:1565` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/abstract-shipany-wc-order.php
+++ b/includes/abstract-shipany-wc-order.php
@@ -1565 +1565 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get($temp_api_endpoint.'merchants/self/', array(
```

### 🟢 PATH_TRAVERSAL — `includes/abstract-shipany-wc-order.php:1632` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/includes/abstract-shipany-wc-order.php
+++ b/includes/abstract-shipany-wc-order.php
@@ -1632 +1632 @@
+// FIX: sanitize_file_name( basename( $label_tracking_info["shipment_id"] ) ) + base-dir containment check
 file_put_contents( SHIPANY()->get_shipany_label_folder_dir() . 'shipany-' . $label_tracking_info["shipment_id"] . '.pdf', $label_pdf_data );
```

### ⚪ XSS — `includes/abstract-shipany-wc-order.php:996` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/abstract-shipany-wc-order.php
+++ b/includes/abstract-shipany-wc-order.php
@@ -996 +996 @@
+				// FIX: esc_html( $order_detail )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<div id="order_status">' . __('Order Status:', 'shipany') . ' '. __($order_detail->cur_stat, 'shipany') . '</div>';
```

### ⚪ XSS — `includes/abstract-shipany-wc-order.php:998` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/abstract-shipany-wc-order.php
+++ b/includes/abstract-shipany-wc-order.php
@@ -998 +998 @@
+				// FIX: esc_html( $order_detail )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<div id="courier_service_plan" class="tooltip" data-title="' . __('The quoted price is just an estimated value.', 'shipany') . '">' . __('Courier Service Plan:', 'shipany') . ' '. __($order_detail->cour_svc_pl, 'shipany') . ' - ' . ShipanyHelper::better_wc_price($order_detail->cour_ttl_cost->val, $order_detail->cour_ttl_cost->ccy) . '</div>';
```

### ⚪ XSS — `includes/abstract-shipany-wc-order.php:1013` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/abstract-shipany-wc-order.php
+++ b/includes/abstract-shipany-wc-order.php
@@ -1013 +1013 @@
+					// FIX: esc_html( $print_button )   /* or esc_attr / wp_kses_post depending on context */
 					$print_button = '<a href="'. $this->get_download_label_url( $order_id ) .'" id="shipany-label-print" class="button button-primary" download target="_blank" disabled="disabled" style="pointer-events: none">' .__( 'Download Waybill Label', 'shipany' ) . '</a>';
```

### ⚪ XSS — `includes/abstract-shipany-wc-order.php:1020` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/abstract-shipany-wc-order.php
+++ b/includes/abstract-shipany-wc-order.php
@@ -1020 +1020 @@
+					// FIX: esc_html( $print_button )   /* or esc_attr / wp_kses_post depending on context */
 					$print_button = '<a href="'. $order_detail->lab_url .'" id="shipany-label-print" class="button button-primary" download target="_blank">' .__( 'Download Waybill Label', 'shipany' ) . '</a>';
```

### ⚪ XSS — `includes/abstract-shipany-wc-order.php:1022` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/abstract-shipany-wc-order.php
+++ b/includes/abstract-shipany-wc-order.php
@@ -1022 +1022 @@
+                        // FIX: esc_html( $inv_print_button )   /* or esc_attr / wp_kses_post depending on context */
                         $inv_print_button = '<a style="margin-top: 14px;" href="'. $order_detail->comm_invoice_url.'" id="shipany-invoice-print" class="button button-primary" target="_blank">' .__( 'Download Commercial Invoice', 'shipany' ) . '</a>';
```

### ⚪ XSS — `includes/abstract-shipany-wc-order.php:1362` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/abstract-shipany-wc-order.php
+++ b/includes/abstract-shipany-wc-order.php
@@ -1362 +1362 @@
+					// FIX: esc_html( $print_button )   /* or esc_attr / wp_kses_post depending on context */
 					$print_button = '<a href="'. $this->get_download_label_url( $order_id ) .'" id="shipany-label-print" class="button button-primary" download target="_blank" disabled="disabled" style="pointer-events: none">' .__( 'Download Waybill Label', 'shipany' ) . '</a>';
```

### ⚪ XSS — `includes/abstract-shipany-wc-order.php:1407` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/abstract-shipany-wc-order.php
+++ b/includes/abstract-shipany-wc-order.php
@@ -1407 +1407 @@
+				// FIX: esc_html( $order_detail )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<div id="order_status">' . __('Order Status:', 'shipany') . ' '. __($order_detail->cur_stat, 'shipany') . '</div>';
```

### ⚪ XSS — `includes/abstract-shipany-wc-order.php:1409` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/abstract-shipany-wc-order.php
+++ b/includes/abstract-shipany-wc-order.php
@@ -1409 +1409 @@
+				// FIX: esc_html( $order_detail )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<div id="courier_service_plan" class="tooltip" data-title="' . __('The quoted price is just an estimated value.', 'shipany') . '">' . __('Courier Service Plan:', 'shipany') . ' '. __($order_detail->cour_svc_pl, 'shipany') . ' - ' . ShipanyHelper::better_wc_price($order_detail->cour_ttl_cost->val, $order_detail->cour_ttl_cost->ccy) . '</div>';
```

### ⚪ OPTIONS_WRITE — `pages/click-collect-widget.php:58` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `add_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/pages/click-collect-widget.php
+++ b/pages/click-collect-widget.php
@@ -58 +58 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         add_option('shipany-selected-locationtype', wc_clean($_POST["locationType"]));
```

### ⚪ OPTIONS_WRITE — `pages/click-collect-widget.php:60` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/pages/click-collect-widget.php
+++ b/pages/click-collect-widget.php
@@ -60 +60 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option('shipany-selected-locationtype', wc_clean($_POST["locationType"]));
```

### ⚪ OPTIONS_WRITE — `pages/click-collect-widget.php:64` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `add_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/pages/click-collect-widget.php
+++ b/pages/click-collect-widget.php
@@ -64 +64 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         add_option('shipany-selected-locationID', wc_clean($_POST['locationId']));
```

### ⚪ OPTIONS_WRITE — `pages/click-collect-widget.php:66` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/pages/click-collect-widget.php
+++ b/pages/click-collect-widget.php
@@ -66 +66 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option('shipany-selected-locationID', wc_clean($_POST['locationId']));
```

### 🟣 BROKEN_ACCESS_CONTROL — `shipany-woocommerce.php:1173` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:on_click_update_address`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Authenticated ajax on_click_update_address() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/abstract-shipany-wc-order.php:75` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wc_shipment_shipany_gen_label_recreate`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax save_meta_box_ajax_recreate() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `includes/abstract-shipany-wc-order.php:322` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in creates_handle_bulk_action_edit_shop_order (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `includes/abstract-shipany-wc-order.php:1550` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in save_meta_box_ajax_recreate (reach=AJAX-AUTH) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `pages/click-collect-widget.php:58` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=shipany-selected-locationtype, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `pages/click-collect-widget.php:60` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=shipany-selected-locationtype, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `pages/click-collect-widget.php:64` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=shipany-selected-locationID, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `pages/click-collect-widget.php:66` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=shipany-selected-locationID, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 SSRF — `includes/abstract-shipany-wc-order.php:187` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `wp_remote_* (no validation)`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** sev:HIGH, body:returned
- **Axis:** `axes/ssrf`
- **Rationale (cross-verification):** axis ssrf: SLASHED-REQUEST reaches an unvalidated wp_remote_* (no validation) from SLASHED-REQUEST in patch_quot_id, and the fetched body is returned to the caller (read-SSRF - the only shape Patchstack has accepted, see §H-7b)

**Suggested fix (diff):**

```diff

```

### 🔶 SSRF — `shipany-woocommerce.php:1220` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `wp_remote_* (no validation)`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** sev:HIGH, body:returned
- **Axis:** `axes/ssrf`
- **Rationale (cross-verification):** axis ssrf: SLASHED-REQUEST reaches an unvalidated wp_remote_* (no validation) from SLASHED-REQUEST in on_change_load_couriers, and the fetched body is returned to the caller (read-SSRF - the only shape Patchstack has accepted, see §H-7b)

**Suggested fix (diff):**

```diff

```

### 🔶 SSRF — `shipany-woocommerce.php:1267` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `wp_remote_* (no validation)`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** sev:HIGH, body:returned
- **Axis:** `axes/ssrf`
- **Rationale (cross-verification):** axis ssrf: SLASHED-REQUEST reaches an unvalidated wp_remote_* (no validation) from SLASHED-REQUEST in on_change_load_couriers, and the fetched body is returned to the caller (read-SSRF - the only shape Patchstack has accepted, see §H-7b)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/abstract-shipany-wc-order.php:1550` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `file write / delete`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler save_meta_box_ajax_recreate is [NO-GUARD | HIGH] with guard=wp_ajax_wc_shipment_shipany_gen_label_recreate and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/abstract-shipany-wc-order.php:1944` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `file write / delete`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler send_pickup_request is [NO-GUARD | HIGH] with guard=wp_ajax_wc_send_pick_up_request and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/abstract-shipany-wc-order.php:164` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `file write / delete`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler patch_quot_id is [NO-GUARD | HIGH] with guard=wp_ajax_wc_patch_quot_id and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          shipany
Version:         1.1.112
Finding:         ssrf via wp_remote
Status:          likely_true_positive
Candidates:      39  FalsePositives(x-verified): 0
Root Cause:      $response= wp_remote_get($lab_url);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
