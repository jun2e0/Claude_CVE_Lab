# Vulnerability Scan Report — `paid-member-subscriptions` v3.0.8

- Generated: 2026-07-22 09:41:33Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `320ef56383b3e211acdc243cbb25adeeb10697b3b6a48eb9ab84f4cc4f8a7119`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 10 |
| 🟡 likely_true_positive_semgrep | 5 |
| 🔵 inconclusive_authgated | 2 |
| 🟣 authz_review | 2 |
| ⚪ needs_review | 3 |
| ⚫ likely_false_positive | 90 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/admin/class-admin-reports.php:635` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-admin-reports.php
+++ b/includes/admin/class-admin-reports.php
@@ -635 +635 @@
+            // FIX: esc_html( $_GET['pms-filter-time'] )   /* or esc_attr / wp_kses_post depending on context */
             <div class="pms-custom-date-range-options" id="pms-custom-date-range-options" style="<?php echo !empty( $_GET['pms-filter-time'] ) && $_GET['pms-filter-time'] === 'custom_date' ? '' : 'display:none' ?>">
```

### 🟠 LFI — `includes/admin/export/class-batch-export-members.php:74` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/admin/export/class-batch-export-members.php
+++ b/includes/admin/export/class-batch-export-members.php
@@ -74 +74 @@
+        // FIX: use an allowlist; validate_file($include_sensitive) and restrict to a known base dir
         $include_sensitive = ( isset( $_REQUEST['pms-plan-to-export-include-sensitive'] ) && $_REQUEST['pms-plan-to-export-include-sensitive'] === 'enabled' ? true : false );
```

### 🟠 LFI — `includes/admin/export/class-batch-export-members.php:117` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/admin/export/class-batch-export-members.php
+++ b/includes/admin/export/class-batch-export-members.php
@@ -117 +117 @@
+        // FIX: use an allowlist; validate_file($include_sensitive) and restrict to a known base dir
         $include_sensitive = ( isset( $_REQUEST['pms-plan-to-export-include-sensitive'] ) && $_REQUEST['pms-plan-to-export-include-sensitive'] === 'enabled' ? true : false );
```

### 🟠 XSS — `includes/admin/functions-admin.php:835` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/functions-admin.php
+++ b/includes/admin/functions-admin.php
@@ -835 +835 @@
+    // FIX: esc_html( $pagenow )   /* or esc_attr / wp_kses_post depending on context */
     <div id="pms-create-pricing-page-modal" class="pms-modal cozmoslabs-wrap pms-create-pricing-page-modal <?php if( $pagenow === 'admin.php' && isset( $_GET['page'] ) && $_GET['page'] === 'pms-dashboard-page' ) { echo 'pms-modal-dashboard'; } ?>">
```

### 🟠 XSS — `includes/modules/labels-edit/assets/lib/wck-api/wordpress-creation-kit.php:310` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [interprocedural (param $meta)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/modules/labels-edit/assets/lib/wck-api/wordpress-creation-kit.php
+++ b/includes/modules/labels-edit/assets/lib/wck-api/wordpress-creation-kit.php
@@ -310 +310 @@
+		// FIX: esc_html( $meta )   /* or esc_attr / wp_kses_post depending on context */
 		<div id="<?php echo $meta ?>" style="padding:10px 0;" class="wck-add-form<?php if( $this->args['single'] ) echo ' single' ?> <?php if( !empty( $wck_update_container_css_class ) ) echo $wck_update_container_css_class; ?>">
```

### 🟠 XSS — `includes/modules/labels-edit/assets/lib/wck-api/wordpress-creation-kit.php:328` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [interprocedural (param $meta)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/modules/labels-edit/assets/lib/wck-api/wordpress-creation-kit.php
+++ b/includes/modules/labels-edit/assets/lib/wck-api/wordpress-creation-kit.php
@@ -328 +328 @@
+                                // FIX: esc_html( $meta )   /* or esc_attr / wp_kses_post depending on context */
                                 <?php echo self::wck_output_form_field( $meta, $details, $value, $context, $post_id ); ?>
```

### 🟠 XSS — `includes/modules/labels-edit/assets/lib/wck-api/wordpress-creation-kit.php:343` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [interprocedural (param $meta)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/modules/labels-edit/assets/lib/wck-api/wordpress-creation-kit.php
+++ b/includes/modules/labels-edit/assets/lib/wck-api/wordpress-creation-kit.php
@@ -343 +343 @@
+                    // FIX: esc_html( $meta )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="hidden" name="_wckmetaname_<?php echo $meta ?>#wck" value="true">
```

### 🟠 XSS — `includes/modules/labels-edit/assets/lib/wck-api/wordpress-creation-kit.php:347` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [interprocedural (param $meta)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/modules/labels-edit/assets/lib/wck-api/wordpress-creation-kit.php
+++ b/includes/modules/labels-edit/assets/lib/wck-api/wordpress-creation-kit.php
@@ -347 +347 @@
+		// FIX: esc_html( $meta )   /* or esc_attr / wp_kses_post depending on context */
 		<script>wck_set_to_widest( '.field-label', '<?php echo $meta ?>' );</script>
```

### 🟠 XSS — `includes/modules/labels-edit/assets/lib/wck-api/wordpress-creation-kit.php:927` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/modules/labels-edit/assets/lib/wck-api/wordpress-creation-kit.php
+++ b/includes/modules/labels-edit/assets/lib/wck-api/wordpress-creation-kit.php
@@ -927 +927 @@
+		// FIX: esc_html( $meta )   /* or esc_attr / wp_kses_post depending on context */
 		echo self::wck_output_meta_content($meta, $id, $this->args['meta_array']);
```

### 🟠 XSS — `includes/modules/labels-edit/assets/lib/wck-api/wordpress-creation-kit.php:954` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/modules/labels-edit/assets/lib/wck-api/wordpress-creation-kit.php
+++ b/includes/modules/labels-edit/assets/lib/wck-api/wordpress-creation-kit.php
@@ -954 +954 @@
+		// FIX: esc_html( $meta )   /* or esc_attr / wp_kses_post depending on context */
 		echo self::wck_output_entry_content( $meta, $id, $this->args['meta_array'], $results, $element_id );
```

### 🟡 SSRF — `includes/admin/class-edd-sl-plugin-updater.php:924` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-edd-sl-plugin-updater.php
+++ b/includes/admin/class-edd-sl-plugin-updater.php
@@ -924 +924 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( $this->store_url, array( 'timeout' => 15, 'sslverify' => false, 'body' => $api_params ) );
```

### 🟡 XSS — `includes/admin/views/view-page-payments-add-new-edit.php:82` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/view-page-payments-add-new-edit.php
+++ b/includes/admin/views/view-page-payments-add-new-edit.php
@@ -82 +82 @@
+// FIX: esc_html( $form_data['pms-member-username'] )   /* or esc_attr / wp_kses_post depending on context */
 echo '<option ' . ( ! empty( $form_data['pms-member-username'] ) ? selected( $form_data['pms-member-username'], $user->ID, false ) : '' ) . ' value="' . esc_attr( $user->ID ) . '">' . esc_html( apply_filters( 'pms_add_new_payment_dropdown_display_name', $display_name, $user->ID, $form_data ) ) . '</option>';
```

### 🟡 XSS — `includes/admin/views/view-page-payments-add-new-edit.php:271` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/view-page-payments-add-new-edit.php
+++ b/includes/admin/views/view-page-payments-add-new-edit.php
@@ -271 +271 @@
+// FIX: esc_html( $payment_status )   /* or esc_attr / wp_kses_post depending on context */
 echo '<option ' . selected( $payment_status, $status_slug, false ) . ' value="' . esc_attr( $status_slug ) . '">' . esc_html( $status_name ) . '</option>';
```

### 🟡 SSRF — `includes/gateways/paypal/class-ipn-verify.php:59` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/gateways/paypal/class-ipn-verify.php
+++ b/includes/gateways/paypal/class-ipn-verify.php
@@ -59 +59 @@
+// FIX: wp_http_validate_url( $request ) + host allowlist before the request
 $request = wp_remote_post( $this->get_endpoint(), $args );
```

### 🟡 SSRF — `includes/gateways/stripe/admin/functions-admin-connect.php:30` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/gateways/stripe/admin/functions-admin-connect.php
+++ b/includes/gateways/stripe/admin/functions-admin-connect.php
@@ -30 +30 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( add_query_arg( $args, 'https://www.cozmoslabs.com/' ) );
```

### 🔵 XSS — `includes/modules/labels-edit/assets/lib/wck-api/wordpress-creation-kit.php:988` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/modules/labels-edit/assets/lib/wck-api/wordpress-creation-kit.php
+++ b/includes/modules/labels-edit/assets/lib/wck-api/wordpress-creation-kit.php
@@ -988 +988 @@
+		// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 		echo self::mb_update_form($this->args['meta_array'], $meta, $id, $element_id);
```

### 🔵 LFI — `includes/modules/labels-edit/includes/class-pmsle-import.php:44` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/modules/labels-edit/includes/class-pmsle-import.php
+++ b/includes/modules/labels-edit/includes/class-pmsle-import.php
@@ -44 +44 @@
+				// FIX: use an allowlist; validate_file($json_content) and restrict to a known base dir
 				$json_content = file_get_contents( $_FILES['pmsle-upload']['tmp_name'] ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
```

### ⚪ LFI — `includes/functions-subscription-plan.php:467` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/functions-subscription-plan.php
+++ b/includes/functions-subscription-plan.php
@@ -467 +467 @@
+    // FIX: use an allowlist; validate_file($output) and restrict to a known base dir
     return apply_filters( 'pms_output_subscription_plans', $output, $include, $exclude_id_group, $member, $pms_settings, $subscription_plans, $form_location );
```

### ⚪ LFI — `includes/functions-subscription-plan.php:671` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/functions-subscription-plan.php
+++ b/includes/functions-subscription-plan.php
@@ -671 +671 @@
+    // FIX: use an allowlist; validate_file($output) and restrict to a known base dir
     function pms_renewal_option_field( $output, $include, $exclude_id_group, $member, $pms_settings, $subscription_plans, $form_location ) {
```

### ⚪ XSS — `includes/modules/labels-edit/assets/lib/wck-api/wordpress-creation-kit.php:200` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/modules/labels-edit/assets/lib/wck-api/wordpress-creation-kit.php
+++ b/includes/modules/labels-edit/assets/lib/wck-api/wordpress-creation-kit.php
@@ -200 +200 @@
+            // FIX: esc_html( $metabox['args'] )   /* or esc_attr / wp_kses_post depending on context */
             echo self::wck_output_meta_content($metabox['args']['meta_name'], $post_id, $metabox['args']['meta_array']);
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/class-admin-dashboard.php:64` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:pms_dismiss_setup_widget`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax pms_dismiss_setup_widget_handler() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/class-admin-setup-wizard.php:21` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dismiss_newsletter_subscribe`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax dismiss_newsletter_subscribe() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `includes/functions-plugin-compatibilities.php:56` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** auth
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/includes/functions-plugin-compatibilities.php
+++ b/includes/functions-plugin-compatibilities.php
@@ -56 +56 @@
+                     // FIX: wp_safe_redirect( wp_validate_redirect( $_REQUEST['redirect_to'], home_url() ) )
                      wp_redirect(wp_sanitize_redirect( $_REQUEST['redirect_to'] ));
```

### ⚫ LFI — `includes/gateways/paypal/ipnlistener.php:269` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/gateways/paypal/ipnlistener.php
+++ b/includes/gateways/paypal/ipnlistener.php
@@ -269 +269 @@
+                // FIX: use an allowlist; validate_file($encoded_data) and restrict to a known base dir
                 $encoded_data .= '&'.file_get_contents('php://input');
```

### ⚫ LFI — `includes/gateways/paypal_connect/class-payment-gateway-paypal-connect.php:887` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/gateways/paypal_connect/class-payment-gateway-paypal-connect.php
+++ b/includes/gateways/paypal_connect/class-payment-gateway-paypal-connect.php
@@ -887 +887 @@
+        // FIX: use an allowlist; validate_file($input) and restrict to a known base dir
         $input = @file_get_contents( "php://input" );
```

### ⚫ LFI — `includes/gateways/paypal_connect/class-payment-gateway-paypal-connect.php:2096` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/gateways/paypal_connect/class-payment-gateway-paypal-connect.php
+++ b/includes/gateways/paypal_connect/class-payment-gateway-paypal-connect.php
@@ -2096 +2096 @@
+        // FIX: use an allowlist; validate_file($raw_body) and restrict to a known base dir
         $raw_body = file_get_contents( 'php://input' );
```

### ⚫ LFI — `includes/gateways/stripe/class-payment-gateway-stripe-connect.php:1498` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/gateways/stripe/class-payment-gateway-stripe-connect.php
+++ b/includes/gateways/stripe/class-payment-gateway-stripe-connect.php
@@ -1498 +1498 @@
+        // FIX: use an allowlist; validate_file($input) and restrict to a known base dir
         $input = @file_get_contents("php://input");
```

### ⚫ SSRF — `includes/modules/recaptcha/includes/functions-field-validate.php:72` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/modules/recaptcha/includes/functions-field-validate.php
+++ b/includes/modules/recaptcha/includes/functions-field-validate.php
@@ -72 +72 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( 'https://www.google.com/recaptcha/api/siteverify',
```

### ⚫ OPEN_REDIRECT — `extend/woocommerce/functions-content-restriction.php:531` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [second-order stored->read]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/extend/woocommerce/functions-content-restriction.php
+++ b/extend/woocommerce/functions-content-restriction.php
@@ -531 +531 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $redirect_url, home_url() ) )
 wp_redirect( pms_add_missing_http( $redirect_url ) );
```

### ⚫ OPEN_REDIRECT — `includes/class-subscription-plan.php:460` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [interprocedural (param $post_id)]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/includes/class-subscription-plan.php
+++ b/includes/class-subscription-plan.php
@@ -460 +460 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $new_id, home_url() ) )
 wp_redirect( admin_url( 'post.php?action=edit&post=' . $new_id ) );
```

### ⚫ OPEN_REDIRECT — `includes/features/discount-codes/includes/class-discount-code.php:236` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [interprocedural (param $post_id)]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/includes/features/discount-codes/includes/class-discount-code.php
+++ b/includes/features/discount-codes/includes/class-discount-code.php
@@ -236 +236 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $new_id, home_url() ) )
 wp_redirect( admin_url( 'post.php?action=edit&post=' . $new_id ) );
```

### ⚫ OPEN_REDIRECT — `includes/functions-content-restriction.php:757` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [second-order stored->read]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/includes/functions-content-restriction.php
+++ b/includes/functions-content-restriction.php
@@ -757 +757 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $redirect_url, home_url() ) )
 wp_redirect( apply_filters( 'pms_restricted_post_redirect_url', $redirect_url ) );
```

### ⚫ XSS — `includes/admin/class-admin-members-list-table.php:230` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-admin-members-list-table.php
+++ b/includes/admin/class-admin-members-list-table.php
@@ -230 +230 @@
+                // FIX: esc_html( $_GET['pms-view'] )   /* or esc_attr / wp_kses_post depending on context */
                 echo '<input type="hidden" id="pms-view" name="pms-view" value="'. esc_attr( sanitize_text_field( $_GET['pms-view'] )) .'">';
```

### ⚫ XSS — `includes/admin/class-admin-payments-list-table.php:184` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-admin-payments-list-table.php
+++ b/includes/admin/class-admin-payments-list-table.php
@@ -184 +184 @@
+            // FIX: esc_html( $_GET['pms-view'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<input type="hidden" id="pms-view" name="pms-view" value="'. esc_attr( sanitize_text_field( $_GET['pms-view'] )) .'">';
```

### ⚫ XSS — `includes/admin/class-admin-reports.php:620` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-admin-reports.php
+++ b/includes/admin/class-admin-reports.php
@@ -620 +620 @@
+                      // FIX: esc_html( $_GET['pms-filter-time'] )   /* or esc_attr / wp_kses_post depending on context */
                       echo '<option value="this_month"' . ( !empty( $_GET['pms-filter-time'] ) ? selected( 'this_month', sanitize_text_field( $_GET['pms-filter-time'] ), false ) : '' ) . '>' . esc_html__('This Month', 'paid-member-subscriptions') . '</option>';
```

### ⚫ XSS — `includes/admin/class-admin-reports.php:621` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-admin-reports.php
+++ b/includes/admin/class-admin-reports.php
@@ -621 +621 @@
+                      // FIX: esc_html( $_GET['pms-filter-time'] )   /* or esc_attr / wp_kses_post depending on context */
                       echo '<option value="today"' . ( !empty( $_GET['pms-filter-time'] ) ? selected( 'today', sanitize_text_field( $_GET['pms-filter-time'] ), false ) : '' ) . '>' . esc_html__('Today', 'paid-member-subscriptions') . '</option>';
```

### ⚫ XSS — `includes/admin/class-admin-reports.php:622` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-admin-reports.php
+++ b/includes/admin/class-admin-reports.php
@@ -622 +622 @@
+                      // FIX: esc_html( $_GET['pms-filter-time'] )   /* or esc_attr / wp_kses_post depending on context */
                       echo '<option value="yesterday"' . ( !empty( $_GET['pms-filter-time'] ) ? selected( 'yesterday', sanitize_text_field( $_GET['pms-filter-time'] ), false ) : '' ) . '>' . esc_html__('Yesterday', 'paid-member-subscriptions') . '</option>';
```

### ⚫ XSS — `includes/admin/class-admin-reports.php:623` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-admin-reports.php
+++ b/includes/admin/class-admin-reports.php
@@ -623 +623 @@
+                      // FIX: esc_html( $_GET['pms-filter-time'] )   /* or esc_attr / wp_kses_post depending on context */
                       echo '<option value="this_week"' . ( !empty( $_GET['pms-filter-time'] ) ? selected( 'this_week', sanitize_text_field( $_GET['pms-filter-time'] ), false ) : '' ) . '>' . esc_html__('This Week', 'paid-member-subscriptions') . '</option>';
```

### ⚫ XSS — `includes/admin/class-admin-reports.php:624` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-admin-reports.php
+++ b/includes/admin/class-admin-reports.php
@@ -624 +624 @@
+                      // FIX: esc_html( $_GET['pms-filter-time'] )   /* or esc_attr / wp_kses_post depending on context */
                       echo '<option value="last_week"' . ( !empty( $_GET['pms-filter-time'] ) ? selected( 'last_week', sanitize_text_field( $_GET['pms-filter-time'] ), false ) : '' ) . '>' . esc_html__('Last Week', 'paid-member-subscriptions') . '</option>';
```

### ⚫ XSS — `includes/admin/class-admin-reports.php:625` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-admin-reports.php
+++ b/includes/admin/class-admin-reports.php
@@ -625 +625 @@
+                      // FIX: esc_html( $_GET['pms-filter-time'] )   /* or esc_attr / wp_kses_post depending on context */
                       echo '<option value="30days"' . ( !empty( $_GET['pms-filter-time'] ) ? selected( '30days', sanitize_text_field( $_GET['pms-filter-time'] ), false ) : '' ) . '>' . esc_html__('Last 30 days', 'paid-member-subscriptions') . '</option>';
```

### ⚫ XSS — `includes/admin/class-admin-reports.php:626` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-admin-reports.php
+++ b/includes/admin/class-admin-reports.php
@@ -626 +626 @@
+                      // FIX: esc_html( $_GET['pms-filter-time'] )   /* or esc_attr / wp_kses_post depending on context */
                       echo '<option value="last_month"' . ( !empty( $_GET['pms-filter-time'] ) ? selected( 'last_month', sanitize_text_field( $_GET['pms-filter-time'] ), false ) : '' ) . '>' . esc_html__('Last Month', 'paid-member-subscriptions') . '</option>';
```

### ⚫ XSS — `includes/admin/class-admin-reports.php:627` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-admin-reports.php
+++ b/includes/admin/class-admin-reports.php
@@ -627 +627 @@
+                      // FIX: esc_html( $_GET['pms-filter-time'] )   /* or esc_attr / wp_kses_post depending on context */
                       echo '<option value="this_year"' . ( !empty( $_GET['pms-filter-time'] ) ? selected( 'this_year', sanitize_text_field( $_GET['pms-filter-time'] ), false ) : '' ) . '>' . esc_html__('This Year', 'paid-member-subscriptions') . '</option>';
```

### ⚫ XSS — `includes/admin/class-admin-reports.php:628` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-admin-reports.php
+++ b/includes/admin/class-admin-reports.php
@@ -628 +628 @@
+                      // FIX: esc_html( $_GET['pms-filter-time'] )   /* or esc_attr / wp_kses_post depending on context */
                       echo '<option value="last_year"' . ( !empty( $_GET['pms-filter-time'] ) ? selected( 'last_year', sanitize_text_field( $_GET['pms-filter-time'] ), false ) : '' ) . '>' . esc_html__('Last Year', 'paid-member-subscriptions') . '</option>';
```

### ⚫ XSS — `includes/admin/class-admin-reports.php:629` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-admin-reports.php
+++ b/includes/admin/class-admin-reports.php
@@ -629 +629 @@
+                      // FIX: esc_html( $_GET['pms-filter-time'] )   /* or esc_attr / wp_kses_post depending on context */
                       echo '<option value="custom_date"' . ( !empty( $_GET['pms-filter-time'] ) ? selected( 'custom_date', sanitize_text_field( $_GET['pms-filter-time'] ), false ) : '' ) . '>' . esc_html__('Custom Range', 'paid-member-subscriptions') . '</option>';
```

### ⚫ XSS — `includes/admin/class-admin-reports.php:638` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-admin-reports.php
+++ b/includes/admin/class-admin-reports.php
@@ -638 +638 @@
+                // FIX: esc_html( $_GET['pms-filter-time-start-date'] )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="text" id="pms-reports-start-date" name="pms-filter-time-start-date" class="pms_datepicker" value="<?php echo esc_attr( isset( $_GET['pms-filter-time-start-date'] ) ? sanitize_text_field( $_GET['pms-filter-time-start-date'] ) : '' ); ?>">
```

### ⚫ XSS — `includes/admin/class-admin-reports.php:643` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-admin-reports.php
+++ b/includes/admin/class-admin-reports.php
@@ -643 +643 @@
+                // FIX: esc_html( $_GET['pms-filter-time-end-date'] )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="text" id="pms-reports-expiration-date" name="pms-filter-time-end-date" class="pms_datepicker" value="<?php echo esc_attr( isset( $_GET['pms-filter-time-end-date'] ) ? sanitize_text_field( $_GET['pms-filter-time-end-date'] ) : '' ); ?>">
```

### ⚫ XSS — `includes/admin/class-admin-subscription-plans.php:1288` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-admin-subscription-plans.php
+++ b/includes/admin/class-admin-subscription-plans.php
@@ -1288 +1288 @@
+        // FIX: esc_html( $action )   /* or esc_attr / wp_kses_post depending on context */
         echo '<div id="pms-add-subscription-plan-subtitle">' . sprintf( esc_html__( 'This will be %s for the %s subscription plan.', 'paid-member-subscriptions' ), '<strong>' . esc_html( $action ) . '</strong>', '<strong>' . esc_html( $subscription_plan->name ) . '</strong>' ) . '</div>';
```

### ⚫ XSS — `includes/admin/class-admin-subscription-plans.php:1691` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-admin-subscription-plans.php
+++ b/includes/admin/class-admin-subscription-plans.php
@@ -1691 +1691 @@
+                // FIX: esc_html( $messages[ (int)$_GET['pms-subscription-error'] )   /* or esc_attr / wp_kses_post depending on context */
                 echo '<p>' . esc_html( $messages[ (int)$_GET['pms-subscription-error'] ] ) . '</p>';
```

### ⚫ XSS — `includes/admin/class-admin-subscriptions-list-table.php:209` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-admin-subscriptions-list-table.php
+++ b/includes/admin/class-admin-subscriptions-list-table.php
@@ -209 +209 @@
+            // FIX: esc_html( $_GET['pms-view'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<input type="hidden" id="pms-view" name="pms-view" value="'. esc_attr( sanitize_text_field( $_GET['pms-view'] )) .'">';
```

### ⚫ XSS — `includes/admin/class-edd-sl-plugin-updater.php:888` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-edd-sl-plugin-updater.php
+++ b/includes/admin/class-edd-sl-plugin-updater.php
@@ -888 +888 @@
+                // FIX: esc_html( $_GET['message'] )   /* or esc_attr / wp_kses_post depending on context */
                 <p><?php echo wp_kses_post( urldecode( $_GET['message'] ) );//phpcs:ignore ?></p>
```

### ⚫ XSS — `includes/admin/views/view-page-members-add-new-bulk.php:53` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/view-page-members-add-new-bulk.php
+++ b/includes/admin/views/view-page-members-add-new-bulk.php
@@ -53 +53 @@
+                        // FIX: esc_html( $role_slug )   /* or esc_attr / wp_kses_post depending on context */
                         echo '<option value="' . esc_attr( $role_slug ) . '" ' . ( !empty( $_POST['pms-filter-user-role'] ) ? selected( $role_slug, sanitize_text_field( $_POST['pms-filter-user-role'] ), false ) : '' ) . '>' . esc_html( $role_name ) . '</option>';
```

### ⚫ XSS — `includes/admin/views/view-page-members-list-table.php:62` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/view-page-members-list-table.php
+++ b/includes/admin/views/view-page-members-list-table.php
@@ -62 +62 @@
+                                                // FIX: esc_html( $subscription_plan )   /* or esc_attr / wp_kses_post depending on context */
                                                 <option value="<?php echo esc_attr( $subscription_plan->id ); ?>" <?php echo !empty( $_GET['pms-filter-subscription-plan'] ) ? selected( $subscription_plan->id, sanitize_text_field( $_GET['pms-filter-subscription-plan'] ), false ) : ''; ?>><?php echo esc_html( $subscription_plan->name ); ?></option>
```

### ⚫ XSS — `includes/admin/views/view-page-members-list-table.php:84` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/view-page-members-list-table.php
+++ b/includes/admin/views/view-page-members-list-table.php
@@ -84 +84 @@
+                                                    // FIX: esc_html( $payment_gateways_keys[$i] )   /* or esc_attr / wp_kses_post depending on context */
                                                     <option value="<?php echo esc_attr( $payment_gateways_keys[$i] ); ?>" <?php echo !empty( $_GET['pms-filter-payment-gateway'] ) ? selected( $payment_gateways_keys[$i], sanitize_text_field( $_GET['pms-filter-payment-gateway'] ), false ) : ''; ?>><?php echo esc_html( $payment_gateway['display_name_admin'] ); ?></option>
```

### ⚫ XSS — `includes/admin/views/view-page-members-list-table.php:94` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/view-page-members-list-table.php
+++ b/includes/admin/views/view-page-members-list-table.php
@@ -94 +94 @@
+                                            // FIX: esc_html( $_GET['pms-filter-start-date'] )   /* or esc_attr / wp_kses_post depending on context */
                                             <option value="last_week" <?php echo !empty( $_GET['pms-filter-start-date'] ) ? selected( "last_week", sanitize_text_field( $_GET['pms-filter-start-date'] ), false ) : ''; ?>><?php esc_html_e( 'Last 7 Days', 'paid-member-subscriptions' ); ?></option>
```

### ⚫ XSS — `includes/admin/views/view-page-members-list-table.php:95` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/view-page-members-list-table.php
+++ b/includes/admin/views/view-page-members-list-table.php
@@ -95 +95 @@
+                                            // FIX: esc_html( $_GET['pms-filter-start-date'] )   /* or esc_attr / wp_kses_post depending on context */
                                             <option value="last_month" <?php echo !empty( $_GET['pms-filter-start-date'] ) ? selected( "last_month", sanitize_text_field( $_GET['pms-filter-start-date'] ), false ) : ''; ?>><?php esc_html_e( 'Last 30 Days', 'paid-member-subscriptions' ); ?></option>
```

### ⚫ XSS — `includes/admin/views/view-page-members-list-table.php:96` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/view-page-members-list-table.php
+++ b/includes/admin/views/view-page-members-list-table.php
@@ -96 +96 @@
+                                            // FIX: esc_html( $_GET['pms-filter-start-date'] )   /* or esc_attr / wp_kses_post depending on context */
                                             <option value="last_year" <?php echo !empty( $_GET['pms-filter-start-date'] ) ? selected( "last_year", sanitize_text_field( $_GET['pms-filter-start-date'] ), false ) : ''; ?>><?php esc_html_e( 'Last Year', 'paid-member-subscriptions' ); ?></option>
```

### ⚫ XSS — `includes/admin/views/view-page-members-list-table.php:97` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/view-page-members-list-table.php
+++ b/includes/admin/views/view-page-members-list-table.php
@@ -97 +97 @@
+                                            // FIX: esc_html( $_GET['pms-filter-start-date'] )   /* or esc_attr / wp_kses_post depending on context */
                                             <option value="custom" <?php echo !empty( $_GET['pms-filter-start-date'] ) ? selected( "custom", sanitize_text_field( $_GET['pms-filter-start-date'] ), false ) : ''; ?>><?php esc_html_e( 'Custom', 'paid-member-subscriptions' ); ?></option>
```

### ⚫ XSS — `includes/admin/views/view-page-members-list-table.php:103` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/view-page-members-list-table.php
+++ b/includes/admin/views/view-page-members-list-table.php
@@ -103 +103 @@
+                                        // FIX: esc_html( $_GET['pms-datepicker-start-date-beginning'] )   /* or esc_attr / wp_kses_post depending on context */
                                         <input id="pms-datepicker-start-date-beginning" type="text" name="pms-datepicker-start-date-beginning" class="datepicker" value="<?php echo !empty( $_GET['pms-datepicker-start-date-beginning'] ) ? esc_attr( sanitize_text_field( $_GET['pms-datepicker-start-date-beginning'] ) ) : ''; ?>">
```

### ⚫ XSS — `includes/admin/views/view-page-members-list-table.php:106` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/view-page-members-list-table.php
+++ b/includes/admin/views/view-page-members-list-table.php
@@ -106 +106 @@
+                                        // FIX: esc_html( $_GET['pms-datepicker-start-date-end'] )   /* or esc_attr / wp_kses_post depending on context */
                                         <input id="pms-datepicker-start-date-end" type="text" name="pms-datepicker-start-date-end" class="datepicker" value="<?php echo !empty( $_GET['pms-datepicker-start-date-end'] ) ? esc_attr( sanitize_text_field( $_GET['pms-datepicker-start-date-end'] ) ) : ''; ?>">
```

### ⚫ XSS — `includes/admin/views/view-page-members-list-table.php:112` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/view-page-members-list-table.php
+++ b/includes/admin/views/view-page-members-list-table.php
@@ -112 +112 @@
+                                            // FIX: esc_html( $_GET['pms-filter-expiration-date'] )   /* or esc_attr / wp_kses_post depending on context */
                                             <option value="today" <?php echo !empty( $_GET['pms-filter-expiration-date'] ) ? selected( "today", sanitize_text_field( $_GET['pms-filter-expiration-date'] ), false ) : ''; ?>><?php esc_html_e( 'Today', 'paid-member-subscriptions' ); ?></option>
```

### ⚫ XSS — `includes/admin/views/view-page-members-list-table.php:113` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/view-page-members-list-table.php
+++ b/includes/admin/views/view-page-members-list-table.php
@@ -113 +113 @@
+                                            // FIX: esc_html( $_GET['pms-filter-expiration-date'] )   /* or esc_attr / wp_kses_post depending on context */
                                             <option value="tomorrow" <?php echo !empty( $_GET['pms-filter-expiration-date'] ) ? selected( "tomorrow", sanitize_text_field( $_GET['pms-filter-expiration-date'] ), false ) : ''; ?>><?php esc_html_e( 'Tomorrow', 'paid-member-subscriptions' ); ?></option>
```

### ⚫ XSS — `includes/admin/views/view-page-members-list-table.php:114` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/view-page-members-list-table.php
+++ b/includes/admin/views/view-page-members-list-table.php
@@ -114 +114 @@
+                                            // FIX: esc_html( $_GET['pms-filter-expiration-date'] )   /* or esc_attr / wp_kses_post depending on context */
                                             <option value="this_week" <?php echo !empty( $_GET['pms-filter-expiration-date'] ) ? selected( "this_week", sanitize_text_field( $_GET['pms-filter-expiration-date'] ), false ) : ''; ?>><?php esc_html_e( 'This Week', 'paid-member-subscriptions' ); ?></option>
```

### ⚫ XSS — `includes/admin/views/view-page-members-list-table.php:115` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/view-page-members-list-table.php
+++ b/includes/admin/views/view-page-members-list-table.php
@@ -115 +115 @@
+                                            // FIX: esc_html( $_GET['pms-filter-expiration-date'] )   /* or esc_attr / wp_kses_post depending on context */
                                             <option value="this_month" <?php echo !empty( $_GET['pms-filter-expiration-date'] ) ? selected( "this_month", sanitize_text_field( $_GET['pms-filter-expiration-date'] ), false ) : ''; ?>><?php esc_html_e( 'This Month', 'paid-member-subscriptions' ); ?></option>
```

### ⚫ XSS — `includes/admin/views/view-page-members-list-table.php:116` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/view-page-members-list-table.php
+++ b/includes/admin/views/view-page-members-list-table.php
@@ -116 +116 @@
+                                            // FIX: esc_html( $_GET['pms-filter-expiration-date'] )   /* or esc_attr / wp_kses_post depending on context */
                                             <option value="custom" <?php echo !empty( $_GET['pms-filter-expiration-date'] ) ? selected( "custom", sanitize_text_field( $_GET['pms-filter-expiration-date'] ), false ) : ''; ?>><?php esc_html_e( 'Custom', 'paid-member-subscriptions' ); ?></option>
```

### ⚫ XSS — `includes/admin/views/view-page-members-list-table.php:122` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/view-page-members-list-table.php
+++ b/includes/admin/views/view-page-members-list-table.php
@@ -122 +122 @@
+                                        // FIX: esc_html( $_GET['pms-datepicker-expiration-date-beginning'] )   /* or esc_attr / wp_kses_post depending on context */
                                         <input id="pms-datepicker-expiration-date-beginning" type="text" name="pms-datepicker-expiration-date-beginning" class="datepicker" value="<?php echo !empty( $_GET['pms-datepicker-expiration-date-beginning'] ) ? esc_attr( sanitize_text_field( $_GET['pms-datepicker-expiration-date-beginning'] ) ) : ''; ?>">
```

### ⚫ XSS — `includes/admin/views/view-page-members-list-table.php:125` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/view-page-members-list-table.php
+++ b/includes/admin/views/view-page-members-list-table.php
@@ -125 +125 @@
+                                        // FIX: esc_html( $_GET['pms-datepicker-expiration-date-end'] )   /* or esc_attr / wp_kses_post depending on context */
                                         <input id="pms-datepicker-expiration-date-end" type="text" name="pms-datepicker-expiration-date-end" class="datepicker" value="<?php echo !empty( $_GET['pms-datepicker-expiration-date-end'] ) ? esc_attr( sanitize_text_field( $_GET['pms-datepicker-expiration-date-end'] ) ) : ''; ?>">
```

### ⚫ XSS — `includes/admin/views/view-page-payments-list-table.php:63` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/view-page-payments-list-table.php
+++ b/includes/admin/views/view-page-payments-list-table.php
@@ -63 +63 @@
+                                                // FIX: esc_html( $subscription_plan )   /* or esc_attr / wp_kses_post depending on context */
                                                 <option value="<?php echo esc_attr( $subscription_plan->id ); ?>" <?php echo !empty( $_GET['pms-filter-subscription-plan'] ) ? selected( $subscription_plan->id, sanitize_text_field( $_GET['pms-filter-subscription-plan'] ), false ) : ''; ?>><?php echo esc_html( $subscription_plan->name ); ?></option>
```

### ⚫ XSS — `includes/admin/views/view-page-payments-list-table.php:84` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/view-page-payments-list-table.php
+++ b/includes/admin/views/view-page-payments-list-table.php
@@ -84 +84 @@
+                                                    // FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
                                                     <option value="<?php echo esc_attr( $value ); ?>" <?php echo !empty( $_GET['pms-filter-payment-type'] ) ? selected( $value, sanitize_text_field( $_GET['pms-filter-payment-type'] ), false ) : ''; ?>><?php echo esc_html( $label ); ?></option>
```

### ⚫ XSS — `includes/admin/views/view-page-payments-list-table.php:101` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/view-page-payments-list-table.php
+++ b/includes/admin/views/view-page-payments-list-table.php
@@ -101 +101 @@
+                                                    // FIX: esc_html( $payment_gateways_keys[$i] )   /* or esc_attr / wp_kses_post depending on context */
                                                     <option value="<?php echo esc_attr( $payment_gateways_keys[$i] ); ?>" <?php echo !empty( $_GET['pms-filter-payment-gateway'] ) ? selected( $payment_gateways_keys[$i], sanitize_text_field( $_GET['pms-filter-payment-gateway'] ), false ) : ''; ?>><?php echo esc_html( $payment_gateway['display_name_admin'] ); ?></option>
```

### ⚫ XSS — `includes/admin/views/view-page-payments-list-table.php:111` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/view-page-payments-list-table.php
+++ b/includes/admin/views/view-page-payments-list-table.php
@@ -111 +111 @@
+                                            // FIX: esc_html( $_GET['pms-filter-date'] )   /* or esc_attr / wp_kses_post depending on context */
                                             <option value="today" <?php echo !empty( $_GET['pms-filter-date'] ) ? selected( "today", sanitize_text_field( $_GET['pms-filter-date'] ), false ) : ''; ?>><?php esc_html_e( 'Today', 'paid-member-subscriptions' ); ?></option>
```

### ⚫ XSS — `includes/admin/views/view-page-payments-list-table.php:112` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/view-page-payments-list-table.php
+++ b/includes/admin/views/view-page-payments-list-table.php
@@ -112 +112 @@
+                                            // FIX: esc_html( $_GET['pms-filter-date'] )   /* or esc_attr / wp_kses_post depending on context */
                                             <option value="this_month" <?php echo !empty( $_GET['pms-filter-date'] ) ? selected( "this_month", sanitize_text_field( $_GET['pms-filter-date'] ), false ) : ''; ?>><?php esc_html_e( 'This Month', 'paid-member-subscriptions' ); ?></option>
```

### ⚫ XSS — `includes/admin/views/view-page-payments-list-table.php:113` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/view-page-payments-list-table.php
+++ b/includes/admin/views/view-page-payments-list-table.php
@@ -113 +113 @@
+                                            // FIX: esc_html( $_GET['pms-filter-date'] )   /* or esc_attr / wp_kses_post depending on context */
                                             <option value="this_year" <?php echo !empty( $_GET['pms-filter-date'] ) ? selected( "this_year", sanitize_text_field( $_GET['pms-filter-date'] ), false ) : ''; ?>><?php esc_html_e( 'This Year', 'paid-member-subscriptions' ); ?></option>
```

### ⚫ XSS — `includes/admin/views/view-page-payments-list-table.php:114` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/view-page-payments-list-table.php
+++ b/includes/admin/views/view-page-payments-list-table.php
@@ -114 +114 @@
+                                            // FIX: esc_html( $_GET['pms-filter-date'] )   /* or esc_attr / wp_kses_post depending on context */
                                             <option value="last_week" <?php echo !empty( $_GET['pms-filter-date'] ) ? selected( "last_week", sanitize_text_field( $_GET['pms-filter-date'] ), false ) : ''; ?>><?php esc_html_e( 'Last 7 Days', 'paid-member-subscriptions' ); ?></option>
```

### ⚫ XSS — `includes/admin/views/view-page-payments-list-table.php:115` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/view-page-payments-list-table.php
+++ b/includes/admin/views/view-page-payments-list-table.php
@@ -115 +115 @@
+                                            // FIX: esc_html( $_GET['pms-filter-date'] )   /* or esc_attr / wp_kses_post depending on context */
                                             <option value="last_month" <?php echo !empty( $_GET['pms-filter-date'] ) ? selected( "last_month", sanitize_text_field( $_GET['pms-filter-date'] ), false ) : ''; ?>><?php esc_html_e( 'Last 30 Days', 'paid-member-subscriptions' ); ?></option>
```

### ⚫ XSS — `includes/admin/views/view-page-payments-list-table.php:116` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/view-page-payments-list-table.php
+++ b/includes/admin/views/view-page-payments-list-table.php
@@ -116 +116 @@
+                                            // FIX: esc_html( $_GET['pms-filter-date'] )   /* or esc_attr / wp_kses_post depending on context */
                                             <option value="last_year" <?php echo !empty( $_GET['pms-filter-date'] ) ? selected( "last_year", sanitize_text_field( $_GET['pms-filter-date'] ), false ) : ''; ?>><?php esc_html_e( 'Last Year', 'paid-member-subscriptions' ); ?></option>
```

### ⚫ XSS — `includes/admin/views/view-page-payments-list-table.php:117` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/view-page-payments-list-table.php
+++ b/includes/admin/views/view-page-payments-list-table.php
@@ -117 +117 @@
+                                            // FIX: esc_html( $_GET['pms-filter-date'] )   /* or esc_attr / wp_kses_post depending on context */
                                             <option value="custom" <?php echo !empty( $_GET['pms-filter-date'] ) ? selected( "custom", sanitize_text_field( $_GET['pms-filter-date'] ), false ) : ''; ?>><?php esc_html_e( 'Custom', 'paid-member-subscriptions' ); ?></option>
```

### ⚫ XSS — `includes/admin/views/view-page-payments-list-table.php:123` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/view-page-payments-list-table.php
+++ b/includes/admin/views/view-page-payments-list-table.php
@@ -123 +123 @@
+                                        // FIX: esc_html( $_GET['pms-datepicker-date-start'] )   /* or esc_attr / wp_kses_post depending on context */
                                         <input id="pms-datepicker-date-start" type="text" name="pms-datepicker-date-start" class="datepicker" value="<?php echo !empty( $_GET['pms-datepicker-date-start'] ) ? esc_attr( sanitize_text_field( $_GET['pms-datepicker-date-start'] ) ) : ''; ?>">
```

### ⚫ XSS — `includes/admin/views/view-page-payments-list-table.php:126` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/view-page-payments-list-table.php
+++ b/includes/admin/views/view-page-payments-list-table.php
@@ -126 +126 @@
+                                        // FIX: esc_html( $_GET['pms-datepicker-date-end'] )   /* or esc_attr / wp_kses_post depending on context */
                                         <input id="pms-datepicker-date-end" type="text" name="pms-datepicker-date-end" class="datepicker" value="<?php echo !empty( $_GET['pms-datepicker-date-end'] ) ? esc_attr( sanitize_text_field( $_GET['pms-datepicker-date-end'] ) ) : ''; ?>">
```

### ⚫ XSS — `includes/admin/views/view-page-subscriptions.php:61` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/view-page-subscriptions.php
+++ b/includes/admin/views/view-page-subscriptions.php
@@ -61 +61 @@
+                                                // FIX: esc_html( $subscription_plan )   /* or esc_attr / wp_kses_post depending on context */
                                                 <option value="<?php echo esc_attr( $subscription_plan->id ); ?>" <?php echo !empty( $_GET['pms-filter-subscription-plan'] ) ? selected( $subscription_plan->id, sanitize_text_field( $_GET['pms-filter-subscription-plan'] ), false ) : ''; ?>><?php echo esc_html( $subscription_plan->name ); ?></option>
```

### ⚫ XSS — `includes/admin/views/view-page-subscriptions.php:84` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/view-page-subscriptions.php
+++ b/includes/admin/views/view-page-subscriptions.php
@@ -84 +84 @@
+                                                    // FIX: esc_html( $payment_gateway_slugs[$i] )   /* or esc_attr / wp_kses_post depending on context */
                                                     <option value="<?php echo esc_attr( $payment_gateway_slugs[$i] ); ?>" <?php echo !empty( $_GET['pms-filter-payment-gateway'] ) ? selected( $payment_gateway_slugs[$i], sanitize_text_field( $_GET['pms-filter-payment-gateway'] ), false ) : ''; ?>><?php echo esc_html( $payment_gateway['display_name_admin'] ); ?></option>
```

### ⚫ XSS — `includes/admin/views/view-page-subscriptions.php:109` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/view-page-subscriptions.php
+++ b/includes/admin/views/view-page-subscriptions.php
@@ -109 +109 @@
+                                                    // FIX: esc_html( $currency )   /* or esc_attr / wp_kses_post depending on context */
                                                     <option value="<?php echo esc_attr( $currency ); ?>" <?php echo !empty( $_GET['pms-filter-currency'] ) ? selected( $currency, strtoupper( sanitize_text_field( $_GET['pms-filter-currency'] ) ), false ) : ''; ?>>
```

### ⚫ XSS — `includes/admin/views/view-page-subscriptions.php:126` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/view-page-subscriptions.php
+++ b/includes/admin/views/view-page-subscriptions.php
@@ -126 +126 @@
+                                                    // FIX: esc_html( $group['member_subscription_id'] )   /* or esc_attr / wp_kses_post depending on context */
                                                     <option value="<?php echo esc_attr( $group['member_subscription_id'] ); ?>" <?php echo !empty( $_GET['pms-filter-group'] ) ? selected( $group['member_subscription_id'], sanitize_text_field( $_GET['pms-filter-group'] ), false ) : ''; ?>><?php echo esc_html( $group['meta_value'] ); ?></option>
```

### ⚫ XSS — `includes/admin/views/view-page-subscriptions.php:136` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/view-page-subscriptions.php
+++ b/includes/admin/views/view-page-subscriptions.php
@@ -136 +136 @@
+                                            // FIX: esc_html( $_GET['pms-filter-start-date'] )   /* or esc_attr / wp_kses_post depending on context */
                                             <option value="last_week" <?php echo !empty( $_GET['pms-filter-start-date'] ) ? selected( 'last_week', sanitize_text_field( $_GET['pms-filter-start-date'] ), false ) : ''; ?>><?php esc_html_e( 'Last Week', 'paid-member-subscriptions' ); ?></option>
```

### ⚫ XSS — `includes/admin/views/view-page-subscriptions.php:137` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/view-page-subscriptions.php
+++ b/includes/admin/views/view-page-subscriptions.php
@@ -137 +137 @@
+                                            // FIX: esc_html( $_GET['pms-filter-start-date'] )   /* or esc_attr / wp_kses_post depending on context */
                                             <option value="last_month" <?php echo !empty( $_GET['pms-filter-start-date'] ) ? selected( 'last_month', sanitize_text_field( $_GET['pms-filter-start-date'] ), false ) : ''; ?>><?php esc_html_e( 'Last Month', 'paid-member-subscriptions' ); ?></option>
```

### ⚫ XSS — `includes/admin/views/view-page-subscriptions.php:138` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/view-page-subscriptions.php
+++ b/includes/admin/views/view-page-subscriptions.php
@@ -138 +138 @@
+                                            // FIX: esc_html( $_GET['pms-filter-start-date'] )   /* or esc_attr / wp_kses_post depending on context */
                                             <option value="last_year" <?php echo !empty( $_GET['pms-filter-start-date'] ) ? selected( 'last_year', sanitize_text_field( $_GET['pms-filter-start-date'] ), false ) : ''; ?>><?php esc_html_e( 'Last Year', 'paid-member-subscriptions' ); ?></option>
```

### ⚫ XSS — `includes/admin/views/view-page-subscriptions.php:139` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/view-page-subscriptions.php
+++ b/includes/admin/views/view-page-subscriptions.php
@@ -139 +139 @@
+                                            // FIX: esc_html( $_GET['pms-filter-start-date'] )   /* or esc_attr / wp_kses_post depending on context */
                                             <option value="custom" <?php echo !empty( $_GET['pms-filter-start-date'] ) ? selected( 'custom', sanitize_text_field( $_GET['pms-filter-start-date'] ), false ) : ''; ?>><?php esc_html_e( 'Custom', 'paid-member-subscriptions' ); ?></option>
```

### ⚫ XSS — `includes/admin/views/view-page-subscriptions.php:146` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/view-page-subscriptions.php
+++ b/includes/admin/views/view-page-subscriptions.php
@@ -146 +146 @@
+                                        // FIX: esc_html( $_GET['pms-datepicker-start-date-beginning'] )   /* or esc_attr / wp_kses_post depending on context */
                                         <input id="pms-datepicker-start-date-beginning" type="text" name="pms-datepicker-start-date-beginning" class="datepicker" value="<?php echo !empty( $_GET['pms-datepicker-start-date-beginning'] ) ? esc_attr( sanitize_text_field( $_GET['pms-datepicker-start-date-beginning'] ) ) : ''; ?>">
```

### ⚫ XSS — `includes/admin/views/view-page-subscriptions.php:149` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/view-page-subscriptions.php
+++ b/includes/admin/views/view-page-subscriptions.php
@@ -149 +149 @@
+                                        // FIX: esc_html( $_GET['pms-datepicker-start-date-end'] )   /* or esc_attr / wp_kses_post depending on context */
                                         <input id="pms-datepicker-start-date-end" type="text" name="pms-datepicker-start-date-end" class="datepicker" value="<?php echo !empty( $_GET['pms-datepicker-start-date-end'] ) ? esc_attr( sanitize_text_field( $_GET['pms-datepicker-start-date-end'] ) ) : ''; ?>">
```

### ⚫ XSS — `includes/admin/views/view-page-subscriptions.php:156` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/view-page-subscriptions.php
+++ b/includes/admin/views/view-page-subscriptions.php
@@ -156 +156 @@
+                                            // FIX: esc_html( $_GET['pms-filter-expiration-date'] )   /* or esc_attr / wp_kses_post depending on context */
                                             <option value="today" <?php echo !empty( $_GET['pms-filter-expiration-date'] ) ? selected( 'today', sanitize_text_field( $_GET['pms-filter-expiration-date'] ), false ) : ''; ?>><?php esc_html_e( 'Today', 'paid-member-subscriptions' ); ?></option>
```

### ⚫ XSS — `includes/admin/views/view-page-subscriptions.php:157` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/view-page-subscriptions.php
+++ b/includes/admin/views/view-page-subscriptions.php
@@ -157 +157 @@
+                                            // FIX: esc_html( $_GET['pms-filter-expiration-date'] )   /* or esc_attr / wp_kses_post depending on context */
                                             <option value="tomorrow" <?php echo !empty( $_GET['pms-filter-expiration-date'] ) ? selected( 'tomorrow', sanitize_text_field( $_GET['pms-filter-expiration-date'] ), false ) : ''; ?>><?php esc_html_e( 'Tomorrow', 'paid-member-subscriptions' ); ?></option>
```

### ⚫ XSS — `includes/admin/views/view-page-subscriptions.php:158` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/view-page-subscriptions.php
+++ b/includes/admin/views/view-page-subscriptions.php
@@ -158 +158 @@
+                                            // FIX: esc_html( $_GET['pms-filter-expiration-date'] )   /* or esc_attr / wp_kses_post depending on context */
                                             <option value="this_week" <?php echo !empty( $_GET['pms-filter-expiration-date'] ) ? selected( 'this_week', sanitize_text_field( $_GET['pms-filter-expiration-date'] ), false ) : ''; ?>><?php esc_html_e( 'This Week', 'paid-member-subscriptions' ); ?></option>
```

### ⚫ XSS — `includes/admin/views/view-page-subscriptions.php:159` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/view-page-subscriptions.php
+++ b/includes/admin/views/view-page-subscriptions.php
@@ -159 +159 @@
+                                            // FIX: esc_html( $_GET['pms-filter-expiration-date'] )   /* or esc_attr / wp_kses_post depending on context */
                                             <option value="this_month" <?php echo !empty( $_GET['pms-filter-expiration-date'] ) ? selected( 'this_month', sanitize_text_field( $_GET['pms-filter-expiration-date'] ), false ) : ''; ?>><?php esc_html_e( 'This Month', 'paid-member-subscriptions' ); ?></option>
```

### ⚫ XSS — `includes/admin/views/view-page-subscriptions.php:160` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/view-page-subscriptions.php
+++ b/includes/admin/views/view-page-subscriptions.php
@@ -160 +160 @@
+                                            // FIX: esc_html( $_GET['pms-filter-expiration-date'] )   /* or esc_attr / wp_kses_post depending on context */
                                             <option value="custom" <?php echo !empty( $_GET['pms-filter-expiration-date'] ) ? selected( 'custom', sanitize_text_field( $_GET['pms-filter-expiration-date'] ), false ) : ''; ?>><?php esc_html_e( 'Custom', 'paid-member-subscriptions' ); ?></option>
```

### ⚫ XSS — `includes/admin/views/view-page-subscriptions.php:167` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/view-page-subscriptions.php
+++ b/includes/admin/views/view-page-subscriptions.php
@@ -167 +167 @@
+                                        // FIX: esc_html( $_GET['pms-datepicker-expiration-date-beginning'] )   /* or esc_attr / wp_kses_post depending on context */
                                         <input id="pms-datepicker-expiration-date-beginning" type="text" name="pms-datepicker-expiration-date-beginning" class="datepicker" value="<?php echo !empty( $_GET['pms-datepicker-expiration-date-beginning'] ) ? esc_attr( sanitize_text_field( $_GET['pms-datepicker-expiration-date-beginning'] ) ) : ''; ?>">
```

### ⚫ XSS — `includes/admin/views/view-page-subscriptions.php:170` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/view-page-subscriptions.php
+++ b/includes/admin/views/view-page-subscriptions.php
@@ -170 +170 @@
+                                        // FIX: esc_html( $_GET['pms-datepicker-expiration-date-end'] )   /* or esc_attr / wp_kses_post depending on context */
                                         <input id="pms-datepicker-expiration-date-end" type="text" name="pms-datepicker-expiration-date-end" class="datepicker" value="<?php echo !empty( $_GET['pms-datepicker-expiration-date-end'] ) ? esc_attr( sanitize_text_field( $_GET['pms-datepicker-expiration-date-end'] ) ) : ''; ?>">
```

### ⚫ XSS — `includes/admin/views/view-page-subscriptions.php:177` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/view-page-subscriptions.php
+++ b/includes/admin/views/view-page-subscriptions.php
@@ -177 +177 @@
+                                            // FIX: esc_html( $_GET['pms-filter-next-billing-date'] )   /* or esc_attr / wp_kses_post depending on context */
                                             <option value="tomorrow" <?php echo !empty( $_GET['pms-filter-next-billing-date'] ) ? selected( 'tomorrow', sanitize_text_field( $_GET['pms-filter-next-billing-date'] ), false ) : ''; ?>><?php esc_html_e( 'Tomorrow', 'paid-member-subscriptions' ); ?></option>
```

### ⚫ XSS — `includes/admin/views/view-page-subscriptions.php:178` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/view-page-subscriptions.php
+++ b/includes/admin/views/view-page-subscriptions.php
@@ -178 +178 @@
+                                            // FIX: esc_html( $_GET['pms-filter-next-billing-date'] )   /* or esc_attr / wp_kses_post depending on context */
                                             <option value="this_week" <?php echo !empty( $_GET['pms-filter-next-billing-date'] ) ? selected( 'this_week', sanitize_text_field( $_GET['pms-filter-next-billing-date'] ), false ) : ''; ?>><?php esc_html_e( 'This Week', 'paid-member-subscriptions' ); ?></option>
```

### ⚫ XSS — `includes/admin/views/view-page-subscriptions.php:179` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/view-page-subscriptions.php
+++ b/includes/admin/views/view-page-subscriptions.php
@@ -179 +179 @@
+                                            // FIX: esc_html( $_GET['pms-filter-next-billing-date'] )   /* or esc_attr / wp_kses_post depending on context */
                                             <option value="this_month" <?php echo !empty( $_GET['pms-filter-next-billing-date'] ) ? selected( 'this_month', sanitize_text_field( $_GET['pms-filter-next-billing-date'] ), false ) : ''; ?>><?php esc_html_e( 'This Month', 'paid-member-subscriptions' ); ?></option>
```

### ⚫ XSS — `includes/admin/views/view-page-subscriptions.php:180` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/view-page-subscriptions.php
+++ b/includes/admin/views/view-page-subscriptions.php
@@ -180 +180 @@
+                                            // FIX: esc_html( $_GET['pms-filter-next-billing-date'] )   /* or esc_attr / wp_kses_post depending on context */
                                             <option value="this_year" <?php echo !empty( $_GET['pms-filter-next-billing-date'] ) ? selected( 'this_year', sanitize_text_field( $_GET['pms-filter-next-billing-date'] ), false ) : ''; ?>><?php esc_html_e( 'This Year', 'paid-member-subscriptions' ); ?></option>
```

### ⚫ XSS — `includes/admin/views/view-page-subscriptions.php:181` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/view-page-subscriptions.php
+++ b/includes/admin/views/view-page-subscriptions.php
@@ -181 +181 @@
+                                            // FIX: esc_html( $_GET['pms-filter-next-billing-date'] )   /* or esc_attr / wp_kses_post depending on context */
                                             <option value="custom" <?php echo !empty( $_GET['pms-filter-next-billing-date'] ) ? selected( 'custom', sanitize_text_field( $_GET['pms-filter-next-billing-date'] ), false ) : ''; ?>><?php esc_html_e( 'Custom', 'paid-member-subscriptions' ); ?></option>
```

### ⚫ XSS — `includes/admin/views/view-page-subscriptions.php:188` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/view-page-subscriptions.php
+++ b/includes/admin/views/view-page-subscriptions.php
@@ -188 +188 @@
+                                        // FIX: esc_html( $_GET['pms-datepicker-next-billing-date-beginning'] )   /* or esc_attr / wp_kses_post depending on context */
                                         <input id="pms-datepicker-next-billing-date-beginning" type="text" name="pms-datepicker-next-billing-date-beginning" class="datepicker" value="<?php echo !empty( $_GET['pms-datepicker-next-billing-date-beginning'] ) ? esc_attr( sanitize_text_field( $_GET['pms-datepicker-next-billing-date-beginning'] ) ) : ''; ?>">
```

### ⚫ XSS — `includes/admin/views/view-page-subscriptions.php:191` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/view-page-subscriptions.php
+++ b/includes/admin/views/view-page-subscriptions.php
@@ -191 +191 @@
+                                        // FIX: esc_html( $_GET['pms-datepicker-next-billing-date-end'] )   /* or esc_attr / wp_kses_post depending on context */
                                         <input id="pms-datepicker-next-billing-date-end" type="text" name="pms-datepicker-next-billing-date-end" class="datepicker" value="<?php echo !empty( $_GET['pms-datepicker-next-billing-date-end'] ) ? esc_attr( sanitize_text_field( $_GET['pms-datepicker-next-billing-date-end'] ) ) : ''; ?>">
```

### ⚫ XSS — `includes/class-billing-details.php:68` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-billing-details.php
+++ b/includes/class-billing-details.php
@@ -68 +68 @@
+                        // FIX: esc_html( $_GET['member_id'] )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="hidden" name="pms_member_id" value="<?php echo  isset( $_GET['member_id'] ) ? esc_attr( sanitize_text_field( $_GET['member_id'] ) ) : ''; ?>" />
```

### ⚫ XSS — `includes/class-billing-details.php:513` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-billing-details.php
+++ b/includes/class-billing-details.php
@@ -513 +513 @@
+        // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
         die( json_encode( array( 'status' => 'success', 'address_output' => $this->format_billing_details( array_map( 'sanitize_text_field', $_POST ), true ) ) ) );
```

### ⚫ XSS — `includes/modules/labels-edit/assets/lib/wck-api/wordpress-creation-kit.php:340` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/modules/labels-edit/assets/lib/wck-api/wordpress-creation-kit.php
+++ b/includes/modules/labels-edit/assets/lib/wck-api/wordpress-creation-kit.php
@@ -340 +340 @@
+                        // FIX: esc_html( $meta )   /* or esc_attr / wp_kses_post depending on context */
                         <a href="javascript:void(0)" class="button-primary" onclick="addMeta('<?php echo esc_js($meta); ?>', '<?php echo esc_js( $post_id ); ?>', '<?php echo esc_js($nonce); ?>')"><span><?php if( $this->args['single'] ) echo apply_filters( 'wck_add_entry_button', __( 'Save', 'profile-builder' ), $meta, $post ); else echo apply_filters( 'wck_add_entry_button', __( 'Add Entry', 'wck' ), $meta, $post ); ?></span></a>
```

### ⚫ XSS — `includes/modules/labels-edit/assets/lib/wck-api/wordpress-creation-kit.php:1257` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/modules/labels-edit/assets/lib/wck-api/wordpress-creation-kit.php
+++ b/includes/modules/labels-edit/assets/lib/wck-api/wordpress-creation-kit.php
@@ -1257 +1257 @@
+            // FIX: esc_html( $_GET['wckerrormessages'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<script type="text/javascript">alert("'.  str_replace( '%0A', '\n', esc_js( urldecode( base64_decode( $_GET['wckerrormessages'] ) ) ) ) .'")</script>';
```

### ⚫ XSS — `includes/views/actions/view-actions-account-change-subscription-form.php:125` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/views/actions/view-actions-account-change-subscription-form.php
+++ b/includes/views/actions/view-actions-account-change-subscription-form.php
@@ -125 +125 @@
+    // FIX: esc_html( $_GET['subscription_id'] )   /* or esc_attr / wp_kses_post depending on context */
     <input type="hidden" name="pms_current_subscription" value="<?php echo isset( $_GET['subscription_id'] ) ? esc_attr( $_GET['subscription_id'] ) : ''; //phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized ?>" />
```

### ⚫ XSS — `includes/views/shortcodes/view-shortcode-recover-password-form.php:32` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/views/shortcodes/view-shortcode-recover-password-form.php
+++ b/includes/views/shortcodes/view-shortcode-recover-password-form.php
@@ -32 +32 @@
+            // FIX: esc_html( $_POST['pms_username_email'] )   /* or esc_attr / wp_kses_post depending on context */
             <input id="pms_username_email" name="pms_username_email" type="text" value="<?php echo esc_attr( isset( $_POST['pms_username_email'] ) ? sanitize_text_field( $_POST['pms_username_email'] ) : '' ); ?>" />
```

### ⚫ XSS — `includes/views/shortcodes/view-shortcode-register-form.php:74` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/views/shortcodes/view-shortcode-register-form.php
+++ b/includes/views/shortcodes/view-shortcode-register-form.php
@@ -74 +74 @@
+                // FIX: esc_html( $form_name )   /* or esc_attr / wp_kses_post depending on context */
                 <input id="pms_user_login" name="user_login" type="text" value="<?php echo esc_attr( apply_filters( 'pms_' . $form_name . '_form_value_user_login', isset( $_POST['user_login'] ) ? sanitize_text_field( $_POST['user_login'] ) : '' ) ); ?>" />
```

### ⚫ XSS — `includes/views/shortcodes/view-shortcode-register-form.php:82` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/views/shortcodes/view-shortcode-register-form.php
+++ b/includes/views/shortcodes/view-shortcode-register-form.php
@@ -82 +82 @@
+                // FIX: esc_html( $form_name )   /* or esc_attr / wp_kses_post depending on context */
                 <input id="pms_user_email" name="user_email" type="text" value="<?php echo esc_attr( apply_filters( 'pms_' . $form_name . '_form_value_user_email', isset( $_POST['user_email'] ) ? sanitize_text_field( $_POST['user_email'] ) : '' ) ); ?>" <?php echo esc_html( apply_filters( 'pms_register_form_attributes_user_email', '' ) ); ?>/>
```

### ⚫ XSS — `includes/views/shortcodes/view-shortcode-register-form.php:90` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/views/shortcodes/view-shortcode-register-form.php
+++ b/includes/views/shortcodes/view-shortcode-register-form.php
@@ -90 +90 @@
+                // FIX: esc_html( $_POST['first_name'] )   /* or esc_attr / wp_kses_post depending on context */
                 <input id="pms_first_name" name="first_name" type="text" value="<?php echo esc_attr( isset( $_POST['first_name'] ) ? sanitize_text_field( $_POST['first_name'] ) : '' ); ?>" />
```

### ⚫ XSS — `includes/views/shortcodes/view-shortcode-register-form.php:98` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/views/shortcodes/view-shortcode-register-form.php
+++ b/includes/views/shortcodes/view-shortcode-register-form.php
@@ -98 +98 @@
+                // FIX: esc_html( $_POST['last_name'] )   /* or esc_attr / wp_kses_post depending on context */
                 <input id="pms_last_name" name="last_name" type="text" value="<?php echo esc_attr( isset( $_POST['last_name'] ) ? sanitize_text_field( $_POST['last_name'] ) : '' ); ?>" />
```

---

```
======================================
Round Summary

Target:          paid-member-subscriptions
Version:         3.0.8
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      22  FalsePositives(x-verified): 90
Root Cause:      <div class="pms-custom-date-range-options" id="pms-custom-date-range-options" st
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
