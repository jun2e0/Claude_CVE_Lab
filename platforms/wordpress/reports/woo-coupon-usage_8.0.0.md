# Vulnerability Scan Report — `woo-coupon-usage` v8.0.0

- Generated: 2026-07-20 15:40:35Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3dff3077003e04617117a24e6f6831435135bfc18ddee8d5e6bc8c15a8d4aebc`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 3 |
| 🔵 inconclusive_authgated | 4 |
| 🟣 authz_review | 18 |
| ⚫ likely_false_positive | 34 |

## Findings (candidates / confirmed)

### 🟠 SQLI — `inc/admin/tools/admin-bulk-import-export.php:266` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches wpdb->get_results with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/inc/admin/tools/admin-bulk-import-export.php
+++ b/inc/admin/tools/admin-bulk-import-export.php
@@ -266 +266 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $data )   /* never interpolate raw */
 $data = $wpdb->get_results("SELECT * FROM `{$table_name}`", ARRAY_A); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter
```

### 🟡 SSRF — `inc/admin/settings/options-help.php:443` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/admin/settings/options-help.php
+++ b/inc/admin/settings/options-help.php
@@ -443 +443 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get(
```

### 🟡 DESERIALIZE — `inc/admin/tools/admin-bulk-coupons.php:510` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/admin/tools/admin-bulk-coupons.php
+++ b/inc/admin/tools/admin-bulk-coupons.php
@@ -510 +510 @@
+// FIX: json_decode($coupon_id) OR unserialize($coupon_id, ['allowed_classes' => false])
 update_post_meta( $coupon_id, $key, maybe_unserialize( $value[0] ) );
```

### 🟡 SQLI — `inc/admin/tools/admin-bulk-import-export.php:343` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/admin/tools/admin-bulk-import-export.php
+++ b/inc/admin/tools/admin-bulk-import-export.php
@@ -343 +343 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query("TRUNCATE TABLE `{$table_name}`"); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter
```

### 🔵 XSS — `inc/admin/admin-url-clicks.php:109` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/admin/admin-url-clicks.php
+++ b/inc/admin/admin-url-clicks.php
@@ -109 +109 @@
+      // FIX: esc_html( $input_converted )   /* or esc_attr / wp_kses_post depending on context */
       <option value="1" <?php if($input_converted == "1") { echo "selected"; } ?>>Yes</option>
```

### 🔵 XSS — `inc/admin/admin-url-clicks.php:110` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/admin/admin-url-clicks.php
+++ b/inc/admin/admin-url-clicks.php
@@ -110 +110 @@
+      // FIX: esc_html( $input_converted )   /* or esc_attr / wp_kses_post depending on context */
       <option value="0" <?php if($input_converted == "0") { echo "selected"; } ?>>No</option>
```

### 🔵 XSS — `inc/admin/class-coupons-table.php:1101` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/admin/class-coupons-table.php
+++ b/inc/admin/class-coupons-table.php
@@ -1101 +1101 @@
+            // FIX: esc_html( $affiliate_only )   /* or esc_attr / wp_kses_post depending on context */
             <input type="hidden" name="affiliate_only" value="<?php echo $affiliate_only ? 'true' : ''; ?>" />
```

### 🔵 LFI — `inc/admin/tools/admin-bulk-import-export.php:332` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches fopen, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/admin/tools/admin-bulk-import-export.php
+++ b/inc/admin/tools/admin-bulk-import-export.php
@@ -332 +332 @@
+        // FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
         $handle = fopen($file['tmp_name'], 'r');
```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/admin/admin-dashboard.php:636` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wcusage_save_dashboard_order`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Authenticated ajax wcusage_save_dashboard_order_ajax() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/admin/admin-notification-bell.php:9` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wcusage_admin_bell_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wcusage_admin_bell_data_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/admin/admin-notification-bell.php:244` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wcusage_toggle_admin_notifications`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Authenticated ajax wcusage_toggle_admin_notifications_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/admin/admin-view-affiliate-refresh.php:482` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wcusage_admin_refresh_start`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax wcusage_admin_refresh_start_ajax() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/admin/admin-view-affiliate-refresh.php:603` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wcusage_admin_refresh_save`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax wcusage_admin_refresh_save_ajax() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/admin/admin-view-affiliate-refresh.php:632` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wcusage_admin_save_coupon_start_date`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax wcusage_admin_save_coupon_start_date_ajax() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/functions/functions-ajax.php:442` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wcusage_refresh_dashboard_stats`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=yes. Authenticated ajax wcusage_refresh_dashboard_stats() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/functions/functions-ajax.php:676` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wcusage_reload_dashboard_stats`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=yes. Authenticated ajax wcusage_reload_dashboard_stats() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/functions/functions-all-time.php:301` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wcusage_update_all_stats_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Authenticated ajax wcusage_update_all_stats_data() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/registration/registration-ajax.php:8` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wcusage_submit_registration`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax wcusage_ajax_submit_registration() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/admin/settings/options-registrations.php:1723` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wcusage_update_custom_fields`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax wcusage_update_custom_fields() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/admin/settings/options-registrations.php:1750` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wcusage_update_custom_fields_count`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax wcusage_update_custom_fields_count() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/admin/settings/options-registrations.php:1803` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wcusage_reorder_custom_fields`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax wcusage_reorder_custom_fields() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/admin/settings/options-registrations.php:1839` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wcusage_generate_registration_page`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax wcusage_generate_registration_page() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/admin/tools/admin-bulk-coupons.php:337` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:create_coupons`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wcusage_bulk_create_coupons() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/admin/tools/admin-bulk-edit-coupons.php:501` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:update_coupon`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wcusage_update_coupon() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/admin/tools/admin-bulk-edit-products.php:234` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:update_product`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wcusage_update_product() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/admin/tools/admin-bulk-product-rates.php:206` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:assign_rates`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wcusage_ajax_assign_rates() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1058` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1058 +1058 @@
+// FIX: esc_html( $_tab )   /* or esc_attr / wp_kses_post depending on context */
 echo "<div id='{$_tab}-title' class='{$_with_banner}'><div class='vignette'></div><h2>{$api->name}</h2></div>";
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1101` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1101 +1101 @@
+// FIX: esc_html( $plan )   /* or esc_attr / wp_kses_post depending on context */
 } ?>" data-plan-id="<?php echo $plan->id ?>">
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1154` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1154 +1154 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 return '<?php printf( fs_text_x_inline( 'Billed %s', 'e.g. billed monthly', 'billed-x', $api->slug ), fs_text_x_inline( 'Monthly', 'as every month', 'monthly', $api->slug ) ) ?>';
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1158` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1158 +1158 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 return '<?php printf( fs_text_x_inline( 'Billed %s', 'e.g. billed monthly', 'billed-x', $api->slug ), fs_text_x_inline( 'Once', 'as once a year', 'once', $api->slug ) ) ?>';
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1208` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1208 +1208 @@
+// FIX: esc_html( $plan )   /* or esc_attr / wp_kses_post depending on context */
 var $plan = $('.plugin-information-pricing .fs-plan[data-plan-id=<?php echo $plan->id ?>]');
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1239` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1239 +1239 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 html = '<li><label><?php echo fs_esc_attr_x_inline( 'Price', 'noun', 'price', $api->slug ) ?>: ' + _formatPrice(pricing[0], billingCycle, false) + '</label></li>';
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1285` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1285 +1285 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 class="fs-annual-discount"><?php printf(
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1291` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1291 +1291 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo $this->get_actions_dropdown( $api, $plan ) ?>
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1300` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1300 +1300 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 <i class="dashicons dashicons-yes"></i><?php printf( esc_html( fs_text_inline( 'After your free %s, pay as little as %s', 'after-x-pay-as-little-y', $api->slug ) ), $trial_period, '<var class="fs-price">' . $this->get_price_tag( $plan, $plan->pricing[0] ) . '</var>' ) ?>
```

### ⚫ SSRF — `inc/registration/registration-form.php:1480` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/registration/registration-form.php
+++ b/inc/registration/registration-form.php
@@ -1480 +1480 @@
+// FIX: wp_http_validate_url( $verify ) + host allowlist before the request
 $verify = wp_remote_post( $url, $args );
```

### ⚫ XSS — `freemius/includes/class-freemius.php:25444` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/class-freemius.php
+++ b/freemius/includes/class-freemius.php
@@ -25444 +25444 @@
+            // FIX: esc_html( $tabs_html )   /* or esc_attr / wp_kses_post depending on context */
             echo substr( trim( $tabs_html ), 0, - 6 );
```

### ⚫ XSS — `freemius/templates/contact.php:82` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/freemius/templates/contact.php
+++ b/freemius/templates/contact.php
@@ -82 +82 @@
+					// FIX: esc_html( $query_params )   /* or esc_attr / wp_kses_post depending on context */
 					src = base_url + '/contact/?<?php echo http_build_query($query_params) ?>#' + encodeURIComponent(document.location.href),
```

### ⚫ XSS — `inc/admin/admin-activity.php:52` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/admin-activity.php
+++ b/inc/admin/admin-activity.php
@@ -52 +52 @@
+			// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="page" value="<?php echo esc_attr( sanitize_text_field( wp_unslash( $_GET['page'] ) ) ); ?>" />
```

### ⚫ XSS — `inc/admin/admin-url-clicks.php:99` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/admin-url-clicks.php
+++ b/inc/admin/admin-url-clicks.php
@@ -99 +99 @@
+    // FIX: esc_html( $input_coupon )   /* or esc_attr / wp_kses_post depending on context */
     <input type="search" id="user-search-input1" name="coupon" value="<?php esc_attr($input_coupon) ?>" placeholder="<?php echo esc_html__( 'Coupon Code', 'woo-coupon-usage' ); ?>..." title="<?php echo esc_html__( 'Coupon Code', 'woo-coupon-usage' ); ?>" style="padding: 6px 10px; border: 1px solid #d0d5dd; border-radius: 6px; font-size: 13px; min-height: 36px; max-width: 140px;">
```

### ⚫ XSS — `inc/admin/admin-url-clicks.php:101` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/admin-url-clicks.php
+++ b/inc/admin/admin-url-clicks.php
@@ -101 +101 @@
+    // FIX: esc_html( $input_campaign )   /* or esc_attr / wp_kses_post depending on context */
     <input type="search" id="user-search-input2" name="campaign" value="<?php esc_attr($input_campaign) ?>" placeholder="<?php echo esc_html__( 'Campaign', 'woo-coupon-usage' ); ?>..." title="<?php echo esc_html__( 'Campaign', 'woo-coupon-usage' ); ?>" style="padding: 6px 10px; border: 1px solid #d0d5dd; border-radius: 6px; font-size: 13px; min-height: 36px; max-width: 140px;">
```

### ⚫ XSS — `inc/admin/admin-url-clicks.php:103` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/admin-url-clicks.php
+++ b/inc/admin/admin-url-clicks.php
@@ -103 +103 @@
+    // FIX: esc_html( $input_referrer )   /* or esc_attr / wp_kses_post depending on context */
     <input type="search" id="user-search-input3" name="referrer" value="<?php esc_attr($input_referrer) ?>" placeholder="<?php echo esc_html__( 'Referrer URL', 'woo-coupon-usage' ); ?>..." title="<?php echo esc_html__( 'Referrer URL', 'woo-coupon-usage' ); ?>" style="padding: 6px 10px; border: 1px solid #d0d5dd; border-radius: 6px; font-size: 13px; min-height: 36px; max-width: 140px;">
```

### ⚫ XSS — `inc/admin/admin-url-clicks.php:122` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/admin-url-clicks.php
+++ b/inc/admin/admin-url-clicks.php
@@ -122 +122 @@
+		// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="hidden" name="page" value="<?php echo esc_attr( sanitize_text_field( wp_unslash( $_GET['page'] ) ) ); ?>" />
```

### ⚫ XSS — `inc/admin/admin-view-affiliate.php:378` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/admin-view-affiliate.php
+++ b/inc/admin/admin-view-affiliate.php
@@ -378 +378 @@
+    // FIX: esc_html( $_GET['wcusage_message'] )   /* or esc_attr / wp_kses_post depending on context */
     echo esc_html( wp_unslash( $_GET['wcusage_message'] ) );
```

### ⚫ XSS — `inc/admin/class-coupon-users-table.php:664` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/class-coupon-users-table.php
+++ b/inc/admin/class-coupon-users-table.php
@@ -664 +664 @@
+            // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
             <input type="hidden" name="page" value="<?php echo isset($_REQUEST['page']) ? esc_attr( sanitize_text_field( wp_unslash( $_REQUEST['page'] ) ) ) : ''; ?>" />
```

### ⚫ XSS — `inc/admin/class-coupons-table.php:1086` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/class-coupons-table.php
+++ b/inc/admin/class-coupons-table.php
@@ -1086 +1086 @@
+            // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
             <input type="hidden" name="page" value="<?php echo esc_attr( isset( $_REQUEST['page'] ) ? esc_html( wp_unslash( $_REQUEST['page'] ) ) : '' ); ?>" />
```

### ⚫ XSS — `inc/admin/class-coupons-table.php:1100` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/class-coupons-table.php
+++ b/inc/admin/class-coupons-table.php
@@ -1100 +1100 @@
+            // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
             <input type="hidden" name="page" value="<?php echo esc_attr( isset( $_REQUEST['page'] ) ? esc_html( wp_unslash( $_REQUEST['page'] ) ) : '' ); ?>" />
```

### ⚫ XSS — `inc/admin/class-mla-users-table.php:370` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/class-mla-users-table.php
+++ b/inc/admin/class-mla-users-table.php
@@ -370 +370 @@
+            // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
             <input type="hidden" name="page" value="<?php echo isset($_REQUEST['page']) ? esc_attr( sanitize_text_field( wp_unslash( $_REQUEST['page'] ) ) ) : ''; ?>" />
```

### ⚫ XSS — `inc/admin/class-orders-filter-coupons.php:50` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/class-orders-filter-coupons.php
+++ b/inc/admin/class-orders-filter-coupons.php
@@ -50 +50 @@
+		// FIX: esc_html( $_GET['wcu_coupons'] )   /* or esc_attr / wp_kses_post depending on context */
 		value="<?php echo esc_attr( isset( $_GET['wcu_coupons'] ) ? $_GET['wcu_coupons'] : '' ); ?>"></input>
```

### ⚫ XSS — `inc/admin/class-orders-filter-coupons.php:57` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/class-orders-filter-coupons.php
+++ b/inc/admin/class-orders-filter-coupons.php
@@ -57 +57 @@
+			// FIX: esc_html( $_GET['wcu_coupons'] )   /* or esc_attr / wp_kses_post depending on context */
 			<span class="dashicons dashicons-info-outline"></span>&nbsp; Filter: Only showing orders that used coupon code: <?php echo esc_html( $_GET['wcu_coupons'] ); ?>
```

### ⚫ XSS — `inc/admin/class-referrals-table.php:91` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/class-referrals-table.php
+++ b/inc/admin/class-referrals-table.php
@@ -91 +91 @@
+                // FIX: esc_html( $count )   /* or esc_attr / wp_kses_post depending on context */
                 echo '<div class="notice notice-success is-dismissible" style="margin-top: 25px;"><p>' . esc_html( $count ) . ' orders updated.</p></div>';
```

### ⚫ XSS — `inc/admin/class-referrals-table.php:466` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/class-referrals-table.php
+++ b/inc/admin/class-referrals-table.php
@@ -466 +466 @@
+    // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
     echo '<input type="hidden" name="page" value="' . (( isset( $_REQUEST['page'] ) ? esc_html( $_REQUEST['page'] ) : '' )) . '" />';
```

### ⚫ XSS — `inc/admin/settings/admin-options.php:1165` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/settings/admin-options.php
+++ b/inc/admin/settings/admin-options.php
@@ -1165 +1165 @@
+            // FIX: esc_html( $_GET['section'] )   /* or esc_attr / wp_kses_post depending on context */
             echo esc_html( $_GET['section'] );
```

### ⚫ XSS — `inc/admin/settings/options-registrations.php:809` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/settings/options-registrations.php
+++ b/inc/admin/settings/options-registrations.php
@@ -809 +809 @@
+                    // FIX: esc_html( $base_options )   /* or esc_attr / wp_kses_post depending on context */
                     <textarea rows="3" class="wcu-cf-input-options" id="<?php echo esc_attr( $base_options ); ?>" name="wcusage_options[<?php echo esc_attr( $base_options ); ?>]"><?php echo esc_textarea( $options ); ?></textarea>
```

### ⚫ XSS — `inc/admin/settings/options-registrations.php:816` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/settings/options-registrations.php
+++ b/inc/admin/settings/options-registrations.php
@@ -816 +816 @@
+                      // FIX: esc_html( $base_required )   /* or esc_attr / wp_kses_post depending on context */
                       <input type="checkbox" class="wcu-cf-input-required" value="1" id="<?php echo esc_attr( $base_required ); ?>" name="wcusage_options[<?php echo esc_attr( $base_required ); ?>]" <?php checked( (bool) $required ); ?>>
```

### ⚫ XSS — `inc/admin/settings/options-registrations.php:825` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/settings/options-registrations.php
+++ b/inc/admin/settings/options-registrations.php
@@ -825 +825 @@
+                      // FIX: esc_html( $base_editable )   /* or esc_attr / wp_kses_post depending on context */
                       <input type="checkbox" class="wcu-cf-input-editable" value="1" id="<?php echo esc_attr( $base_editable ); ?>" name="wcusage_options[<?php echo esc_attr( $base_editable ); ?>]" <?php checked( (bool) $editable ); ?>>
```

### ⚫ XSS — `inc/functions/functions-coupon-info.php:163` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/functions/functions-coupon-info.php
+++ b/inc/functions/functions-coupon-info.php
@@ -163 +163 @@
+    // FIX: esc_html( $coupon_id )   /* or esc_attr / wp_kses_post depending on context */
     echo esc_html($coupon_id);
```

### ⚫ SQLI — `inc/functions/functions-urls.php:763` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/functions/functions-urls.php
+++ b/inc/functions/functions-urls.php
@@ -763 +763 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $click_record )   /* never interpolate raw */
             $click_record = $wpdb->get_row($wpdb->prepare("SELECT id, page FROM $table_name WHERE couponid = %d AND ipaddress = %s ORDER BY id DESC LIMIT 1", $couponid, $ipaddress)); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter
```

### ⚫ XSS — `inc/functions/functions-urls.php:1095` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/functions/functions-urls.php
+++ b/inc/functions/functions-urls.php
@@ -1095 +1095 @@
+    				// FIX: esc_html( $campaign )   /* or esc_attr / wp_kses_post depending on context */
     				echo "<p class='wcu-tab-title wcusage-subheader wcusage-title-referral-stats' style='font-size: 22px; margin-bottom: 10px;'>" . esc_html__( 'Referral Statistics for', 'woo-coupon-usage' ) . " '" . esc_html(ucfirst($campaign)) . "' " . esc_html__( 'Campaign', 'woo-coupon-usage' ) . ":</p>";
```

### ⚫ XSS — `inc/registration/registration-form.php:820` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/registration/registration-form.php
+++ b/inc/registration/registration-form.php
@@ -820 +820 @@
+        // FIX: esc_html( $external_errors[0] )   /* or esc_attr / wp_kses_post depending on context */
         echo "<p style='color: red; font-weight: bold;'>" . esc_html( $external_errors[0] ) . "</p>";
```

---

```
======================================
Round Summary

Target:          woo-coupon-usage
Version:         8.0.0
Finding:         sqli via wpdb->get_results
Status:          likely_true_positive
Candidates:      26  FalsePositives(x-verified): 34
Root Cause:      $data = $wpdb->get_results("SELECT * FROM `{$table_name}`", ARRAY_A); // phpcs:i
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
