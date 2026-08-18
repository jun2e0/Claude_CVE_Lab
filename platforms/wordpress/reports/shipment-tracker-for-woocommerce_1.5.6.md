# Vulnerability Scan Report — `shipment-tracker-for-woocommerce` v1.5.6

- Generated: 2026-08-18 05:23:56Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `27d7ee864a31d9de178525ae6c112e69bbdd8b3dbd9d0b37d22a7d5f568907a4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 36 |
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 14 |

## Findings (candidates / confirmed)

### 🟡 XSS — `admin/partials/bt-shipment-tracking-metabox.php:210` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/partials/bt-shipment-tracking-metabox.php
+++ b/admin/partials/bt-shipment-tracking-metabox.php
@@ -210 +210 @@
+// FIX: esc_html( $get_awb_no )   /* or esc_attr / wp_kses_post depending on context */
 'awbs': ['<?php echo $get_awb_no; ?>'],
```

### ⚪ HEADER_INJECTION — `admin/partials/new_settings/bt-shipment-sms-settings.php:60` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/partials/new_settings/bt-shipment-sms-settings.php
+++ b/admin/partials/new_settings/bt-shipment-sms-settings.php
@@ -60 +60 @@
+	// FIX: strip CR/LF and sanitize before header( $_SERVER["REQUEST_URI"] )
 	header("Location: " . $_SERVER["REQUEST_URI"]);
```

### ⚪ HEADER_INJECTION — `admin/partials/new_settings/bt-shipment-timer_setting_tab.php:20` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/partials/new_settings/bt-shipment-timer_setting_tab.php
+++ b/admin/partials/new_settings/bt-shipment-timer_setting_tab.php
@@ -20 +20 @@
+      // FIX: strip CR/LF and sanitize before header( $_SERVER["REQUEST_URI"] )
       header("Location: " . $_SERVER["REQUEST_URI"]);
```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-bt-review.php:40` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:bt_sst_review_dismiss`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax review_dismiss() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/partials/bt_shipping_tracking_form_2.php:517` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=date_format)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/timer/bt_sst_shipment_tracker_timer.php:21` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=bt_sst_timer_settings)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/timer/bt_sst_shipment_tracker_timer.php:26` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=bt_sst_timer_settings)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/timer/bt_sst_shipment_tracker_timer.php:29` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=bt_sst_timer_settings)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/timer/bt_sst_shipment_tracker_timer.php:31` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=bt_sst_timer_settings)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/timer/bt_sst_shipment_tracker_timer.php:34` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=bt_sst_timer_settings)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/timer/bt_sst_shipment_tracker_timer.php:36` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=bt_sst_timer_settings)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/timer/bt_sst_shipment_tracker_timer.php:45` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=bt_sst_timer_settings)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `admin/class-bt-sync-shipment-tracking-admin.php:1881` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=register_for_sms_apy_key, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `admin/class-bt-sync-shipment-tracking-admin.php:3272` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=vendor_pickup_location, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `admin/class-bt-sync-shipment-tracking-admin.php:3490` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=_bt_sst_product_category_processing_days_field, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/class-bt-sync-shipment-setting-update-core.php:167` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/class-bt-sync-shipment-tracking-crons.php:209` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=bt_sst_premium_grace_start_time, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/class-bt-sync-shipment-tracking-rest.php:114` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=bt-sync-shipment-tracking-random-route, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/class-bt-sync-shipment-tracking-rest.php:122` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=bt-sync-shipment-tracking-random-secret-key, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/class-bt-sync-shipment-tracking-rest.php:134` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=bt-sync-shipment-tracking-random-manual-secret-key, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/shipping_providers/shiprocket.php:269` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from RAW-BODY reaches a maybe_unserialize store (key=bt_sst_shiprocket_auth_token, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/shipping_providers/ship24.php:271` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from RAW-BODY reaches a maybe_unserialize store (key=_bt_sst_ship24_active_courier_companies, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/shipping_providers/shiprocket.php:234` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from RAW-BODY reaches a maybe_unserialize store (key=bt_sst_shiprocket_auth_token, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `admin/class-bt-sync-shipment-tracking-admin.php:4144` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler bt_sst_update_tracking_settings is [NO-GUARD | CRITICAL] with guard=wp_ajax_bt_sst_update_tracking_settings and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `admin/class-bt-sync-shipment-tracking-admin.php:3651` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler handle_stw_wizard_form_data_save is [NO-GUARD | HIGH] with guard=wp_ajax_handle_stw_wizard_form_data_save,wp_ajax_stw_wizard_form_data_save and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `admin/class-bt-sync-shipment-tracking-admin.php:3267` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler bt_sst_set_users_list is [NO-GUARD | HIGH] with guard=wp_ajax_bt_sst_set_users_list and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `admin/class-bt-sync-shipment-tracking-admin.php:3826` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:MED+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler get_coriers_name_for_ship24 is [NO-GUARD | MED+SENSITIVE] with guard=wp_ajax_get_coriers_name_for_ship24,wp_ajax_nopriv_get_coriers_name_for_ship24 and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `admin/class-bt-sync-shipment-tracking-admin.php:3592` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:MED+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler download_label_pdf is [NO-GUARD | MED+SENSITIVE] with guard=wp_ajax_download_label_pdf and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `admin/class-bt-sync-shipment-tracking-admin.php:3163` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:MED+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler bt_sst_get_users_list is [NO-GUARD | MED+SENSITIVE] with guard=wp_ajax_bt_sst_get_users_list and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `admin/class-bt-sync-shipment-tracking-admin.php:1371` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:MED+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler api_call_for_test_connection is [ANY-LOGGED-IN? | MED+SENSITIVE] with guard=api_call_for_test_connection and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `admin/class-bt-sync-shipment-tracking-admin.php:1535` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:MED+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler api_call_for_ekart_test_connection is [ANY-LOGGED-IN? | MED+SENSITIVE] with guard=api_call_for_ekart_test_connection and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `admin/class-bt-sync-shipment-tracking-admin.php:1559` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:MED+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler api_call_for_ship24_test_connection is [ANY-LOGGED-IN? | MED+SENSITIVE] with guard=api_call_for_ship24_test_connection and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `admin/class-bt-sync-shipment-tracking-admin.php:1632` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:MED+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler api_check_for_nimbuspost_test_connection is [ANY-LOGGED-IN? | MED+SENSITIVE] with guard=api_check_for_nimbuspost_test_connection and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `admin/class-bt-sync-shipment-tracking-admin.php:4213` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `read-only`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:READ-ONLY+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler bt_sst_get_ekart_adress_list is [NO-GUARD | READ-ONLY+SENSITIVE] with guard=wp_ajax_bt_sst_get_ekart_adress_list and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `admin/class-bt-sync-shipment-tracking-admin.php:1424` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `read-only`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:READ-ONLY+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler api_call_for_shipmozo_test_connection is [ANY-LOGGED-IN? | READ-ONLY+SENSITIVE] with guard=api_call_for_shipmozo_test_connection and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `admin/class-bt-sync-shipment-tracking-admin.php:1458` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `read-only`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:READ-ONLY+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler api_call_for_delhivery_test_connection is [ANY-LOGGED-IN? | READ-ONLY+SENSITIVE] with guard=api_call_for_delhivery_test_connection and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `admin/class-bt-sync-shipment-tracking-admin.php:1484` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `read-only`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:READ-ONLY+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler api_call_for_shipway_test_connection is [ANY-LOGGED-IN? | READ-ONLY+SENSITIVE] with guard=api_call_for_shipway_test_connection and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `admin/class-bt-sync-shipment-tracking-admin.php:1509` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `read-only`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:READ-ONLY+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler api_call_for_fship_test_connection is [ANY-LOGGED-IN? | READ-ONLY+SENSITIVE] with guard=api_call_for_fship_test_connection and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `admin/class-bt-sync-shipment-tracking-admin.php:1584` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `read-only`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:READ-ONLY+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler api_call_for_ithink_test_connection is [ANY-LOGGED-IN? | READ-ONLY+SENSITIVE] with guard=api_call_for_ithink_test_connection and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `admin/class-bt-sync-shipment-tracking-admin.php:1606` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `read-only`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:READ-ONLY+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler api_call_for_proship_test_connection is [ANY-LOGGED-IN? | READ-ONLY+SENSITIVE] with guard=api_call_for_proship_test_connection and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `admin/class-bt-sync-shipment-tracking-admin.php:2039` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-bt-sync-shipment-tracking-admin.php
+++ b/admin/class-bt-sync-shipment-tracking-admin.php
@@ -2039 +2039 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post($url, $args); //its a non-blocking call. so website's speed is not effected.
```

### ⚫ XSS — `admin/partials/bt-shipment-tracking-manual-metabox.php:180` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/partials/bt-shipment-tracking-manual-metabox.php
+++ b/admin/partials/bt-shipment-tracking-manual-metabox.php
@@ -180 +180 @@
+// FIX: esc_html( $bt_shipment_tracking['awb'] )   /* or esc_attr / wp_kses_post depending on context */
 <input type="text" class="short" style="" name="bt_manual_awb_number" id="bt_manual_awb_number" value="<?php echo (isset($bt_shipment_tracking['awb'])&& !empty($bt_shipment_tracking['awb'])) ? $bt_shipment_tracking['awb'] : $awb_n; ?>" placeholder="<?php echo esc_attr($awb_n) ?>">
```

### ⚫ OPEN_REDIRECT — `admin/partials/new_settings/bt-shipment-sms-settings.php:60` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/partials/new_settings/bt-shipment-sms-settings.php
+++ b/admin/partials/new_settings/bt-shipment-sms-settings.php
@@ -60 +60 @@
+	// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER["REQUEST_URI"], home_url() ) )
 	header("Location: " . $_SERVER["REQUEST_URI"]);
```

### ⚫ OPEN_REDIRECT — `admin/partials/new_settings/bt-shipment-timer_setting_tab.php:20` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/partials/new_settings/bt-shipment-timer_setting_tab.php
+++ b/admin/partials/new_settings/bt-shipment-timer_setting_tab.php
@@ -20 +20 @@
+      // FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER["REQUEST_URI"], home_url() ) )
       header("Location: " . $_SERVER["REQUEST_URI"]);
```

### ⚫ XSS — `admin/partials/order_admin_after_shipping.php:17` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/order_admin_after_shipping.php
+++ b/admin/partials/order_admin_after_shipping.php
@@ -17 +17 @@
+        // FIX: esc_html( $current_page )   /* or esc_attr / wp_kses_post depending on context */
         <a href="<?php echo esc_url($current_page) ?>">Push Now</a>
```

### ⚫ XSS — `admin/partials/order_admin_after_shipping.php:24` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/order_admin_after_shipping.php
+++ b/admin/partials/order_admin_after_shipping.php
@@ -24 +24 @@
+     // FIX: esc_html( $current_page )   /* or esc_attr / wp_kses_post depending on context */
      <a href="<?php echo esc_url($current_page) ?>">Push Now</a>
```

### ⚫ XSS — `admin/partials/order_admin_after_shipping.php:30` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/order_admin_after_shipping.php
+++ b/admin/partials/order_admin_after_shipping.php
@@ -30 +30 @@
-     <a href="<?php echo esc_url($current_page) ?>">Push Now</a> 
+     // FIX: esc_html( $current_page )   /* or esc_attr / wp_kses_post depending on context */
+     <a href="<?php echo esc_url($current_page) ?>">Push Now</a>
```

### ⚫ XSS — `admin/partials/order_admin_after_shipping.php:36` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/order_admin_after_shipping.php
+++ b/admin/partials/order_admin_after_shipping.php
@@ -36 +36 @@
+    // FIX: esc_html( $current_page )   /* or esc_attr / wp_kses_post depending on context */
     <a href="<?php echo esc_url($current_page) ?>">Push Now</a>
```

### ⚫ XSS — `admin/partials/order_admin_after_shipping.php:42` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/order_admin_after_shipping.php
+++ b/admin/partials/order_admin_after_shipping.php
@@ -42 +42 @@
+    // FIX: esc_html( $current_page )   /* or esc_attr / wp_kses_post depending on context */
     <a href="<?php echo esc_url($current_page) ?>">Push Now</a>
```

### ⚫ XSS — `admin/partials/order_admin_after_shipping.php:48` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/order_admin_after_shipping.php
+++ b/admin/partials/order_admin_after_shipping.php
@@ -48 +48 @@
+    // FIX: esc_html( $current_page )   /* or esc_attr / wp_kses_post depending on context */
     <a href="<?php echo esc_url($current_page) ?>">Push Now</a>
```

### ⚫ XSS — `admin/partials/order_admin_after_shipping.php:54` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/order_admin_after_shipping.php
+++ b/admin/partials/order_admin_after_shipping.php
@@ -54 +54 @@
+    // FIX: esc_html( $current_page )   /* or esc_attr / wp_kses_post depending on context */
     <a href="<?php echo esc_url($current_page) ?>">Push Now</a>
```

### ⚫ XSS — `admin/partials/order_admin_after_shipping.php:60` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/order_admin_after_shipping.php
+++ b/admin/partials/order_admin_after_shipping.php
@@ -60 +60 @@
+    // FIX: esc_html( $current_page )   /* or esc_attr / wp_kses_post depending on context */
     <a href="<?php echo esc_url($current_page) ?>">Push Now</a>
```

### ⚫ XSS — `admin/partials/order_admin_after_shipping.php:65` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/order_admin_after_shipping.php
+++ b/admin/partials/order_admin_after_shipping.php
@@ -65 +65 @@
+    // FIX: esc_html( $current_page )   /* or esc_attr / wp_kses_post depending on context */
     <a href="<?php echo esc_url($current_page) ?>">Push Now</a>
```

### ⚫ XSS — `admin/partials/order_admin_after_shipping.php:70` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/order_admin_after_shipping.php
+++ b/admin/partials/order_admin_after_shipping.php
@@ -70 +70 @@
+    // FIX: esc_html( $current_page )   /* or esc_attr / wp_kses_post depending on context */
     <a href="<?php echo esc_url($current_page) ?>">Push Now</a>
```

---

```
======================================
Round Summary

Target:          shipment-tracker-for-woocommerce
Version:         1.5.6
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      40  FalsePositives(x-verified): 14
Root Cause:      'awbs': ['<?php echo $get_awb_no; ?>'],
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
