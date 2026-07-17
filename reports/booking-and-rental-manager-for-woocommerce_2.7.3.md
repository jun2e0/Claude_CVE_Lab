# Vulnerability Scan Report — `booking-and-rental-manager-for-woocommerce` v2.7.3

- Generated: 2026-07-17 05:13:11Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `349797b46db71ad0294cb5dff816b9a2658007be0ec510fde70147edd2a2c94b`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 4 |
| 🟣 authz_review | 5 |
| ⚫ likely_false_positive | 8 |

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `admin/RBFW_Modern_Editor.php:939` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/RBFW_Modern_Editor.php
+++ b/admin/RBFW_Modern_Editor.php
@@ -939 +939 @@
+// FIX: json_decode($saved_cat_meta) OR unserialize($saved_cat_meta, ['allowed_classes' => false])
 $saved_cat_meta  = is_array( $saved_cat_meta ) ? $saved_cat_meta : ( $saved_cat_meta ? maybe_unserialize( $saved_cat_meta ) : [] );
```

### 🟡 DESERIALIZE — `admin/RBFW_Modern_Editor.php:952` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/RBFW_Modern_Editor.php
+++ b/admin/RBFW_Modern_Editor.php
@@ -952 +952 @@
+// FIX: json_decode($raw_features) OR unserialize($raw_features, ['allowed_classes' => false])
 if ( is_serialized( $raw_features ) ) $raw_features = unserialize( $raw_features );
```

### 🟡 DESERIALIZE — `inc/rbfw_functions.php:3022` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/rbfw_functions.php
+++ b/inc/rbfw_functions.php
@@ -3022 +3022 @@
+// FIX: json_decode($new_post_id) OR unserialize($new_post_id, ['allowed_classes' => false])
 update_post_meta( $new_post_id, $meta_key, maybe_unserialize( $meta_values[0] ) );
```

### 🟡 DESERIALIZE — `templates/template_segment/single_day_info.php:126` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/templates/template_segment/single_day_info.php
+++ b/templates/template_segment/single_day_info.php
@@ -126 +126 @@
+// FIX: json_decode($available_times) OR unserialize($available_times, ['allowed_classes' => false])
 $available_times = get_post_meta($id, 'rdfw_available_time', true) ? maybe_unserialize(get_post_meta($id, 'rdfw_available_time', true)) : [];
```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/RBFW_WC_Payment_Manager.php:35` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:rbfw_wc_save_gateway`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ajax_save_gateway() writes state with no capability/nonce guard (any logged-in user). Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/RBFW_WC_Payment_Manager.php:36` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:rbfw_wc_toggle_gateway`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ajax_toggle_gateway() writes state with no capability/nonce guard (any logged-in user). Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/coupon/RBFW_Coupon_Admin.php:30` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:rbfw_coupon_save`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ajax_save() writes state with no capability/nonce guard (any logged-in user). Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/coupon/RBFW_Coupon_Admin.php:31` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:rbfw_coupon_delete`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ajax_delete() writes state with no capability/nonce guard (any logged-in user). Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/coupon/RBFW_Coupon_Admin.php:32` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:rbfw_coupon_toggle`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ajax_toggle() writes state with no capability/nonce guard (any logged-in user). Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `admin/settings/General_Info.php:823` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/settings/General_Info.php
+++ b/admin/settings/General_Info.php
@@ -823 +823 @@
+                    // FIX: esc_html( $sub_title )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="text" name="rbfw_item_sub_title" value="<?php echo esc_attr($sub_title); ?>" placeholder="<?php echo esc_attr($sub_title); ?>" style="width:100%;">
```

### ⚫ XSS — `admin/settings/Off_Day.php:131` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/settings/Off_Day.php
+++ b/admin/settings/Off_Day.php
@@ -131 +131 @@
+                            // FIX: esc_html( $rbfw_off_days )   /* or esc_attr / wp_kses_post depending on context */
                             <input type="hidden" name="rbfw_off_days" value="<?php echo esc_attr( $rbfw_off_days ) ?>">
```

### ⚫ XSS — `admin/settings/Off_Day.php:151` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/settings/Off_Day.php
+++ b/admin/settings/Off_Day.php
@@ -151 +151 @@
+                            // FIX: esc_html( $rbfw_buffer_time )   /* or esc_attr / wp_kses_post depending on context */
                             <input type="number" name="rbfw_buffer_time" id="rbfw_item_stock_quantity" value="<?php echo esc_attr( $rbfw_buffer_time ); ?>">
```

### ⚫ XSS — `admin/settings/Off_Day.php:165` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/settings/Off_Day.php
+++ b/admin/settings/Off_Day.php
@@ -165 +165 @@
+                            // FIX: esc_html( $rbfw_buffer_time_after )   /* or esc_attr / wp_kses_post depending on context */
                             <input type="number" name="rbfw_buffer_time_after" id="rbfw_buffer_time_after" value="<?php echo esc_attr( $rbfw_buffer_time_after ); ?>">
```

### ⚫ XSS — `admin/settings/Off_Day.php:239` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/settings/Off_Day.php
+++ b/admin/settings/Off_Day.php
@@ -239 +239 @@
+						// FIX: esc_html( $rbfw_off_days )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="hidden" name="rbfw_off_days" class="rbfw-me-offday-hidden" value="<?php echo esc_attr( $rbfw_off_days ); ?>">
```

### ⚫ XSS — `admin/settings/Off_Day.php:251` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/settings/Off_Day.php
+++ b/admin/settings/Off_Day.php
@@ -251 +251 @@
+							// FIX: esc_html( $rbfw_buffer_time )   /* or esc_attr / wp_kses_post depending on context */
 							<input type="number" name="rbfw_buffer_time" class="rbfw-me-input" min="0" value="<?php echo esc_attr( $rbfw_buffer_time ); ?>">
```

### ⚫ XSS — `admin/settings/Off_Day.php:255` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/settings/Off_Day.php
+++ b/admin/settings/Off_Day.php
@@ -255 +255 @@
+							// FIX: esc_html( $rbfw_buffer_time_after )   /* or esc_attr / wp_kses_post depending on context */
 							<input type="number" name="rbfw_buffer_time_after" class="rbfw-me-input" min="0" value="<?php echo esc_attr( $rbfw_buffer_time_after ); ?>">
```

### ⚫ XSS — `inc/booking/RBFW_Booking_Actions.php:60` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/booking/RBFW_Booking_Actions.php
+++ b/inc/booking/RBFW_Booking_Actions.php
@@ -60 +60 @@
+				// FIX: esc_html( $_GET['paged'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" name="paged" value="<?php echo esc_attr( isset( $_GET['paged'] ) ? absint( $_GET['paged'] ) : 1 ); ?>">
```

---

```
======================================
Round Summary

Target:          booking-and-rental-manager-for-woocommerce
Version:         2.7.3
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      9  FalsePositives(x-verified): 8
Root Cause:      $saved_cat_meta  = is_array( $saved_cat_meta ) ? $saved_cat_meta : ( $saved_cat_
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
