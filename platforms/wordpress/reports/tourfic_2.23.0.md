# Vulnerability Scan Report — `tourfic` v2.23.0

- Generated: 2026-07-25 02:58:11Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `a68cc92868fc111e04b7b9fcbba1eeb5340482a04e832b23a043473a30693cff`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 21 |
| ⚫ likely_false_positive | 47 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `inc/Admin/TF_Duplicator.php:12` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tf_duplicate_post_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax tf_duplicate_post_data_function() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/App/Wishlist.php:12` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tf_add_to_wishlists`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax tf_add_to_wishlists() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/App/Wishlist.php:15` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tf_remove_wishlist`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax tf_remove_wishlist() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/Classes/Helper.php:32` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tf_trigger_filter`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax tf_search_result_ajax_sidebar() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/Core/Enquiry.php:16` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:tf_ask_question`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler tourfic_ask_question_ajax() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['ask_question_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/functions/functions-car.php:29` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:tf_extra_add_to_booking`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler tf_extra_add_to_booking_callback() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['tf_ajax_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/functions/functions-car.php:1027` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:tf_car_booking_pupup`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler tf_car_booking_pupup_callback() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['tf_ajax_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/functions/functions-car.php:1331` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:tf_car_price_calculation`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler tf_car_price_calculation_callback() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['tf_ajax_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/functions/woocommerce/wc-apartment.php:12` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:tf_apartment_booking`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler tf_apartment_booking_callback() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['tf_apartment_booking'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/functions/woocommerce/wc-apartment.php:14` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:tf_apartment_booking_popup`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler tf_apartment_booking_popup_callback() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['tf_ajax_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/Classes/Apartment/Apartment.php:29` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:tf_apt_room_details_qv`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler tf_apartment_room_quick_view() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['tf_ajax_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/Classes/Hotel/Hotel.php:33` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:tf_hotel_airport_service_price`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler tf_hotel_airport_service_callback() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['tf_ajax_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/Classes/Tour/Tour.php:41` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:tf_tour_booking_popup`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler tf_tour_booking_popup_callback() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['tf_ajax_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/Classes/Tour/Tour.php:44` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:tf_tour_price_calculation`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler tf_tour_price_calculation_callback() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['tf_ajax_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/App/Templates/Template_Builder.php:19` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tf_toggle_template_status`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax tf_toggle_template_status() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/App/Templates/Template_Builder.php:24` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tf_save_template_builder`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax tf_save_template_builder_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/Admin/Backend_Booking/TF_Hotel_Backend_Booking.php:134` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tf_backend_hotel_booking`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax backend_booking_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/Admin/TF_Options/TF_Options.php:44` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tf_reset_room_availability`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax tf_reset_room_availability() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/Admin/TF_Options/TF_Options.php:48` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tf_reset_apt_availability`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax tf_reset_apt_availability() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/Admin/TF_Options/TF_Options.php:54` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tf_reset_tour_availability`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax tf_reset_tour_availability() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/Admin/TF_Options/TF_Options.php:58` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tf_insert_post_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax tf_insert_post_data_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SQLI — `inc/Admin/Enquiry/Apartment_Enquiry.php:26` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/Admin/Enquiry/Apartment_Enquiry.php
+++ b/inc/Admin/Enquiry/Apartment_Enquiry.php
@@ -26 +26 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $status )   /* never interpolate raw */
             $status = $wpdb->get_results( $wpdb->prepare( "SELECT enquiry_status FROM {$wpdb->prefix}tf_enquiry_data WHERE id = %s", sanitize_key( $_GET['enquiry_id'] ) ), ARRAY_A );
```

### ⚫ SQLI — `inc/Admin/Enquiry/Apartment_Enquiry.php:39` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/Admin/Enquiry/Apartment_Enquiry.php
+++ b/inc/Admin/Enquiry/Apartment_Enquiry.php
@@ -39 +39 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $data )   /* never interpolate raw */
             $data = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}tf_enquiry_data WHERE id = %s", sanitize_key( $_GET['enquiry_id'] ) ), ARRAY_A );
```

### ⚫ SQLI — `inc/Admin/Enquiry/Hotel_Enquiry.php:26` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/Admin/Enquiry/Hotel_Enquiry.php
+++ b/inc/Admin/Enquiry/Hotel_Enquiry.php
@@ -26 +26 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $status )   /* never interpolate raw */
             $status = $wpdb->get_results( $wpdb->prepare( "SELECT enquiry_status FROM {$wpdb->prefix}tf_enquiry_data WHERE id = %s", sanitize_key( $_GET['enquiry_id'] ) ), ARRAY_A );
```

### ⚫ SQLI — `inc/Admin/Enquiry/Hotel_Enquiry.php:38` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/Admin/Enquiry/Hotel_Enquiry.php
+++ b/inc/Admin/Enquiry/Hotel_Enquiry.php
@@ -38 +38 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $data )   /* never interpolate raw */
             $data = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}tf_enquiry_data WHERE id = %s", sanitize_key( $_GET['enquiry_id'] ) ), ARRAY_A );
```

### ⚫ SQLI — `inc/Admin/Enquiry/Tour_Enquiry.php:26` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/Admin/Enquiry/Tour_Enquiry.php
+++ b/inc/Admin/Enquiry/Tour_Enquiry.php
@@ -26 +26 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $status )   /* never interpolate raw */
             $status = $wpdb->get_results( $wpdb->prepare( "SELECT enquiry_status FROM {$wpdb->prefix}tf_enquiry_data WHERE id = %s", sanitize_key( $_GET['enquiry_id'] ) ), ARRAY_A );
```

### ⚫ SQLI — `inc/Admin/Enquiry/Tour_Enquiry.php:40` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/Admin/Enquiry/Tour_Enquiry.php
+++ b/inc/Admin/Enquiry/Tour_Enquiry.php
@@ -40 +40 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $data )   /* never interpolate raw */
             $data = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}tf_enquiry_data WHERE id = %s", sanitize_key( $_GET['enquiry_id'] ) ), ARRAY_A );
```

### ⚫ XSS — `inc/App/Templates/Components/Shared/Single/Booking_Form.php:442` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/App/Templates/Components/Shared/Single/Booking_Form.php
+++ b/inc/App/Templates/Components/Shared/Single/Booking_Form.php
@@ -442 +442 @@
+                                // FIX: esc_html( $_GET['pickup'] )   /* or esc_attr / wp_kses_post depending on context */
                                 <input type="text" placeholder="<?php echo esc_attr__("Pick Up Location", "tourfic"); ?>" id="tf_pickup_location" value="<?php echo !empty($_GET['pickup']) ? esc_html(get_term_by( 'slug', sanitize_text_field( wp_unslash($_GET['pickup']) ), 'carrental_location' )->name) : ''; ?>" />
```

### ⚫ XSS — `inc/App/Templates/Components/Shared/Single/Booking_Form.php:443` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/App/Templates/Components/Shared/Single/Booking_Form.php
+++ b/inc/App/Templates/Components/Shared/Single/Booking_Form.php
@@ -443 +443 @@
+                                // FIX: esc_html( $_GET['pickup'] )   /* or esc_attr / wp_kses_post depending on context */
                                 <input type="hidden" id="tf_pickup_location_id" value="<?php echo !empty($_GET['pickup']) ? esc_html(sanitize_text_field( wp_unslash($_GET['pickup']) )) : ''; ?>" />
```

### ⚫ XSS — `inc/App/Templates/Components/Shared/Single/Booking_Form.php:464` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/App/Templates/Components/Shared/Single/Booking_Form.php
+++ b/inc/App/Templates/Components/Shared/Single/Booking_Form.php
@@ -464 +464 @@
+                                // FIX: esc_html( $_GET['dropoff'] )   /* or esc_attr / wp_kses_post depending on context */
                                 <input type="text" placeholder="<?php echo esc_attr__( 'Drop Off Location', 'tourfic' ); ?>" id="tf_dropoff_location" value="<?php echo !empty($_GET['dropoff']) ? esc_html(get_term_by( 'slug', sanitize_text_field( wp_unslash($_GET['dropoff']) ), 'carrental_location' )->name) : ''; ?>" />
```

### ⚫ XSS — `inc/App/Templates/Components/Shared/Single/Booking_Form.php:465` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/App/Templates/Components/Shared/Single/Booking_Form.php
+++ b/inc/App/Templates/Components/Shared/Single/Booking_Form.php
@@ -465 +465 @@
+                                // FIX: esc_html( $_GET['dropoff'] )   /* or esc_attr / wp_kses_post depending on context */
                                 <input type="hidden" id="tf_dropoff_location_id" value="<?php echo !empty($_GET['dropoff']) ? esc_html(sanitize_text_field( wp_unslash($_GET['dropoff']) )) : ''; ?>" />
```

### ⚫ XSS — `inc/App/Widgets/TF_Widgets/Similar_Tours.php:58` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/App/Widgets/TF_Widgets/Similar_Tours.php
+++ b/inc/App/Widgets/TF_Widgets/Similar_Tours.php
@@ -58 +58 @@
+				// FIX: esc_html( $terms[0] )   /* or esc_attr / wp_kses_post depending on context */
 				<a href="<?php echo esc_url(Helper::tf_booking_search_action()) . '?destination=' . esc_attr( $terms[0]->name ) . '&adults=' . esc_attr(sanitize_text_field( wp_unslash($_GET['adults']) )) . '&children=' . esc_attr(sanitize_text_field( wp_unslash($_GET['children']) )) . '&room=' . esc_attr(sanitize_text_field( wp_unslash($_GET['room']) )) . '&check-in-date=' . esc_attr(sanitize_text_field( wp_unslash($_GET['check-in-date']) )) . '&check-out-date=' . esc_attr(sanitize_text_field( wp_unslash($_GET['check-out-date']) )); ?>" class="tf_btn tf_btn_outline"><?php echo esc_html( $btn_label );?></a>
```

### ⚫ XSS — `inc/Classes/Helper.php:2254` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/Classes/Helper.php
+++ b/inc/Classes/Helper.php
@@ -2254 +2254 @@
+                        // FIX: esc_html( $_GET['tf-author'] )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="hidden" id="tf_author" value="<?php echo esc_html(sanitize_text_field( wp_unslash( $_GET['tf-author'] ) ) ); ?>">
```

### ⚫ XSS — `inc/Classes/Helper.php:3034` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/Classes/Helper.php
+++ b/inc/Classes/Helper.php
@@ -3034 +3034 @@
+					// FIX: esc_html( $_GET['same_location'] )   /* or esc_attr / wp_kses_post depending on context */
 					<div class="tf-date-single-select tf-flex tf-flex-gap-8 tf-flex-space-bttn tf-pick-drop-location <?php echo !isset( $_GET['same_location'] ) || 'on'==$_GET['same_location'] ? esc_attr('active') : ''; ?>">
```

### ⚫ XSS — `inc/Classes/Helper.php:3042` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/Classes/Helper.php
+++ b/inc/Classes/Helper.php
@@ -3042 +3042 @@
+									// FIX: esc_html( $pickup_location_placeholder )   /* or esc_attr / wp_kses_post depending on context */
 									<input type="text" placeholder="<?php echo esc_attr( $pickup_location_placeholder ); ?>" id="tf_pickup_location" value="<?php echo !empty($_GET['pickup-name']) ? esc_html(sanitize_text_field( wp_unslash($_GET['pickup-name']) ) ) : '' ?>" />
```

### ⚫ XSS — `inc/Classes/Helper.php:3043` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/Classes/Helper.php
+++ b/inc/Classes/Helper.php
@@ -3043 +3043 @@
+									// FIX: esc_html( $_GET['pickup'] )   /* or esc_attr / wp_kses_post depending on context */
 									<input type="hidden" id="tf_pickup_location_id" value="<?php echo !empty($_GET['pickup']) ? esc_html(sanitize_text_field( wp_unslash($_GET['pickup']) )) : '' ?>" />
```

### ⚫ XSS — `inc/Classes/Helper.php:3054` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/Classes/Helper.php
+++ b/inc/Classes/Helper.php
@@ -3054 +3054 @@
+									// FIX: esc_html( $dropoff_location_placeholder )   /* or esc_attr / wp_kses_post depending on context */
 									<input type="text" placeholder="<?php echo esc_attr( $dropoff_location_placeholder ); ?>" id="tf_dropoff_location" value="<?php echo !empty($_GET['dropoff-name']) ? esc_html(sanitize_text_field( wp_unslash($_GET['dropoff-name']) )) : '' ?>" />
```

### ⚫ XSS — `inc/Classes/Helper.php:3055` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/Classes/Helper.php
+++ b/inc/Classes/Helper.php
@@ -3055 +3055 @@
+									// FIX: esc_html( $_GET['dropoff'] )   /* or esc_attr / wp_kses_post depending on context */
 									<input type="hidden" id="tf_dropoff_location_id" value="<?php echo !empty($_GET['dropoff']) ? esc_html(sanitize_text_field( wp_unslash($_GET['dropoff']) )) : '' ?>" />
```

### ⚫ XSS — `inc/Classes/Helper.php:3069` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/Classes/Helper.php
+++ b/inc/Classes/Helper.php
@@ -3069 +3069 @@
+									// FIX: esc_html( $pickup_date_placeholder )   /* or esc_attr / wp_kses_post depending on context */
 									<input type="text" placeholder="<?php echo esc_attr( $pickup_date_placeholder ); ?>" id="tf_pickup_date" class="tf_pickup_date" value="<?php echo !empty($_GET['pickup-date']) ? esc_html(sanitize_text_field( wp_unslash($_GET['pickup-date']) )) : esc_attr(gmdate($date_format_for_users, strtotime('+1 day'))); ?>" />
```

### ⚫ XSS — `inc/Classes/Helper.php:3116` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/Classes/Helper.php
+++ b/inc/Classes/Helper.php
@@ -3116 +3116 @@
+									// FIX: esc_html( $dropoff_date_placeholder )   /* or esc_attr / wp_kses_post depending on context */
 									<input type="text" placeholder="<?php echo esc_attr( $dropoff_date_placeholder ); ?>" id="tf_dropoff_date" class="tf_dropoff_date" value="<?php echo !empty($_GET['dropoff-date']) ? esc_html(sanitize_text_field( wp_unslash($_GET['dropoff-date']) )) : esc_attr(gmdate($date_format_for_users, strtotime('+2 day'))); ?>" readonly='' />
```

### ⚫ XSS — `inc/Classes/Helper.php:3166` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/Classes/Helper.php
+++ b/inc/Classes/Helper.php
@@ -3166 +3166 @@
+                                    // FIX: esc_html( $_GET['same_location'] )   /* or esc_attr / wp_kses_post depending on context */
                                     <input type="checkbox" name="same_location" <?php echo !isset($_GET['same_location']) || $_GET['same_location'] === 'on' ? esc_attr('checked') : ''; ?>>
```

### ⚫ XSS — `inc/Classes/Helper.php:3174` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/Classes/Helper.php
+++ b/inc/Classes/Helper.php
@@ -3174 +3174 @@
+									// FIX: esc_html( $_GET['driver_age'] )   /* or esc_attr / wp_kses_post depending on context */
 									<input type="checkbox" name="driver_age" <?php echo !isset($_GET['driver_age']) || $_GET['driver_age']==='on' ? esc_attr('checked') : ''; ?>>
```

### ⚫ XSS — `inc/Core/Enquiry.php:85` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/Core/Enquiry.php
+++ b/inc/Core/Enquiry.php
@@ -85 +85 @@
+											// FIX: esc_html( $_GET['post'] )   /* or esc_attr / wp_kses_post depending on context */
 											<option value="<?php echo esc_attr(get_the_ID()); ?>" <?php echo ! empty( $_GET['post'] ) && get_the_ID() == $_GET['post'] ? esc_attr( 'selected' ) : ''; ?>><?php echo esc_html(get_the_title()); ?></option>
```

### ⚫ SQLI — `inc/Core/TF_Booking_Details.php:51` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/Core/TF_Booking_Details.php
+++ b/inc/Core/TF_Booking_Details.php
@@ -51 +51 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $tf_order_details )   /* never interpolate raw */
 			$tf_order_details = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}tf_order_data WHERE id = %s AND order_id = %s", sanitize_key( $_GET['book_id'] ), sanitize_key( $_GET['order_id'] ) ) );
```

### ⚫ XSS — `inc/Core/TF_Booking_Details.php:157` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/Core/TF_Booking_Details.php
+++ b/inc/Core/TF_Booking_Details.php
@@ -157 +157 @@
+                                // FIX: esc_html( $_GET['nonce'] )   /* or esc_attr / wp_kses_post depending on context */
                                 <li class="<?php echo empty($_GET['nonce']) ? esc_attr('active') : '' ?>" data-view="<?php echo esc_attr("calendar"); ?>">
```

### ⚫ XSS — `inc/Core/TF_Booking_Details.php:160` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/Core/TF_Booking_Details.php
+++ b/inc/Core/TF_Booking_Details.php
@@ -160 +160 @@
+                                // FIX: esc_html( $_GET['nonce'] )   /* or esc_attr / wp_kses_post depending on context */
                                 <li class="<?php echo !empty($_GET['nonce']) ? esc_attr('active') : '' ?>" data-view="<?php echo esc_attr("list"); ?>">
```

### ⚫ XSS — `inc/Core/TF_Booking_Details.php:229` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/Core/TF_Booking_Details.php
+++ b/inc/Core/TF_Booking_Details.php
@@ -229 +229 @@
+        // FIX: esc_html( $_GET['nonce'] )   /* or esc_attr / wp_kses_post depending on context */
         <div class="tf-calendar-booking-header-filter" style="<?php echo !empty($_GET['nonce']) ? esc_attr('display: none') : '' ?>">
```

### ⚫ XSS — `inc/Core/TF_Booking_Details.php:284` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/Core/TF_Booking_Details.php
+++ b/inc/Core/TF_Booking_Details.php
@@ -284 +284 @@
+                                    // FIX: esc_html( $_GET['post'] )   /* or esc_attr / wp_kses_post depending on context */
                                     <option value="<?php echo esc_attr(get_the_ID()); ?>" <?php echo ! empty( $_GET['post'] ) && get_the_ID() == $_GET['post'] ? esc_attr( 'selected' ) : ''; ?>><?php echo esc_html(get_the_title()); ?></option>
```

### ⚫ XSS — `inc/Core/TF_Booking_Details.php:296` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/Core/TF_Booking_Details.php
+++ b/inc/Core/TF_Booking_Details.php
@@ -296 +296 @@
+        // FIX: esc_html( $_GET['nonce'] )   /* or esc_attr / wp_kses_post depending on context */
         <div id="tf-booking-calendar" data-set="<?php echo !empty($_GET['nonce']) ? esc_attr('yes') : '' ?>" style="<?php echo !empty($_GET['nonce']) ? esc_attr('padding: 0;') : '' ?>"></div>
```

### ⚫ XSS — `inc/Core/TF_Booking_Details.php:298` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/Core/TF_Booking_Details.php
+++ b/inc/Core/TF_Booking_Details.php
@@ -298 +298 @@
+        // FIX: esc_html( $_GET['nonce'] )   /* or esc_attr / wp_kses_post depending on context */
         <div class="tf-booking-header-filter" style="<?php echo !empty($_GET['nonce']) ? esc_attr('display: flex') : '' ?>">
```

### ⚫ XSS — `inc/Core/TF_Booking_Details.php:322` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/Core/TF_Booking_Details.php
+++ b/inc/Core/TF_Booking_Details.php
@@ -322 +322 @@
+                            // FIX: esc_html( $_GET['payment'] )   /* or esc_attr / wp_kses_post depending on context */
                             <option value="processing" <?php echo ! empty( $_GET['payment'] ) && "processing" == $_GET['payment'] ? esc_attr( 'selected' ) : ''; ?>><?php esc_html_e( "Processing", "tourfic" ); ?></option>
```

### ⚫ XSS — `inc/Core/TF_Booking_Details.php:323` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/Core/TF_Booking_Details.php
+++ b/inc/Core/TF_Booking_Details.php
@@ -323 +323 @@
+                            // FIX: esc_html( $_GET['payment'] )   /* or esc_attr / wp_kses_post depending on context */
                             <option value="on-hold" <?php echo ! empty( $_GET['payment'] ) && "on-hold" == $_GET['payment'] ? esc_attr( 'selected' ) : ''; ?>><?php esc_html_e( "On Hold", "tourfic" ); ?></option>
```

### ⚫ XSS — `inc/Core/TF_Booking_Details.php:324` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/Core/TF_Booking_Details.php
+++ b/inc/Core/TF_Booking_Details.php
@@ -324 +324 @@
+                            // FIX: esc_html( $_GET['payment'] )   /* or esc_attr / wp_kses_post depending on context */
                             <option value="completed" <?php echo ! empty( $_GET['payment'] ) && "completed" == $_GET['payment'] ? esc_attr( 'selected' ) : ''; ?>><?php esc_html_e( "Completed", "tourfic" ); ?></option>
```

### ⚫ XSS — `inc/Core/TF_Booking_Details.php:325` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/Core/TF_Booking_Details.php
+++ b/inc/Core/TF_Booking_Details.php
@@ -325 +325 @@
+                            // FIX: esc_html( $_GET['payment'] )   /* or esc_attr / wp_kses_post depending on context */
                             <option value="cancelled" <?php echo ! empty( $_GET['payment'] ) && "cancelled" == $_GET['payment'] ? esc_attr( 'selected' ) : ''; ?>><?php esc_html_e( "Cancelled", "tourfic" ); ?></option>
```

### ⚫ XSS — `inc/Core/TF_Booking_Details.php:326` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/Core/TF_Booking_Details.php
+++ b/inc/Core/TF_Booking_Details.php
@@ -326 +326 @@
+                            // FIX: esc_html( $_GET['payment'] )   /* or esc_attr / wp_kses_post depending on context */
                             <option value="refunded" <?php echo ! empty( $_GET['payment'] ) && "refunded" == $_GET['payment'] ? esc_attr( 'selected' ) : ''; ?>><?php esc_html_e( "Refund", "tourfic" ); ?></option>
```

### ⚫ XSS — `inc/Core/TF_Booking_Details.php:336` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/Core/TF_Booking_Details.php
+++ b/inc/Core/TF_Booking_Details.php
@@ -336 +336 @@
+                                // FIX: esc_html( $_GET['checkinout'] )   /* or esc_attr / wp_kses_post depending on context */
                                 <option value="in" <?php echo ! empty( $_GET['checkinout'] ) && "in" == $_GET['checkinout'] ? esc_attr( 'selected' ) : ''; ?>><?php echo esc_html_e( "Checked in", "tourfic" ); ?></option>
```

### ⚫ XSS — `inc/Core/TF_Booking_Details.php:337` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/Core/TF_Booking_Details.php
+++ b/inc/Core/TF_Booking_Details.php
@@ -337 +337 @@
+                                // FIX: esc_html( $_GET['checkinout'] )   /* or esc_attr / wp_kses_post depending on context */
                                 <option value="out" <?php echo ! empty( $_GET['checkinout'] ) && "out" == $_GET['checkinout'] ? esc_attr( 'selected' ) : ''; ?>><?php echo esc_html_e( "Checked out", "tourfic" ); ?></option>
```

### ⚫ XSS — `inc/Core/TF_Booking_Details.php:370` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/Core/TF_Booking_Details.php
+++ b/inc/Core/TF_Booking_Details.php
@@ -370 +370 @@
+                                    // FIX: esc_html( $_GET['post'] )   /* or esc_attr / wp_kses_post depending on context */
                                     <option value="<?php echo esc_attr(get_the_ID()); ?>" <?php echo ! empty( $_GET['post'] ) && get_the_ID() == $_GET['post'] ? esc_attr( 'selected' ) : ''; ?>><?php echo esc_html(get_the_title()); ?></option>
```

### ⚫ XSS — `inc/Core/TF_Booking_Details.php:381` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/Core/TF_Booking_Details.php
+++ b/inc/Core/TF_Booking_Details.php
@@ -381 +381 @@
+                // FIX: esc_html( $_GET['post'] )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="number" value="<?php echo ! empty( $_GET['post'] ) ? esc_attr( sanitize_text_field( wp_unslash( $_GET['post'] ) ) ) : ''; ?>" placeholder="Search by <?php echo esc_html( $this->booking_args['booking_title'] ); ?> ID"
```

### ⚫ XSS — `inc/Core/TF_Booking_Details.php:394` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/Core/TF_Booking_Details.php
+++ b/inc/Core/TF_Booking_Details.php
@@ -394 +394 @@
+        // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
         <div class="<?php echo esc_html( apply_filters( $this->booking_args["post_type"] . '_booking_oder_table_class', "tf-order-table-responsive") ) ?>" style="<?php echo !empty($_GET['nonce']) ? esc_attr('display: block') : '' ?>">
```

### ⚫ SQLI — `inc/Core/TF_Booking_Details.php:573` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/Core/TF_Booking_Details.php
+++ b/inc/Core/TF_Booking_Details.php
@@ -573 +573 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $tf_order_details )   /* never interpolate raw */
                 $tf_order_details = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}tf_order_data WHERE id = %s AND order_id = %s",sanitize_key( $_GET['book_id'] ), sanitize_key( $_GET['order_id'] ) ) );
```

### ⚫ XSS — `inc/Core/TF_Booking_Details.php:576` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/Core/TF_Booking_Details.php
+++ b/inc/Core/TF_Booking_Details.php
@@ -576 +576 @@
-                    echo isset( $_GET['order_id'] ) ? esc_attr( sanitize_text_field( wp_unslash( $_GET['order_id'] ) ) ) : ''; 
+                    // FIX: esc_html( $_GET['order_id'] )   /* or esc_attr / wp_kses_post depending on context */
+                    echo isset( $_GET['order_id'] ) ? esc_attr( sanitize_text_field( wp_unslash( $_GET['order_id'] ) ) ) : '';
```

### ⚫ XSS — `inc/Core/TF_Booking_Details.php:1186` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/Core/TF_Booking_Details.php
+++ b/inc/Core/TF_Booking_Details.php
@@ -1186 +1186 @@
-                                echo isset($_GET['order_id']) ? esc_attr(sanitize_text_field(wp_unslash($_GET['order_id']))) : ''; 
+                                // FIX: esc_html( $_GET['order_id'] )   /* or esc_attr / wp_kses_post depending on context */
+                                echo isset($_GET['order_id']) ? esc_attr(sanitize_text_field(wp_unslash($_GET['order_id']))) : '';
```

### ⚫ SQLI — `inc/Core/TF_Booking_Details.php:1668` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/Core/TF_Booking_Details.php
+++ b/inc/Core/TF_Booking_Details.php
@@ -1668 +1668 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $tf_order_details )   /* never interpolate raw */
         $tf_order_details = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}tf_order_data WHERE id = %s",sanitize_key( $_POST['id'] ) ) );$tf_billing_details = json_decode($tf_order_details->billing_details);
```

### ⚫ XSS — `inc/Core/TF_Booking_Details.php:1675` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/Core/TF_Booking_Details.php
+++ b/inc/Core/TF_Booking_Details.php
@@ -1675 +1675 @@
+            // FIX: esc_html( $_POST['type'] )   /* or esc_attr / wp_kses_post depending on context */
             <a href="<?php echo esc_url(admin_url() . 'edit.php?post_type=' . esc_attr(sanitize_text_field( wp_unslash( $_POST['type'] ) )) . '&amp;page=' . esc_attr(sanitize_text_field( wp_unslash( $_POST['page'] ) )) . '&amp;order_id=' . $tf_order_details->order_id . '&amp;book_id=' . $tf_order_details->id . '&amp;action=preview'); ?>" target="_blank"><i class="fa-solid fa-up-right-from-square"></i></a>
```

### ⚫ XSS — `templates/template-parts/search/design-2.php:26` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/template-parts/search/design-2.php
+++ b/templates/template-parts/search/design-2.php
@@ -26 +26 @@
+                    // FIX: esc_html( $_GET['place-name'] )   /* or esc_attr / wp_kses_post depending on context */
                     <h1><?php echo !empty($_GET['place-name']) ? esc_html( sanitize_text_field( wp_unslash($_GET['place-name'])) ) : '' ?></h1>
```

### ⚫ XSS — `templates/template-parts/search/design-2.php:32` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/template-parts/search/design-2.php
+++ b/templates/template-parts/search/design-2.php
@@ -32 +32 @@
+                            // FIX: esc_html( $tf_adults )   /* or esc_attr / wp_kses_post depending on context */
                             <p>( <?php echo esc_html( $tf_adults + $tf_children ); ?> <?php esc_html_e("Guest", "tourfic"); ?>, <?php echo !empty($_GET['check-in-out-date']) ? esc_html( sanitize_text_field( wp_unslash($_GET['check-in-out-date'])) ) : '' ?> )</p>
```

### ⚫ XSS — `templates/template-parts/search/design-2.php:36` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/template-parts/search/design-2.php
+++ b/templates/template-parts/search/design-2.php
@@ -36 +36 @@
+                        // FIX: esc_html( $_GET['room'] )   /* or esc_attr / wp_kses_post depending on context */
                         <p>( <?php echo !empty($_GET['room']) ? esc_html( sanitize_text_field( wp_unslash($_GET['room'])) ) : '0' ?> <?php esc_html_e("room", "tourfic"); ?>, <?php echo !empty($_GET['check-in-out-date']) ? esc_html( sanitize_text_field( wp_unslash($_GET['check-in-out-date'])) ) : '' ?> )</p>
```

---

```
======================================
Round Summary

Target:          tourfic
Version:         2.23.0
Finding:         broken_access_control via authed-ajax:tf_duplicate_post_data
Status:          authz_review
Candidates:      21  FalsePositives(x-verified): 47
Root Cause:      wp_ajax_tf_duplicate_post_data -> tf_duplicate_post_data_function()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
