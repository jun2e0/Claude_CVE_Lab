# Vulnerability Scan Report — `tour-booking-manager` v2.1.9

- Generated: 2026-07-26 07:33:34Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `60e9f31af4957916288bf30bfee37b5e481c0eac57e95476707c14bd4190069e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 8 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 11 |

## Findings (candidates / confirmed)

### 🟠 XSS — `inc/TTBM_Hotel_Data_Display.php:343` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/TTBM_Hotel_Data_Display.php
+++ b/inc/TTBM_Hotel_Data_Display.php
@@ -343 +343 @@
+            // FIX: esc_html( $hotel_data )   /* or esc_attr / wp_kses_post depending on context */
             echo self::display_hotel_list( $hotel_data, $currency, $date_range, $list, $params );
```

### 🟡 DESERIALIZE — `admin/TTBM_Admin.php:156` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/TTBM_Admin.php
+++ b/admin/TTBM_Admin.php
@@ -156 +156 @@
+// FIX: json_decode($meta_value) OR unserialize($meta_value, ['allowed_classes' => false])
 $meta_value = maybe_unserialize($meta_value);
```

### 🟢 XSS — `inc/TTBM_Hotel_Data_Display.php:310` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $date_range)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/TTBM_Hotel_Data_Display.php
+++ b/inc/TTBM_Hotel_Data_Display.php
@@ -310 +310 @@
+// FIX: esc_html( $inline_booking )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo $inline_booking; ?>
```

### ⚪ XSS — `inc/TTBM_Hotel_Data_Display.php:326` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/TTBM_Hotel_Data_Display.php
+++ b/inc/TTBM_Hotel_Data_Display.php
@@ -326 +326 @@
+            // FIX: esc_html( $hotel_data )   /* or esc_attr / wp_kses_post depending on context */
             echo self::display_hotel_list( $hotel_data, $currency, $date_range, $list, $params, $popular_feature );
```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/TTBM_Get_Enquiry.php:21` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:ttbm_enquiry_form_submit`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler enquiry_form_submit() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['ttbm_frontend_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/TTBM_Get_Enquiry.php:20` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ttbm_enquiry_form_submit`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax enquiry_form_submit() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/TTBM_Quick_Setup.php:20` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ttbm_dismiss_setup_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_dismiss_setup_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/settings/tour/TTBM_Settings_itinery_builder.php:20` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ttbm_daywise_data_save`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_daywise_data_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/settings/tour/TTBM_Settings_itinery_builder.php:22` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ttbm_daywise_data_update`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax daywise_data_update() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/settings/tour/TTBM_Settings_itinery_builder.php:24` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ttbm_daywise_delete_item`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax daywise_delete_item() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/settings/tour/TTBM_Settings_itinery_builder.php:26` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ttbm_sort_daywise`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax sort_daywise() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/TTBM_Hotel_Booking.php:11` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:ttbm_hotel_room_booking`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler ttbm_hotel_room_booking() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['ttbm_frontend_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ DESERIALIZE — `admin/TTBM_Travel_Tab_Data_Add_Display_Ajax.php:61` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/TTBM_Travel_Tab_Data_Add_Display_Ajax.php
+++ b/admin/TTBM_Travel_Tab_Data_Add_Display_Ajax.php
@@ -61 +61 @@
+// FIX: json_decode($new_post_id) OR unserialize($new_post_id, ['allowed_classes' => false])
 add_post_meta($new_post_id, $key, maybe_unserialize($value));
```

### ⚫ XSS — `admin/TTBM_Get_Enquiry.php:509` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/TTBM_Get_Enquiry.php
+++ b/admin/TTBM_Get_Enquiry.php
@@ -509 +509 @@
+                            // FIX: esc_html( $_GET['s'] )   /* or esc_attr / wp_kses_post depending on context */
                             <input type="text" name="s" value="<?php echo esc_attr(isset($_GET['s']) ?sanitize_text_field(wp_unslash($_GET['s'])): ''); ?>" placeholder="Search enquiries..." />
```

### ⚫ XSS — `admin/settings/hotel/TTBM_Settings_Hotel_Area_Info.php:87` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/settings/hotel/TTBM_Settings_Hotel_Area_Info.php
+++ b/admin/settings/hotel/TTBM_Settings_Hotel_Area_Info.php
@@ -87 +87 @@
+								// FIX: esc_html( $area_index )   /* or esc_attr / wp_kses_post depending on context */
 								<input type="hidden" name="ttbm_hotel_area_info[<?php echo esc_attr($area_index); ?>][area_icon]" value="<?php echo esc_attr($area_info['area_icon']); ?>">
```

### ⚫ XSS — `admin/settings/hotel/TTBM_Settings_Hotel_Area_Info.php:96` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/settings/hotel/TTBM_Settings_Hotel_Area_Info.php
+++ b/admin/settings/hotel/TTBM_Settings_Hotel_Area_Info.php
@@ -96 +96 @@
+									// FIX: esc_html( $area_info['area_title'] )   /* or esc_attr / wp_kses_post depending on context */
 									value="<?php echo esc_attr($area_info['area_title']); ?>"
```

### ⚫ XSS — `inc/TTBM_Hotel_Data_Display.php:273` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/TTBM_Hotel_Data_Display.php
+++ b/inc/TTBM_Hotel_Data_Display.php
@@ -273 +273 @@
+                         // FIX: esc_html( $date_range )   /* or esc_attr / wp_kses_post depending on context */
                          data-date-range = "<?php echo esc_attr( $date_range )?>"
```

### ⚫ XSS — `inc/TTBM_Shortcodes.php:135` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/TTBM_Shortcodes.php
+++ b/inc/TTBM_Shortcodes.php
@@ -135 +135 @@
+                            // FIX: esc_html( $location )   /* or esc_attr / wp_kses_post depending on context */
                             <input type="text" name="ttbm_hotel_location_search" class="ttbm_hotel_search_input" value="<?php /*echo esc_attr( $location );*/?>" placeholder="Where are you going?">
```

### ⚫ XSS — `inc/TTBM_Shortcodes.php:143` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/TTBM_Shortcodes.php
+++ b/inc/TTBM_Shortcodes.php
@@ -143 +143 @@
+                                   // FIX: esc_html( $location )   /* or esc_attr / wp_kses_post depending on context */
                                    value="<?php echo esc_attr($location); ?>"
```

### ⚫ XSS — `inc/TTBM_Shortcodes.php:159` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/TTBM_Shortcodes.php
+++ b/inc/TTBM_Shortcodes.php
@@ -159 +159 @@
+                            // FIX: esc_html( $date_range )   /* or esc_attr / wp_kses_post depending on context */
                             <input type="text" name="search_date_range" id="ttbm_date_range" class="ttbm_date_input" value="<?php echo esc_attr( $date_range );?>" placeholder="Select date range" readonly>
```

### ⚫ XSS — `inc/TTBM_Shortcodes.php:165` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/TTBM_Shortcodes.php
+++ b/inc/TTBM_Shortcodes.php
@@ -165 +165 @@
+                            // FIX: esc_html( $search_person )   /* or esc_attr / wp_kses_post depending on context */
                             <input name="hotel_search_person" type="number" class="ttbm_hotel_search_input" value="<?php echo esc_attr( $search_person );?>" placeholder="Number of 1 room">
```

### ⚫ XSS — `inc/TTBM_Shortcodes.php:346` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/TTBM_Shortcodes.php
+++ b/inc/TTBM_Shortcodes.php
@@ -346 +346 @@
+											// FIX: esc_html( $thumbnail_img )   /* or esc_attr / wp_kses_post depending on context */
 											<div data-bg-image="<?php echo esc_html($thumbnail_img); ?>" data-href="<?php echo esc_url(get_term_link($location->term_id)) . '?location_filter=' . esc_attr($location->term_id) . '&location_status=' . esc_attr($status); ?>">
```

### ⚫ XSS — `inc/TTBM_Shortcodes.php:350` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/TTBM_Shortcodes.php
+++ b/inc/TTBM_Shortcodes.php
@@ -350 +350 @@
+												// FIX: esc_html( $location )   /* or esc_attr / wp_kses_post depending on context */
 												<h2> <?php echo esc_html($location->name); ?></h2>
```

---

```
======================================
Round Summary

Target:          tour-booking-manager
Version:         2.1.9
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      12  FalsePositives(x-verified): 11
Root Cause:      echo self::display_hotel_list( $hotel_data, $currency, $date_range, $list, $para
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
