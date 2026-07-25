# Vulnerability Scan Report — `ecab-taxi-booking-manager` v2.0.3

- Generated: 2026-07-25 06:01:03Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e0706eb5734a4e5b3a4d93bff0e8fb809b11a3b496157664b3f17cc2ef6b5fc8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 6 |
| ⚫ likely_false_positive | 20 |

## Findings (candidates / confirmed)

### 🟠 FILE_UPLOAD — `Frontend/MPTBM_Wc_Checkout_Fields_Helper.php:610` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches move_uploaded_file with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/Frontend/MPTBM_Wc_Checkout_Fields_Helper.php
+++ b/Frontend/MPTBM_Wc_Checkout_Fields_Helper.php
@@ -610 +610 @@
+					// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 					if (!move_uploaded_file($file['tmp_name'], $path)) {
```

### 🟠 XSS — `transport_result.php:111` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/transport_result.php
+++ b/transport_result.php
@@ -111 +111 @@
+    // FIX: esc_html( $_SERVER['HTTP_REFERER'] )   /* or esc_attr / wp_kses_post depending on context */
     var httpReferrer = "<?php echo isset($_SERVER['HTTP_REFERER']) ? $_SERVER['HTTP_REFERER'] : ''; ?>";
```

### 🔵 XSS — `Admin/MPTBM_Rent_Custom_Editor.php:1488` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/Admin/MPTBM_Rent_Custom_Editor.php
+++ b/Admin/MPTBM_Rent_Custom_Editor.php
@@ -1488 +1488 @@
+                                 // FIX: esc_html( $inclusive_manual_locations )   /* or esc_attr / wp_kses_post depending on context */
                                  style="display: <?php echo ( $inclusive_manual_locations === 'on' ) ? 'block' : 'none'; ?>">
```

### 🟣 BROKEN_ACCESS_CONTROL — `Frontend/MPTBM_Woocommerce.php:50` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:mptbm_file_upload`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler ajax_file_upload() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['mptbm_file_upload'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `Frontend/MPTBM_Woocommerce.php:49` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mptbm_file_upload`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_file_upload() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/MPTBM_Rest_Api.php:24` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mptbm_revoke_api_key`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Authenticated ajax revoke_api_key() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `Admin/settings/MPTBM_Right_Side_Content_Settings.php:15` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mptbm_taxi_save_post_category`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax mptbm_taxi_save_post_category() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `Admin/settings/MPTBM_Right_Side_Content_Settings.php:17` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mptbm_taxi_add_tag`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax mptbm_taxi_add_tag() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `Admin/settings/MPTBM_Right_Side_Content_Settings.php:18` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mptbm_taxi_remove_tag`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax mptbm_taxi_remove_tag() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `inc/MPTBM_Dependencies.php:253` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/MPTBM_Dependencies.php
+++ b/inc/MPTBM_Dependencies.php
@@ -253 +253 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get($url, array(
```

### ⚫ SSRF — `inc/MPTBM_Function.php:1522` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $end_lat/$end_lng/$start_lat/$start_lng)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/inc/MPTBM_Function.php
+++ b/inc/MPTBM_Function.php
@@ -1522 +1522 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get($url);
```

### ⚫ SSRF — `inc/MPTBM_Function.php:1538` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $end_lat/$end_lng/$start_lat/$start_lng)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/inc/MPTBM_Function.php
+++ b/inc/MPTBM_Function.php
@@ -1538 +1538 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get($osrm_url);
```

### ⚫ FILE_UPLOAD — `Frontend/MPTBM_Woocommerce.php:1563` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 engines agree input reaches wp_handle_upload, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/Frontend/MPTBM_Woocommerce.php
+++ b/Frontend/MPTBM_Woocommerce.php
@@ -1563 +1563 @@
+			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 			$upload = wp_handle_upload($file, array('test_form' => false));
```

### ⚫ XSS — `Admin/MPTBM_Rent_Custom_Editor.php:293` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/Admin/MPTBM_Rent_Custom_Editor.php
+++ b/Admin/MPTBM_Rent_Custom_Editor.php
@@ -293 +293 @@
+                    // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="hidden" name="return_url" value="<?php echo esc_url($_SERVER['REQUEST_URI']); ?>">
```

### ⚫ XSS — `Admin/settings/MPTBM_Date_Settings.php:81` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/Admin/settings/MPTBM_Date_Settings.php
+++ b/Admin/settings/MPTBM_Date_Settings.php
@@ -81 +81 @@
+					// FIX: esc_html( $day )   /* or esc_attr / wp_kses_post depending on context */
 					<th style="text-transform: capitalize;"><?php echo esc_html($day); ?></th>
```

### ⚫ XSS — `Admin/settings/MPTBM_Date_Settings.php:82` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/Admin/settings/MPTBM_Date_Settings.php
+++ b/Admin/settings/MPTBM_Date_Settings.php
@@ -82 +82 @@
+					// FIX: esc_html( $day )   /* or esc_attr / wp_kses_post depending on context */
 					<td class="mptbm_start_time" data-day-name="<?php echo esc_attr($day); ?>">
```

### ⚫ XSS — `Admin/settings/MPTBM_Date_Settings.php:85` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/Admin/settings/MPTBM_Date_Settings.php
+++ b/Admin/settings/MPTBM_Date_Settings.php
@@ -85 +85 @@
+								// FIX: esc_html( $start_time )   /* or esc_attr / wp_kses_post depending on context */
 								<option value="" <?php echo esc_attr($start_time == '' ? 'selected' : ''); ?>>
```

### ⚫ XSS — `Admin/settings/MPTBM_Date_Settings.php:271` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/Admin/settings/MPTBM_Date_Settings.php
+++ b/Admin/settings/MPTBM_Date_Settings.php
@@ -271 +271 @@
+											// FIX: esc_html( $day )   /* or esc_attr / wp_kses_post depending on context */
 											<span class="customCheckbox me-1"><?php echo esc_html($day); ?></span>
```

### ⚫ XSS — `Admin/settings/MPTBM_General_Settings.php:55` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/Admin/settings/MPTBM_General_Settings.php
+++ b/Admin/settings/MPTBM_General_Settings.php
@@ -55 +55 @@
+                    // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="hidden" name="return_url" value="<?php echo esc_url($_SERVER['REQUEST_URI']); ?>">
```

### ⚫ XSS — `templates/registration/choose_vehicles.php:69` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/registration/choose_vehicles.php
+++ b/templates/registration/choose_vehicles.php
@@ -69 +69 @@
+            // FIX: esc_html( $start_place_coordinates )   /* or esc_attr / wp_kses_post depending on context */
             var start_place_coordinates = <?php echo wp_json_encode($start_place_coordinates); ?>;
```

### ⚫ XSS — `templates/registration/choose_vehicles.php:70` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/registration/choose_vehicles.php
+++ b/templates/registration/choose_vehicles.php
@@ -70 +70 @@
+            // FIX: esc_html( $end_place_coordinates )   /* or esc_attr / wp_kses_post depending on context */
             var end_place_coordinates = <?php echo wp_json_encode($end_place_coordinates); ?>;
```

### ⚫ XSS — `templates/registration/choose_vehicles.php:93` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/registration/choose_vehicles.php
+++ b/templates/registration/choose_vehicles.php
@@ -93 +93 @@
+            // FIX: esc_html( $start_place_coordinates )   /* or esc_attr / wp_kses_post depending on context */
             var start_place_coordinates = <?php echo wp_json_encode($start_place_coordinates); ?>;
```

### ⚫ XSS — `templates/registration/choose_vehicles.php:94` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/registration/choose_vehicles.php
+++ b/templates/registration/choose_vehicles.php
@@ -94 +94 @@
+            // FIX: esc_html( $end_place_coordinates )   /* or esc_attr / wp_kses_post depending on context */
             var end_place_coordinates = <?php echo wp_json_encode($end_place_coordinates); ?>;
```

### ⚫ XSS — `templates/registration/choose_vehicles.php:491` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/registration/choose_vehicles.php
+++ b/templates/registration/choose_vehicles.php
@@ -491 +491 @@
+                            // FIX: esc_html( $start_place_coordinates )   /* or esc_attr / wp_kses_post depending on context */
                             var start_place_coordinates = <?php echo wp_json_encode($start_place_coordinates); ?>;
```

### ⚫ XSS — `templates/registration/choose_vehicles.php:492` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/registration/choose_vehicles.php
+++ b/templates/registration/choose_vehicles.php
@@ -492 +492 @@
+                            // FIX: esc_html( $end_place_coordinates )   /* or esc_attr / wp_kses_post depending on context */
                             var end_place_coordinates = <?php echo wp_json_encode($end_place_coordinates); ?>;
```

### ⚫ XSS — `templates/registration/choose_vehicles.php:943` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/registration/choose_vehicles.php
+++ b/templates/registration/choose_vehicles.php
@@ -943 +943 @@
+	// FIX: esc_html( $start_place_coordinates )   /* or esc_attr / wp_kses_post depending on context */
 	<input type="hidden" name="mptbm_start_place_coordinates" value="<?php echo esc_attr(is_array($start_place_coordinates) ? json_encode($start_place_coordinates) : $start_place_coordinates); ?>" />
```

### ⚫ XSS — `templates/registration/choose_vehicles.php:944` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/registration/choose_vehicles.php
+++ b/templates/registration/choose_vehicles.php
@@ -944 +944 @@
+	// FIX: esc_html( $end_place_coordinates )   /* or esc_attr / wp_kses_post depending on context */
 	<input type="hidden" name="mptbm_end_place_coordinates" value="<?php echo esc_attr(is_array($end_place_coordinates) ? json_encode($end_place_coordinates) : $end_place_coordinates); ?>" />
```

### ⚫ XSS — `templates/registration/summary.php:227` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/registration/summary.php
+++ b/templates/registration/summary.php
@@ -227 +227 @@
+						// FIX: esc_html( $distance_text )   /* or esc_attr / wp_kses_post depending on context */
 						<p class="_textLight_1 mptbm_total_distance"><?php echo esc_html($distance_text); ?></p>
```

### ⚫ XSS — `templates/registration/summary.php:231` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/registration/summary.php
+++ b/templates/registration/summary.php
@@ -231 +231 @@
+						// FIX: esc_html( $duration_text )   /* or esc_attr / wp_kses_post depending on context */
 						<p class="_textLight_1 mptbm_total_time"><?php echo esc_html($duration_text); ?></p>
```

---

```
======================================
Round Summary

Target:          ecab-taxi-booking-manager
Version:         2.0.3
Finding:         file_upload via move_uploaded_file
Status:          likely_true_positive
Candidates:      9  FalsePositives(x-verified): 20
Root Cause:      if (!move_uploaded_file($file['tmp_name'], $path)) {
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
