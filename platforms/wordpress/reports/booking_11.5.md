# Vulnerability Scan Report — `booking` v11.5

- Generated: 2026-08-12 04:49:17Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9424d3b1ae125d9a960b35ae943ac95577b0bd91f8418b03d35fc432f08455a3`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 3 |
| 🔶 axis_review | 7 |
| 🟢 likely_true_positive_dataflow | 6 |
| 🔵 inconclusive_authgated | 1 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 5 |

> Knowledge base has 12 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟡 SQLI — `core/lib/wpbc-ajax.php:193` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/lib/wpbc-ajax.php
+++ b/core/lib/wpbc-ajax.php
@@ -193 +193 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 if ( false === $wpdb->query( "UPDATE {$wpdb->prefix}booking SET trash = {$is_trash} WHERE booking_id IN ({$approved_id_str})" ) ) {
```

### 🟡 SQLI — `core/lib/wpbc-ajax.php:279` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/lib/wpbc-ajax.php
+++ b/core/lib/wpbc-ajax.php
@@ -279 +279 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 if ( false === $wpdb->query( "DELETE FROM {$wpdb->prefix}bookingdates WHERE booking_id IN ({$approved_id_str})" ) ) {
```

### 🟡 SQLI — `core/lib/wpbc-ajax.php:290` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/lib/wpbc-ajax.php
+++ b/core/lib/wpbc-ajax.php
@@ -290 +290 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 if ( false === $wpdb->query( "DELETE FROM {$wpdb->prefix}booking WHERE booking_id IN ({$approved_id_str})" ) ) {
```

### 🟢 OPTIONS_WRITE — `core/wpbc-core.php:214` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $newvalue)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/core/wpbc-core.php
+++ b/core/wpbc-core.php
@@ -214 +214 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 return update_option( $option, $newvalue );
```

### 🟢 LFI — `includes/_functions/sanitizing.php:590` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $value_trimmed)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/_functions/sanitizing.php
+++ b/includes/_functions/sanitizing.php
@@ -590 +590 @@
+// FIX: use an allowlist; validate_file($wpdb) and restrict to a known base dir
 return $wpdb->esc_like( $value_trimmed );                           // Its require minimum WP 4.0.0
```

### 🟢 SQLI — `includes/page-bookings/bookings__actions.php:1422` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $exist_dates_results)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/includes/page-bookings/bookings__actions.php
+++ b/includes/page-bookings/bookings__actions.php
@@ -1422 +1422 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $exist_dates_results )   /* never interpolate raw */
 $exist_dates_results = $wpdb->get_results( $sql );
```

### 🟢 XSS — `includes/page-bookings/listing_filters/bo_listing_toolbar.php:292` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $escaped_search_request_params)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/page-bookings/listing_filters/bo_listing_toolbar.php
+++ b/includes/page-bookings/listing_filters/bo_listing_toolbar.php
@@ -292 +292 @@
+// FIX: esc_html( $escaped_search_request_params )   /* or esc_attr / wp_kses_post depending on context */
 echo WPBC_Listing_Actions__Resource_Choosen::get_element_html( $escaped_search_request_params, $defaults );
```

### 🟢 OPTIONS_WRITE — `includes/save-load-option/save-load-option.php:303` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/save-load-option/save-load-option.php
+++ b/includes/save-load-option/save-load-option.php
@@ -303 +303 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 self::update_option( self::$option_prefix . $data_name, $value_to_store );
```

### 🟢 OPTIONS_WRITE — `includes/save-load-option/save-load-option.php:439` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $value)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/save-load-option/save-load-option.php
+++ b/includes/save-load-option/save-load-option.php
@@ -439 +439 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( $option_key, $value );
```

### 🔵 RCE — `includes/save-load-option/save-load-option.php:225` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches call_user_func, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/save-load-option/save-load-option.php
+++ b/includes/save-load-option/save-load-option.php
@@ -225 +225 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $data_raw ) + allowlist
 			$data_raw = call_user_func( $save_policy['normalize_raw'], $data_raw, $data_name );
```

### ⚪ LFI — `includes/wpbc-include.php:109` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/wpbc-include.php
+++ b/includes/wpbc-include.php
@@ -109 +109 @@
+// FIX: use an allowlist; validate_file($_REQUEST) and restrict to a known base dir
 require_once WPBC_PLUGIN_DIR . '/includes/_functions/request.php';                   // Class for sanitizing $_REQUEST parameters and saving or getting it from  DB         // FixIn: 9.3.1.2.
```

### 🔶 SQL_INJECTION — `includes/page-bookings/bookings__actions.php:824` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $after_action_result reaches an unprepared query from REST-PARAM in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `includes/page-bookings/bookings__actions.php:833` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $after_action_result reaches an unprepared query from REST-PARAM in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `core/lib/wpbc-ajax.php:193` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $approved_id_str reaches an unprepared query from UNSLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `core/lib/wpbc-ajax.php:279` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $approved_id_str reaches an unprepared query from UNSLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `core/lib/wpbc-ajax.php:290` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $approved_id_str reaches an unprepared query from UNSLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `js/captcha/captcha.php:320` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in make_tmp_dir (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/page-form-builder/save-load/bfb-activate.php:1246` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=wpbc_pro_versions__late_activation_60, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `core/admin/wpbc-toolbars.php:1456` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/admin/wpbc-toolbars.php
+++ b/core/admin/wpbc-toolbars.php
@@ -1456 +1456 @@
+// FIX: esc_html( $search_form_value )   /* or esc_attr / wp_kses_post depending on context */
 echo $search_form_value; ?>" name="<?php echo esc_attr( $params[ 'search_get_key' ] ); ?>" /><?php
```

### ⚫ XSS — `core/admin/page-settings.php:508` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin/page-settings.php
+++ b/core/admin/page-settings.php
@@ -508 +508 @@
+					// FIX: esc_html( $_GET['scroll_to_section'] )   /* or esc_attr / wp_kses_post depending on context */
 					jQuery('#<?php echo esc_js( sanitize_text_field( wp_unslash( $_GET['scroll_to_section'] ) ) ); ?> a').trigger('click');
```

### ⚫ XSS — `core/admin/page-settings.php:892` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin/page-settings.php
+++ b/core/admin/page-settings.php
@@ -892 +892 @@
+						// FIX: esc_html( $_POST['form_visible_section'] )   /* or esc_attr / wp_kses_post depending on context */
 						echo esc_js( $_POST['form_visible_section'] );
```

### ⚫ SQLI — `core/lib/wpbc-ajax.php:88` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/lib/wpbc-ajax.php
+++ b/core/lib/wpbc-ajax.php
@@ -88 +88 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 		if ( false === $wpdb->query( $wpdb->prepare( "UPDATE {$wpdb->prefix}bookingdates SET approved = %s WHERE booking_id IN ( {$approved_id_str} )", $is_approve_or_pending ) ) ) {
```

### ⚫ XSS — `includes/page-add-booking/add_booking__page.php:434` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/page-add-booking/add_booking__page.php
+++ b/includes/page-add-booking/add_booking__page.php
@@ -434 +434 @@
+					// FIX: esc_html( $allow_past )   /* or esc_attr / wp_kses_post depending on context */
 					aria-label="<?php esc_attr_e( 'Change past-date Booking setting', 'booking' ); ?>"><?php echo esc_html( $allow_past ? $enabled_label : $disabled_label ); ?></a>
```

---

```
======================================
Round Summary

Target:          booking
Version:         11.5
Finding:         sqli via rt-wp-sqli-wpdb
Status:          likely_true_positive_semgrep
Candidates:      18  FalsePositives(x-verified): 5
Root Cause:      if ( false === $wpdb->query( "UPDATE {$wpdb->prefix}booking SET trash = {$is_tra
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
