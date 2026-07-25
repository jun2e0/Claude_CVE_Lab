# Vulnerability Scan Report — `booking` v11.4.3

- Generated: 2026-07-25 15:18:50Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a9c10bebf413beb01556fd38242a4577db338044bd604209fab735ea7e03da2f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 3 |
| 🟢 likely_true_positive_dataflow | 3 |
| 🔵 inconclusive_authgated | 1 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 4 |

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

### 🟢 SQLI — `includes/page-bookings/bookings__actions.php:1414` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $exist_dates_results)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/includes/page-bookings/bookings__actions.php
+++ b/includes/page-bookings/bookings__actions.php
@@ -1414 +1414 @@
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

### ⚪ LFI — `includes/wpbc-include.php:93` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/wpbc-include.php
+++ b/includes/wpbc-include.php
@@ -93 +93 @@
+// FIX: use an allowlist; validate_file($_REQUEST) and restrict to a known base dir
 require_once WPBC_PLUGIN_DIR . '/includes/_functions/request.php';                   // Class for sanitizing $_REQUEST parameters and saving or getting it from  DB         // FixIn: 9.3.1.2.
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

### ⚫ XSS — `core/admin/page-settings.php:487` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin/page-settings.php
+++ b/core/admin/page-settings.php
@@ -487 +487 @@
+					// FIX: esc_html( $_GET['scroll_to_section'] )   /* or esc_attr / wp_kses_post depending on context */
 					jQuery('#<?php echo esc_js( sanitize_text_field( wp_unslash( $_GET['scroll_to_section'] ) ) ); ?> a').trigger('click');
```

### ⚫ XSS — `core/admin/page-settings.php:886` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin/page-settings.php
+++ b/core/admin/page-settings.php
@@ -886 +886 @@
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

---

```
======================================
Round Summary

Target:          booking
Version:         11.4.3
Finding:         sqli via rt-wp-sqli-wpdb
Status:          likely_true_positive_semgrep
Candidates:      8  FalsePositives(x-verified): 4
Root Cause:      if ( false === $wpdb->query( "UPDATE {$wpdb->prefix}booking SET trash = {$is_tra
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
