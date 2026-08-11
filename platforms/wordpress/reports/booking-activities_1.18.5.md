# Vulnerability Scan Report — `booking-activities` v1.18.5

- Generated: 2026-08-11 04:07:39Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3339d0992faf39d10cef25dc95e85d2531abec2ebf983222cd5dea8606c2d27f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟡 likely_true_positive_semgrep | 3 |
| 🔶 axis_review | 8 |
| 🟣 authz_review | 3 |
| 🟢 likely_true_positive_dataflow | 9 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 3 |
| ⚪ needs_review | 3 |
| ⚫ likely_false_positive | 8 |

## Findings (candidates / confirmed)

### 🟠 XSS — `controller/controller-bookings.php:1663` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/controller/controller-bookings.php
+++ b/controller/controller-bookings.php
@@ -1663 +1663 @@
+// FIX: esc_html( $filters )   /* or esc_attr / wp_kses_post depending on context */
 echo bookacti_convert_bookings_to_ical( $filters, $ical_args );
```

### 🟠 XSS — `view/view-settings.php:50` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/view/view-settings.php
+++ b/view/view-settings.php
@@ -50 +50 @@
+	// FIX: esc_html( $action )   /* or esc_attr / wp_kses_post depending on context */
 	<form method='post' action='<?php echo $action; ?>' id='bookacti-settings' class='bookacti-settings-tab-<?php echo $active_tab . ' ' . $save_with_ajax; ?>' >
```

### 🟡 XSS — `controller/controller-bookings.php:1585` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controller/controller-bookings.php
+++ b/controller/controller-bookings.php
@@ -1585 +1585 @@
+// FIX: esc_html( $filters )   /* or esc_attr / wp_kses_post depending on context */
 echo bookacti_convert_bookings_to_csv( $filters, $csv_args );
```

### 🟡 XSS — `controller/controller-bookings.php:1597` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controller/controller-bookings.php
+++ b/controller/controller-bookings.php
@@ -1597 +1597 @@
+// FIX: esc_html( $filters )   /* or esc_attr / wp_kses_post depending on context */
 echo bookacti_convert_bookings_to_ical( $filters, $ical_args );
```

### 🟡 XSS — `view/view-bookings.php:339` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/view/view-bookings.php
+++ b/view/view-bookings.php
@@ -339 +339 @@
+// FIX: esc_html( $atts )   /* or esc_attr / wp_kses_post depending on context */
 echo bookacti_get_booking_system( $atts );
```

### 🟢 XSS — `controller/controller-bookings.php:1722` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/controller/controller-bookings.php
+++ b/controller/controller-bookings.php
@@ -1722 +1722 @@
+// FIX: esc_html( $filters )   /* or esc_attr / wp_kses_post depending on context */
 echo bookacti_convert_bookings_to_ical( $filters, $ical_args );
```

### 🟢 XSS — `functions/functions-bookings.php:3464` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $columns)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/functions/functions-bookings.php
+++ b/functions/functions-bookings.php
@@ -3464 +3464 @@
+// FIX: esc_html( $booking_items )   /* or esc_attr / wp_kses_post depending on context */
 echo bookacti_get_user_booking_list_rows( $booking_items, $columns );
```

### 🟢 DESERIALIZE — `functions/functions-forms.php:1096` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $raw_field_data)]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/functions/functions-forms.php
+++ b/functions/functions-forms.php
@@ -1096 +1096 @@
+// FIX: json_decode($raw_login_field_data) OR unserialize($raw_login_field_data, ['allowed_classes' => false])
 $raw_login_field_data = isset( $raw_field_data[ $key ] ) ? maybe_unserialize( $raw_field_data[ $key ] ) : array();
```

### 🟢 RCE — `functions/functions-global.php:872` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $locale)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/functions/functions-global.php
+++ b/functions/functions-global.php
@@ -872 +872 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $switched_locale ) + allowlist
 $switched_locale = call_user_func( $callback, $locale );
```

### 🟢 SQLI — `model/model-booking-system.php:859` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $raw_args)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/model/model-booking-system.php
+++ b/model/model-booking-system.php
@@ -859 +859 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $categories )   /* never interpolate raw */
 $categories = $wpdb->get_results( $query, ARRAY_A );
```

### 🟢 SQLI — `model/model-bookings.php:542` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $filters)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/model/model-bookings.php
+++ b/model/model-bookings.php
@@ -542 +542 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $bookings )   /* never interpolate raw */
 $bookings = $wpdb->get_results( $query, OBJECT );
```

### 🟢 SQLI — `model/model-bookings.php:1591` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $events)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/model/model-bookings.php
+++ b/model/model-bookings.php
@@ -1591 +1591 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $events_booking_data )   /* never interpolate raw */
 $events_booking_data = $wpdb->get_results( $query );
```

### 🟢 SQLI — `model/model-bookings.php:2791` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $filters)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/model/model-bookings.php
+++ b/model/model-bookings.php
@@ -2791 +2791 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $booking_groups )   /* never interpolate raw */
 $booking_groups = $wpdb->get_results( $query, OBJECT );
```

### 🟢 SQLI — `model/model-templates.php:1232` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $template_ids)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/model/model-templates.php
+++ b/model/model-templates.php
@@ -1232 +1232 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $activities )   /* never interpolate raw */
 $activities = $wpdb->get_results( $query, ARRAY_A );
```

### 🔵 LFI — `controller/controller-settings.php:763` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches include/require, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/controller/controller-settings.php
+++ b/controller/controller-settings.php
@@ -763 +763 @@
+		// FIX: use an allowlist; validate_file($id__in) and restrict to a known base dir
 		'include' => $id__in, 'exclude' => $id__not_in,
```

### ⚪ XSS — `view/view-bookings.php:256` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/view/view-bookings.php
+++ b/view/view-bookings.php
@@ -256 +256 @@
+						// FIX: esc_html( $picked_events )   /* or esc_attr / wp_kses_post depending on context */
 						<span id='bookacti-pick-event-filter-instruction' <?php if( $picked_events || ! $user_calendar_settings[ 'show' ] ) { echo 'style="display:none;"'; } ?>>
```

### ⚪ XSS — `view/view-bookings.php:262` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/view/view-bookings.php
+++ b/view/view-bookings.php
@@ -262 +262 @@
+						// FIX: esc_html( $picked_events )   /* or esc_attr / wp_kses_post depending on context */
 						<span id='bookacti-picked-events-actions-container' <?php if( ! $picked_events ) { echo 'style="display:none;"'; } ?>>
```

### ⚪ XSS — `view/view-bookings.php:268` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/view/view-bookings.php
+++ b/view/view-bookings.php
@@ -268 +268 @@
+				// FIX: esc_html( $picked_events )   /* or esc_attr / wp_kses_post depending on context */
 				<div id='bookacti-booking-system-filter-container' <?php if( ! $picked_events && ! $user_calendar_settings[ 'show' ] ) { echo 'style="display:none;"'; } ?>>
```

### 🟣 BROKEN_ACCESS_CONTROL — `controller/controller-booking-system.php:99` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:bookactiGetBookingSystemDataByInterval`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler bookacti_controller_get_booking_system_data_by_interval() writes option/meta/user/post (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `controller/controller-booking-system.php:137` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:bookactiReloadBookingSystem`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler bookacti_controller_reload_booking_system() writes option/meta/user/post (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `controller/controller-forms.php:724` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:bookactiForgottenPassword`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler bookacti_controller_forgotten_password() dispatches request data to a runtime-resolved callable/shortcode (effect is bounded by what else the site registers, not by this body) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `view/view-templates.php:90` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=bookacti_default_template)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `view/view-templates.php:112` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=bookacti_default_template)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `view/view-bookings.php:256` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `view/view-bookings.php:262` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `view/view-bookings.php:268` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `view/view-settings.php:50` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `functions/functions-global.php:223` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `secret compared with != not hash_equals`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: secret compared with != not hash_equals (HIGH) from REST-PARAM in bookacti_decrypt - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `controller/controller-forms.php:732` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `privilege / auth / code`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:CRITICAL+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler bookacti_controller_validate_login_form is [NO-GUARD | CRITICAL+SENSITIVE] with guard=wp_ajax_bookactiSubmitLoginForm,wp_ajax_nopriv_bookactiSubmitLoginForm and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `view/view-notification-editor.php:45` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/view/view-notification-editor.php
+++ b/view/view-notification-editor.php
@@ -45 +45 @@
+// FIX: esc_html( $is_new )   /* or esc_attr / wp_kses_post depending on context */
 <h1><?php echo $is_new ? esc_html__( 'Add new notification', 'booking-activities' ) : /* translators: %1$s is the database ID, %2$s is the notification user-friendly identifier. */ sprintf( esc_html__( 'Edit notification #%1$s - %2$s', 'booking-activities' ), $notification_db_id, '<code>' . $notification_id . '</code>' ); ?></h1>
```

### ⚫ SQLI — `model/model-bookings.php:1526` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $raw_args)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/model/model-bookings.php
+++ b/model/model-bookings.php
@@ -1526 +1526 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $events_booking_data )   /* never interpolate raw */
 $events_booking_data = $wpdb->get_results( $query );
```

### ⚫ XSS — `controller/controller-notifications.php:292` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/controller/controller-notifications.php
+++ b/controller/controller-notifications.php
@@ -292 +292 @@
+				// FIX: esc_html( $is_new )   /* or esc_attr / wp_kses_post depending on context */
 				<input id='bookacti-save-notification-button' name='save' type='submit' class='button button-primary button-large' id='publish' value='<?php echo $is_new || $notification_edit[ 'status' ] === 'trash' ? esc_attr__( 'Publish' ) : esc_attr__( 'Update' ); ?>'/>
```

### ⚫ XSS — `view/view-bookings.php:63` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/view/view-bookings.php
+++ b/view/view-bookings.php
@@ -63 +63 @@
+				// FIX: esc_html( $_REQUEST[ 'created_from' ] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type='hidden' name='created_from' value='<?php echo ! empty( $_REQUEST[ 'created_from' ] ) ? esc_attr( bookacti_sanitize_datetime( $_REQUEST[ 'created_from' ] ) ) : ''; ?>'/>
```

### ⚫ XSS — `view/view-bookings.php:64` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/view/view-bookings.php
+++ b/view/view-bookings.php
@@ -64 +64 @@
+				// FIX: esc_html( $_REQUEST[ 'created_to' ] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type='hidden' name='created_to' value='<?php echo ! empty( $_REQUEST[ 'created_to' ] ) ? esc_attr( bookacti_sanitize_datetime( $_REQUEST[ 'created_to' ] ) ) : ''; ?>'/>
```

### ⚫ XSS — `view/view-bookings.php:65` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/view/view-bookings.php
+++ b/view/view-bookings.php
@@ -65 +65 @@
+				// FIX: esc_html( $_REQUEST[ 'end_from' ] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type='hidden' name='end_from' value='<?php echo ! empty( $_REQUEST[ 'end_from' ] ) ? esc_attr( bookacti_sanitize_datetime( $_REQUEST[ 'end_from' ] ) ) : ''; ?>'/>
```

### ⚫ XSS — `view/view-bookings.php:66` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/view/view-bookings.php
+++ b/view/view-bookings.php
@@ -66 +66 @@
+				// FIX: esc_html( $_REQUEST[ 'end_to' ] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type='hidden' name='end_to' value='<?php echo ! empty( $_REQUEST[ 'end_to' ] ) ? esc_attr( bookacti_sanitize_datetime( $_REQUEST[ 'end_to' ] ) ) : ''; ?>'/>
```

### ⚫ XSS — `view/view-bookings.php:259` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/view/view-bookings.php
+++ b/view/view-bookings.php
@@ -259 +259 @@
+						// FIX: esc_html( $picked_events )   /* or esc_attr / wp_kses_post depending on context */
 						<a class='button' id='bookacti-unpick-events-filter' title='<?php esc_attr_e( 'Unpick events', 'booking-activities' ); ?>' <?php if( ! $picked_events ) { echo 'style="display:none;"'; } ?>>
```

---

```
======================================
Round Summary

Target:          booking-activities
Version:         1.18.5
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      29  FalsePositives(x-verified): 8
Root Cause:      echo bookacti_convert_bookings_to_ical( $filters, $ical_args );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
