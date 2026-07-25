# Vulnerability Scan Report — `events-made-easy` v3.1.7

- Generated: 2026-07-25 02:20:01Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `6dd40a60b16005b03e796eca50bcd56b7c36b5e23a023179e208cae864693f09`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 6 |
| 🟢 likely_true_positive_dataflow | 24 |
| 🔵 inconclusive_authgated | 7 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 10 |

## Findings (candidates / confirmed)

### 🟠 LFI — `includes/eme-events.php:5915` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches fopen with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/includes/eme-events.php
+++ b/includes/eme-events.php
@@ -5915 +5915 @@
+    // FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
     $handle    = fopen( $_FILES['eme_csv']['tmp_name'], 'r' );
```

### 🟠 FILE_UPLOAD — `includes/eme-functions.php:3172` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches move_uploaded_file with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/includes/eme-functions.php
+++ b/includes/eme-functions.php
@@ -3172 +3172 @@
+            // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
             if ( ! move_uploaded_file( $temp_name, $targetPath . '/' . $fileNameChanged ) ) {
```

### 🟠 FILE_UPLOAD — `includes/eme-functions.php:3234` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches move_uploaded_file with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/includes/eme-functions.php
+++ b/includes/eme-functions.php
@@ -3234 +3234 @@
+                // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
                 if ( ! move_uploaded_file( $temp_name, $targetPath . '/' . $fileNameChanged ) ) {
```

### 🟠 LFI — `includes/eme-locations.php:231` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches fopen with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/includes/eme-locations.php
+++ b/includes/eme-locations.php
@@ -231 +231 @@
+    // FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
     $handle    = fopen( $_FILES['eme_csv']['tmp_name'], 'r' );
```

### 🟠 LFI — `includes/eme-people.php:832` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches fopen with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/includes/eme-people.php
+++ b/includes/eme-people.php
@@ -832 +832 @@
+    // FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
     $handle    = fopen( $_FILES['eme_csv']['tmp_name'], 'r' );
```

### 🟠 LFI — `includes/eme-rsvp.php:5359` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches fopen with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/includes/eme-rsvp.php
+++ b/includes/eme-rsvp.php
@@ -5359 +5359 @@
+    // FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
     $handle      = fopen( $_FILES['eme_csv']['tmp_name'], 'r' );
```

### 🟢 XSS — `includes/eme-discounts.php:870` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $discount_id)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/eme-discounts.php
+++ b/includes/eme-discounts.php
@@ -870 +870 @@
+// FIX: esc_html( $discount['type'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><?php echo eme_ui_select( $discount['type'], 'type', $discount_types ); //phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- trusted HTML from eme_ui_select() ?>
```

### 🟢 XSS — `includes/eme-discounts.php:889` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $discount_id)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/eme-discounts.php
+++ b/includes/eme-discounts.php
@@ -889 +889 @@
+// FIX: esc_html( $discount['properties'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><?php echo eme_ui_select_binary( $discount['properties']['voucher'], 'properties[voucher]' ); //phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- trusted HTML from eme_ui_select() ?>
```

### 🟢 XSS — `includes/eme-discounts.php:895` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $discount_id)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/eme-discounts.php
+++ b/includes/eme-discounts.php
@@ -895 +895 @@
+// FIX: esc_html( $selected_dgroup_arr )   /* or esc_attr / wp_kses_post depending on context */
 <td><?php echo eme_ui_multiselect_key_value( $selected_dgroup_arr, 'dgroup', $dgroups, 'id', 'name', 5, '', 0, 'eme_snapselect' ); //phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- trusted HTML from eme_ui_multiselect_key_value() ?>
```

### 🟢 XSS — `includes/eme-discounts.php:915` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $discount_id)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/eme-discounts.php
+++ b/includes/eme-discounts.php
@@ -915 +915 @@
+// FIX: esc_html( $discount['properties'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><?php echo eme_ui_select_binary( $discount['properties']['invite_only'], 'properties[invite_only]' ); //phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- trusted HTML from eme_ui_select() ?>
```

### 🟢 XSS — `includes/eme-discounts.php:921` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $discount_id)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/eme-discounts.php
+++ b/includes/eme-discounts.php
@@ -921 +921 @@
+// FIX: esc_html( $discount['properties'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><?php echo eme_ui_select_binary( $discount['properties']['wp_users_only'], 'properties[wp_users_only]' ); //phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- trusted HTML from eme_ui_select() ?>
```

### 🟢 XSS — `includes/eme-discounts.php:927` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $discount_id)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/eme-discounts.php
+++ b/includes/eme-discounts.php
@@ -927 +927 @@
+// FIX: esc_html( $discount['properties'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><?php echo eme_ui_multiselect_key_value( $discount['properties']['group_ids'], 'properties[group_ids]', $groups, 'group_id', 'name', 5, '', 0, 'eme_snapselect' ); //phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- trusted HTML from eme_ui_multiselect_key_value() ?>
```

### 🟢 XSS — `includes/eme-discounts.php:937` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $discount_id)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/eme-discounts.php
+++ b/includes/eme-discounts.php
@@ -937 +937 @@
+// FIX: esc_html( $discount['properties'] )   /* or esc_attr / wp_kses_post depending on context */
 echo eme_ui_multiselect_key_value( $discount['properties']['membership_ids'], 'properties[membership_ids]', $memberships, 'membership_id', 'name', 5, '', 0, 'eme_snapselect', $extra_attributes ); //phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- trusted HTML from eme_ui_multiselect_key_value()
```

### 🟢 XSS — `includes/eme-discounts.php:953` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $discount_id)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/eme-discounts.php
+++ b/includes/eme-discounts.php
@@ -953 +953 @@
+// FIX: esc_html( $discount['strcase'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><?php echo eme_ui_select_binary( $discount['strcase'], 'strcase' ); //phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- trusted HTML from eme_ui_select() ?></td>
```

### 🟢 XSS — `includes/eme-discounts.php:989` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $discount_id)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/eme-discounts.php
+++ b/includes/eme-discounts.php
@@ -989 +989 @@
+// FIX: esc_html( $discount['use_per_seat'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><?php echo eme_ui_select_binary( $discount['use_per_seat'], 'use_per_seat' ); //phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- trusted HTML from eme_ui_select() ?>
```

### 🟢 SQLI — `includes/eme-events.php:5807` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $event_id)]: taint reaches wpdb->get_row

**Suggested fix (diff):**

```diff
--- a/includes/eme-events.php
+++ b/includes/eme-events.php
@@ -5807 +5807 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $event )   /* never interpolate raw */
 $event = $wpdb->get_row( $prepared_sql, ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
```

### 🟢 SQLI — `includes/eme-events.php:5873` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $event_ids)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/includes/eme-events.php
+++ b/includes/eme-events.php
@@ -5873 +5873 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $events )   /* never interpolate raw */
 $events = $wpdb->get_results( $prepared_sql, ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
```

### 🟢 PATH_TRAVERSAL — `includes/eme-fs.php:164` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $event/$person)]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/includes/eme-fs.php
+++ b/includes/eme-fs.php
@@ -164 +164 @@
+// FIX: sanitize_file_name( basename( $target_file ) ) + base-dir containment check
 file_put_contents( $target_file, $dompdf->output() );
```

### 🟢 SQLI — `includes/eme-locations.php:1234` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $location_id)]: taint reaches wpdb->get_row

**Suggested fix (diff):**

```diff
--- a/includes/eme-locations.php
+++ b/includes/eme-locations.php
@@ -1234 +1234 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $location )   /* never interpolate raw */
 $location = $wpdb->get_row( $prepared_sql, ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
```

### 🟢 SQLI — `includes/eme-members.php:489` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $id)]: taint reaches wpdb->get_row

**Suggested fix (diff):**

```diff
--- a/includes/eme-members.php
+++ b/includes/eme-members.php
@@ -489 +489 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $membership )   /* never interpolate raw */
 $membership = $wpdb->get_row( $prepared_sql, ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
```

### 🟢 PATH_TRAVERSAL — `includes/eme-members.php:3962` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `copy`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $member/$membership)]: taint reaches copy

**Suggested fix (diff):**

```diff
--- a/includes/eme-members.php
+++ b/includes/eme-members.php
@@ -3962 +3962 @@
+// FIX: sanitize_file_name( basename( $start_date_obj ) ) + base-dir containment check
 $start_date_obj = $eme_date_obj_now->copy();
```

### 🟢 PATH_TRAVERSAL — `includes/eme-members.php:4182` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `copy`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $duration/$end_date/$grace_period/$start_date)]: taint reaches copy

**Suggested fix (diff):**

```diff
--- a/includes/eme-members.php
+++ b/includes/eme-members.php
@@ -4182 +4182 @@
+// FIX: sanitize_file_name( basename( $grace_date_obj ) ) + base-dir containment check
 $grace_date_obj = $end_date_obj->copy()->addDays( $grace_period );
```

### 🟢 PATH_TRAVERSAL — `includes/eme-members.php:7373` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $member/$membership/$template_id)]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/includes/eme-members.php
+++ b/includes/eme-members.php
@@ -7373 +7373 @@
+// FIX: sanitize_file_name( basename( $target_file ) ) + base-dir containment check
 file_put_contents( $target_file, $dompdf->output() );
```

### 🟢 SQLI — `includes/eme-members.php:7490` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $membership_id)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/includes/eme-members.php
+++ b/includes/eme-members.php
@@ -7490 +7490 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $cf )   /* never interpolate raw */
 $cf  = $wpdb->get_results( $prepared_sql, ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
```

### 🟢 SQLI — `includes/eme-payments.php:3618` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $payment_id)]: taint reaches wpdb->get_row

**Suggested fix (diff):**

```diff
--- a/includes/eme-payments.php
+++ b/includes/eme-payments.php
@@ -3618 +3618 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $payment )   /* never interpolate raw */
 $payment = $wpdb->get_row( $prepared_sql, ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
```

### 🟢 SQLI — `includes/eme-people.php:5063` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $person_id)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/includes/eme-people.php
+++ b/includes/eme-people.php
@@ -5063 +5063 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $answers )   /* never interpolate raw */
 $answers = $wpdb->get_results( $prepared_sql, ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
```

### 🟢 SQLI — `includes/eme-rsvp.php:3174` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $event_id)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/includes/eme-rsvp.php
+++ b/includes/eme-rsvp.php
@@ -3174 +3174 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $bookings )   /* never interpolate raw */
 $bookings = $wpdb->get_results( $prepared_sql, ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
```

### 🟢 XSS — `includes/eme-templates.php:277` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $template)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/eme-templates.php
+++ b/includes/eme-templates.php
@@ -277 +277 @@
+// FIX: esc_html( $template['type'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><?php echo eme_ui_select( $template['type'], 'type', $template_types ); //phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- trusted HTML from eme_ui_select() ?>
```

### 🟢 XSS — `includes/eme-templates.php:289` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $template)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/eme-templates.php
+++ b/includes/eme-templates.php
@@ -289 +289 @@
+// FIX: esc_html( $template['properties'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><?php echo eme_ui_select( $template['properties']['pdf_size'], 'properties[pdf_size]', $size_array ); //phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- trusted HTML from eme_ui_select() ?><br>
```

### 🟢 XSS — `includes/eme-templates.php:294` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $template)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/eme-templates.php
+++ b/includes/eme-templates.php
@@ -294 +294 @@
+// FIX: esc_html( $template['properties'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><?php echo eme_ui_select( $template['properties']['pdf_orientation'], 'properties[pdf_orientation]', $orientation_array ); //phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- trusted HTML from eme_ui_select() ?></td>
```

### 🔵 LFI — `includes/eme-countries.php:48` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches fopen, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/eme-countries.php
+++ b/includes/eme-countries.php
@@ -48 +48 @@
+					// FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
 					$handle = fopen( $_FILES['eme_csv']['tmp_name'], 'r' );
```

### 🔵 LFI — `includes/eme-countries.php:110` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches fopen, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/eme-countries.php
+++ b/includes/eme-countries.php
@@ -110 +110 @@
+					// FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
 					$handle = fopen( $_FILES['eme_csv']['tmp_name'], 'r' );
```

### 🔵 LFI — `includes/eme-discounts.php:90` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches fopen, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/eme-discounts.php
+++ b/includes/eme-discounts.php
@@ -90 +90 @@
+						// FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
 						$handle = fopen( $_FILES['eme_csv']['tmp_name'], 'r' );
```

### 🔵 LFI — `includes/eme-discounts.php:187` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches fopen, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/eme-discounts.php
+++ b/includes/eme-discounts.php
@@ -187 +187 @@
+						// FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
 						$handle = fopen( $_FILES['eme_csv']['tmp_name'], 'r' );
```

### 🔵 XSS — `includes/eme-mailer.php:2917` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/eme-mailer.php
+++ b/includes/eme-mailer.php
@@ -2917 +2917 @@
+        // FIX: esc_html( $event_ids )   /* or esc_attr / wp_kses_post depending on context */
         <td><?php echo eme_ui_multiselect( $event_ids, 'event_ids', $myevents, 5, '', 1, 'eme_snapselect_events_class', $aria_label ); //phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- trusted HTML from eme_ui_multiselect() ?>
```

### 🔵 LFI — `includes/eme-members.php:6072` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** 2 engines agree input reaches fopen, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/eme-members.php
+++ b/includes/eme-members.php
@@ -6072 +6072 @@
+    // FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
     $handle    = fopen( $_FILES['eme_csv']['tmp_name'], 'r' );
```

### 🔵 LFI — `includes/eme-members.php:6276` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** 2 engines agree input reaches fopen, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/eme-members.php
+++ b/includes/eme-members.php
@@ -6276 +6276 @@
+    // FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
     $handle    = fopen( $_FILES['eme_csv']['tmp_name'], 'r' );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/eme-actions.php:587` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:eme_dismiss_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax eme_handle_dismiss_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `includes/eme-payments.php:1727` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/eme-payments.php
+++ b/includes/eme-payments.php
@@ -1727 +1727 @@
+    // FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
     $payload = file_get_contents('php://input');
```

### ⚫ LFI — `includes/eme-payments.php:2133` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/eme-payments.php
+++ b/includes/eme-payments.php
@@ -2133 +2133 @@
+    // FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
     $payload    = @file_get_contents( 'php://input' );
```

### ⚫ LFI — `includes/eme-payments.php:3184` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/eme-payments.php
+++ b/includes/eme-payments.php
@@ -3184 +3184 @@
+	// FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
 	$payload = @file_get_contents( 'php://input' );
```

### ⚫ LFI — `payment_gateways/fondy/lib/Result/Result.php:64` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/payment_gateways/fondy/lib/Result/Result.php
+++ b/payment_gateways/fondy/lib/Result/Result.php
@@ -64 +64 @@
+            // FIX: use an allowlist; validate_file($result) and restrict to a known base dir
             $result = file_get_contents('php://input');
```

### ⚫ LFI — `payment_gateways/fondy/examples/result.php:17` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/payment_gateways/fondy/examples/result.php
+++ b/payment_gateways/fondy/examples/result.php
@@ -17 +17 @@
+    // FIX: use an allowlist; validate_file($callbackData) and restrict to a known base dir
     $callbackData = json_decode(file_get_contents('php://input'), TRUE); //if request in json
```

### ⚫ XSS — `includes/eme-rsvp.php:5603` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/eme-rsvp.php
+++ b/includes/eme-rsvp.php
@@ -5603 +5603 @@
+    // FIX: esc_html( $_GET['paymentid'] )   /* or esc_attr / wp_kses_post depending on context */
     <input type="search" name="search_paymentid" id="search_paymentid" placeholder="<?php esc_attr_e( 'Filter on payment id', 'events-made-easy' ); ?>" <?php if (isset($_GET['paymentid'])) echo esc_attr(intval($_GET['paymentid'])); else echo ''; ?> class='eme_searchfilter' size=15>
```

### ⚫ XSS — `includes/eme-tasks.php:585` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/eme-tasks.php
+++ b/includes/eme-tasks.php
@@ -585 +585 @@
+        // FIX: esc_html( $_GET['event_id'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="search_eventid" id="search_eventid" value="<?php echo intval($_GET['event_id']); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- intval() always returns safe integer ?>">
```

### ⚫ XSS — `includes/eme-tasks.php:587` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/eme-tasks.php
+++ b/includes/eme-tasks.php
@@ -587 +587 @@
+            // FIX: esc_html( $_GET['status'] )   /* or esc_attr / wp_kses_post depending on context */
             <input type="hidden" name="search_signup_status" id="search_signup_status" value="<?php echo intval($_GET['status']); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- intval() always returns safe integer ?>">
```

### ⚫ XSS — `includes/eme-tasks.php:616` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/eme-tasks.php
+++ b/includes/eme-tasks.php
@@ -616 +616 @@
+            // FIX: esc_html( $_GET['status'] )   /* or esc_attr / wp_kses_post depending on context */
             echo eme_ui_select( intval($_GET['status']), 'search_signup_status', $eme_signup_status_array ); //phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- trusted HTML from eme_ui_select()
```

### ⚫ XSS — `payment_gateways/fondy/examples/result.php:44` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/payment_gateways/fondy/examples/result.php
+++ b/payment_gateways/fondy/examples/result.php
@@ -44 +44 @@
+                // FIX: esc_html( $callbackData )   /* or esc_attr / wp_kses_post depending on context */
                 colspan="2"><?php printf("<pre>%s</pre>", json_encode($callbackData, JSON_PRETTY_PRINT)) ?></th>
```

---

```
======================================
Round Summary

Target:          events-made-easy
Version:         3.1.7
Finding:         lfi via fopen
Status:          likely_true_positive
Candidates:      38  FalsePositives(x-verified): 10
Root Cause:      $handle    = fopen( $_FILES['eme_csv']['tmp_name'], 'r' );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
