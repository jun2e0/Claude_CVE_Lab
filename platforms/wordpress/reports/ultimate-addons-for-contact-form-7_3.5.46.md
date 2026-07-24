# Vulnerability Scan Report — `ultimate-addons-for-contact-form-7` v3.5.46

- Generated: 2026-07-24 11:05:29Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `bd5d0b8ca70ac9a2ca274eafd6c0f15c216da9a721c3b3a2dd4307050b75a0c9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 8 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🔵 FILE_UPLOAD — `admin/tf-options/classes/UACF7_Settings.php:1127` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches move_uploaded_file, but the code path is guarded (auth, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/tf-options/classes/UACF7_Settings.php
+++ b/admin/tf-options/classes/UACF7_Settings.php
@@ -1127 +1127 @@
+												// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 												move_uploaded_file( $tmp_name, $tf_itinerary_fonts . '/' . $sanitized_name );
```

### ⚪ XSS — `addons/multistep/multistep.php:910` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/addons/multistep/multistep.php
+++ b/addons/multistep/multistep.php
@@ -910 +910 @@
+				// FIX: esc_html( $progressbar )   /* or esc_attr / wp_kses_post depending on context */
 				echo apply_filters( 'uacf7_progressbar_html', $progressbar, $form, $cfform->id(), $all_steps );
```

### ⚪ XSS — `addons/multistep/multistep.php:914` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/addons/multistep/multistep.php
+++ b/addons/multistep/multistep.php
@@ -914 +914 @@
+					// FIX: esc_html( $form )   /* or esc_attr / wp_kses_post depending on context */
 					<?php echo $form; ?>
```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/class-promo-notice.php:63` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tf_black_friday_notice_dismiss_callback`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax tf_black_friday_notice_dismiss_callback() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/class-promo-notice.php:84` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:uacf7_promo_side_notice_cf7_dismiss_callback`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax uacf7_promo_side_notice_cf7_dismiss_callback() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/class-promo-notice.php:98` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:uacf7_dashboard_widget_dismiss`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ajax_dashboard_widget_dismiss() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/functions.php:516` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:uacf7_review_notice_callback`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax uacf7_review_notice_callback() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/functions.php:1346` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:uacf7_dismiss_booking_pro_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax uacf7_dismiss_booking_pro_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/functions.php:1901` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:uacf7_set_modal_shown`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Authenticated ajax uacf7_set_modal_shown() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `addons/database/database.php:43` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:uacf7dp_deleted_table_datas`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax uacf7dp_deleted_table_datas() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `addons/database/database.php:44` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:uacf7dp_bulk_deleted_table_datas`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax uacf7_ajax_bulk_delete() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `addons/database/database.php:446` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/addons/database/database.php
+++ b/addons/database/database.php
@@ -446 +446 @@
+							// FIX: esc_html( $form )   /* or esc_attr / wp_kses_post depending on context */
 							echo '<option value="' . esc_attr( $form->ID ) . '" ' . selected( isset( $_POST['form-id'] ) && $_POST['form-id'] == $form->ID, true ) . '>';
```

### ⚫ SQLI — `addons/pdf-generator/pdf-generator.php:360` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/addons/pdf-generator/pdf-generator.php
+++ b/addons/pdf-generator/pdf-generator.php
@@ -360 +360 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $data )   /* never interpolate raw */
 		$data = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM " . $wpdb->prefix . "uacf7_form WHERE id = %s AND form_id = %s", $data_id, $form_id ) );
```

---

```
======================================
Round Summary

Target:          ultimate-addons-for-contact-form-7
Version:         3.5.46
Finding:         file_upload via move_uploaded_file
Status:          inconclusive_authgated
Candidates:      11  FalsePositives(x-verified): 2
Root Cause:      move_uploaded_file( $tmp_name, $tf_itinerary_fonts . '/' . $sanitized_name );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
