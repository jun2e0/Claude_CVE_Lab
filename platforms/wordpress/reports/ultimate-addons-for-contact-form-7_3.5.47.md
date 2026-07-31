# Vulnerability Scan Report — `ultimate-addons-for-contact-form-7` v3.5.47

- Generated: 2026-07-31 01:01:17Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f98e37f49e5d8c31666cb53a24426a468106d49629aad580366f24af0827d308`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 5 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 10 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 1 |

> Knowledge base has 13 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 XSS — `addons/database/database.php:446` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/addons/database/database.php
+++ b/addons/database/database.php
@@ -446 +446 @@
+							// FIX: esc_html( $form )   /* or esc_attr / wp_kses_post depending on context */
 							echo '<option value="' . esc_attr( $form->ID ) . '" ' . selected( isset( $_POST['form-id'] ) && $_POST['form-id'] == $form->ID, true ) . '>';
```

### 🟡 XSS — `addons/database/database.php:601` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/addons/database/database.php
+++ b/addons/database/database.php
@@ -601 +601 @@
+// FIX: esc_html( $html )   /* or esc_attr / wp_kses_post depending on context */
 echo $html;
```

### 🟡 XSS — `addons/pdf-generator/pdf-generator.php:547` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/addons/pdf-generator/pdf-generator.php
+++ b/addons/pdf-generator/pdf-generator.php
@@ -547 +547 @@
+// FIX: esc_html( $uacf7_DB )   /* or esc_attr / wp_kses_post depending on context */
 echo $uacf7_DB->decrypt_and_display( $dir . $value, $encryptionKey );
```

### 🟡 XSS — `addons/pre-populate-field/pre-populate-field.php:160` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/addons/pre-populate-field/pre-populate-field.php
+++ b/addons/pre-populate-field/pre-populate-field.php
@@ -160 +160 @@
+// FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_send_json($data);
```

### 🟡 XSS — `addons/submission-id/ultimate-submission-id.php:214` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/addons/submission-id/ultimate-submission-id.php
+++ b/addons/submission-id/ultimate-submission-id.php
@@ -214 +214 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_send_json( [
```

### 🟡 XSS — `inc/class-setup-wizard.php:174` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/class-setup-wizard.php
+++ b/inc/class-setup-wizard.php
@@ -174 +174 @@
+// FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_send_json( $data );
```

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

### 🟣 BROKEN_ACCESS_CONTROL — `addons/pre-populate-field/pre-populate-field.php:17` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:uacf7_ajax_pre_populate_redirect`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler uacf7_ajax_pre_populate_redirect() reads/renders post content or meta (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['uacf7-pre-populate'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `addons/submission-id/ultimate-submission-id.php:19` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:uacf7_update_submission_id`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler uacf7_update_submission_id() reads/renders post content or meta (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['uacf7-submission-id-nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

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
Version:         3.5.47
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      19  FalsePositives(x-verified): 1
Root Cause:      echo '<option value="' . esc_attr( $form->ID ) . '" ' . selected( isset( $_POST[
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
