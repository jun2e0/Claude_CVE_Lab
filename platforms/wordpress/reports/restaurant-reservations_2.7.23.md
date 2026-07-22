# Vulnerability Scan Report — `restaurant-reservations` v2.7.23

- Generated: 2026-07-22 10:15:32Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `744b0cc0bb7dcb7b07d2309a201ac448dec9338bac811a8c404419ac5834d7eb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 5 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 4 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 8 |

## Findings (candidates / confirmed)

### 🟠 FILE_UPLOAD — `includes/Import.class.php:242` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches move_uploaded_file with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/includes/Import.class.php
+++ b/includes/Import.class.php
@@ -242 +242 @@
+                        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
                         if (!move_uploaded_file($_FILES['fdm_menu_items_spreadsheet']['tmp_name'], $target_path)) {
```

### 🟠 XSS — `includes/InstallationWalkthrough.class.php:214` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/InstallationWalkthrough.class.php
+++ b/includes/InstallationWalkthrough.class.php
@@ -214 +214 @@
+				// FIX: esc_html( $_GET['exclude'] )   /* or esc_attr / wp_kses_post depending on context */
 				<h2><?php echo (isset($_GET['exclude']) ? '1.' : '2.') . __(' Create Booking Schedule', 'restaurant-reservations'); ?></h2>
```

### 🟠 XSS — `includes/InstallationWalkthrough.class.php:234` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/InstallationWalkthrough.class.php
+++ b/includes/InstallationWalkthrough.class.php
@@ -234 +234 @@
+				// FIX: esc_html( $_GET['exclude'] )   /* or esc_attr / wp_kses_post depending on context */
 				<h2><?php echo (isset($_GET['exclude']) ? '2.' : '3.') . __(' Set Key Options', 'restaurant-reservations'); ?></h2>
```

### 🟠 XSS — `includes/WP_List_Table.BookingsTable.class.php:1160` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/WP_List_Table.BookingsTable.class.php
+++ b/includes/WP_List_Table.BookingsTable.class.php
@@ -1160 +1160 @@
+// FIX: esc_html( $notifications )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo join( ' ', $notifications ); ?>
```

### 🟠 XSS — `lib/simple-admin-pages/classes/AdminPage.class.php:320` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/lib/simple-admin-pages/classes/AdminPage.class.php
+++ b/lib/simple-admin-pages/classes/AdminPage.class.php
@@ -320 +320 @@
+				// FIX: esc_html( $_GET['setting_type'] )   /* or esc_attr / wp_kses_post depending on context */
 				<div class='sap-settings-type-toggle-div <?php echo ( ! isset( $_GET['setting_type'] ) ? 'sap-hidden' : '' ); ?>'>
```

### 🟡 LFI — `includes/Booking.class.php:782` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Booking.class.php
+++ b/includes/Booking.class.php
@@ -782 +782 @@
+// FIX: use an allowlist; validate_file($json_response) and restrict to a known base dir
 $json_response = file_get_contents( $url );
```

### 🟢 SSRF — `includes/AdminPageSettingLicenseKey.class.php:347` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/AdminPageSettingLicenseKey.class.php
+++ b/includes/AdminPageSettingLicenseKey.class.php
@@ -347 +347 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( add_query_arg( $params, $this->store_url ), array( 'timeout' => 15, 'sslverify' => false ) );
```

### ⚪ XSS — `includes/Editor.class.php:387` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/Editor.class.php
+++ b/includes/Editor.class.php
@@ -387 +387 @@
+									// FIX: esc_html( $type['title'] )   /* or esc_attr / wp_kses_post depending on context */
 									<?php echo $type['title']; ?>
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Ajax.class.php:69` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:rtb_cancel_reservations`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler cancel_reservation() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['rtb-booking-form'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Ajax.class.php:68` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:rtb_cancel_reservations`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax cancel_reservation() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Dashboard.class.php:20` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:rtb_hide_upgrade_box`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax hide_upgrade_box() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Dashboard.class.php:21` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:rtb_display_upgrade_box`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax display_upgrade_box() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `includes/PaymentGatewayPayPal.class.php:117` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/PaymentGatewayPayPal.class.php
+++ b/includes/PaymentGatewayPayPal.class.php
@@ -117 +117 @@
+    // FIX: use an allowlist; validate_file($raw_post_data) and restrict to a known base dir
     $raw_post_data = file_get_contents('php://input');
```

### ⚫ XSS — `includes/Editor.class.php:267` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Editor.class.php
+++ b/includes/Editor.class.php
@@ -267 +267 @@
+			// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 			<li class="<?php echo $type; echo !empty( $field['disabled'] ) ? ' disabled' : ''; ?>" data-slug="<?php echo esc_attr( $slug ); ?>"<?php echo empty( $field['ID'] ) ? '' : ' data-id="' . (int) $field['ID']  . '"'; ?>>
```

### ⚫ XSS — `includes/ExportHandler.class.php:275` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/ExportHandler.class.php
+++ b/includes/ExportHandler.class.php
@@ -275 +275 @@
+										// FIX: esc_html( $_GET['start_date'] )   /* or esc_attr / wp_kses_post depending on context */
 										<input type="text" name="start_date" id="ebfrtb-start-date" value="<?php echo ! empty( $_GET['start_date'] ) ? esc_attr( $_GET['start_date'] ) : ''; ?>">
```

### ⚫ XSS — `includes/ExportHandler.class.php:281` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/ExportHandler.class.php
+++ b/includes/ExportHandler.class.php
@@ -281 +281 @@
+										// FIX: esc_html( $_GET['end_date'] )   /* or esc_attr / wp_kses_post depending on context */
 										<input type="text" name="end_date" id="ebfrtb-end-date" value="<?php echo ! empty( $_GET['end_date'] ) ? esc_attr( $_GET['end_date'] ) : ''; ?>">
```

### ⚫ XSS — `includes/WP_List_Table.BookingsTable.class.php:497` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/WP_List_Table.BookingsTable.class.php
+++ b/includes/WP_List_Table.BookingsTable.class.php
@@ -497 +497 @@
+					// FIX: esc_html( $_GET['status'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="hidden" name="status" value="<?php echo esc_attr( sanitize_text_field( $_GET['status'] ) ); ?>"/>
```

### ⚫ XSS — `includes/template-functions.php:150` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/template-functions.php
+++ b/includes/template-functions.php
@@ -150 +150 @@
+				// FIX: esc_html( $_GET['error_code'] )   /* or esc_attr / wp_kses_post depending on context */
 				<p><?php printf( __( 'Your reservation deposit payment has failed with the following message "%s" Please contact the site administrator for assistance.', 'restaurant-reservations' ), isset( $_GET['error_code'] ) ? esc_html( urldecode( $_GET['error_code'] ) ) : ' unknown error.' ); ?></p>
```

### ⚫ XSS — `includes/template-functions.php:229` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/template-functions.php
+++ b/includes/template-functions.php
@@ -229 +229 @@
+			// FIX: esc_html( $_GET['selected_date'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input type='hidden' class='rtb-selected-date' value='<?php echo esc_attr( $_GET['selected_date'] ); ?>' />
```

### ⚫ XSS — `lib/simple-admin-pages/classes/AdminPage.class.php:330` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/simple-admin-pages/classes/AdminPage.class.php
+++ b/lib/simple-admin-pages/classes/AdminPage.class.php
@@ -330 +330 @@
+							// FIX: esc_html( $option_title )   /* or esc_attr / wp_kses_post depending on context */
 							<select name='<?php echo esc_attr( $option_title ); ?>' <?php echo ( ( $setting_type and $setting_type != $option_title ) ? 'disabled' : '' ); ?>>
```

---

```
======================================
Round Summary

Target:          restaurant-reservations
Version:         2.7.23
Finding:         file_upload via move_uploaded_file
Status:          likely_true_positive
Candidates:      12  FalsePositives(x-verified): 8
Root Cause:      if (!move_uploaded_file($_FILES['fdm_menu_items_spreadsheet']['tmp_name'], $targ
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
