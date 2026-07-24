# Vulnerability Scan Report — `woocommerce-jetpack` v8.1.0

- Generated: 2026-07-24 08:11:05Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c89fc5950d6f95c8dfa9e945a7126044050bb614af5a9941454c7c7714e9c31d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 7 |
| ⚫ likely_false_positive | 7 |

## Findings (candidates / confirmed)

### 🟠 FILE_UPLOAD — `includes/class-wcj-checkout-files-upload.php:875` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches move_uploaded_file with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/includes/class-wcj-checkout-files-upload.php
+++ b/includes/class-wcj-checkout-files-upload.php
@@ -875 +875 @@
+						// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 						if ( move_uploaded_file( $temp_file_name, $tmp_dest_file ) ) {
```

### 🔵 SQLI — `includes/class-wcj-old-slugs.php:92` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wpdb->get_results, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-wcj-old-slugs.php
+++ b/includes/class-wcj-old-slugs.php
@@ -92 +92 @@
+					// FIX: $wpdb->prepare( "... WHERE col = %s", $delete_result )   /* never interpolate raw */
 					$delete_result        = $wpdb->get_results( "DELETE FROM {$wpdb->prefix}postmeta WHERE meta_key = '_wp_old_slug' AND post_id IN ($post_ids_to_delete)" ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wcj-cart-abandonment.php:76` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wcj_save_cart_abandonment_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler wcj_save_cart_abandonment_data() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wcj-cart-abandonment.php:75` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wcj_save_cart_abandonment_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wcj_save_cart_abandonment_data() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wcj-sales-notifications.php:65` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wcj_sale_not_product_html`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler wcj_sale_not_product_html() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wcj_sales_notifications'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wcj-track-users.php:58` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wcj_track_users`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler track_users() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wcj-track-users'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wcj-track-users.php:57` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wcj_track_users`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax track_users() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wcj-wishlist.php:41` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wcj_ajax_add_to_wishlist`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax wcj_ajax_add_to_wishlist() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `tracking/class-plugin-usage-tracker.php:185` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:goodbye_form`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax goodbye_form_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/admin/wcj-settings-dashboard.php:206` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/wcj-settings-dashboard.php
+++ b/includes/admin/wcj-settings-dashboard.php
@@ -206 +206 @@
+							// FIX: esc_html( $_REQUEST['msg'] )   /* or esc_attr / wp_kses_post depending on context */
 							echo wp_kses_post( '<div id="message" class="updated inline wcj_setting_updated" bis_skin_checked="1"><p><strong>' . sanitize_text_field( wp_unslash( $_REQUEST['msg'] ) ) . '</strong></p></div>' );
```

### ⚫ XSS — `includes/admin/wcj-settings-general.php:33` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/wcj-settings-general.php
+++ b/includes/admin/wcj-settings-general.php
@@ -33 +33 @@
+							// FIX: esc_html( $_REQUEST['msg'] )   /* or esc_attr / wp_kses_post depending on context */
 							echo wp_kses_post( '<div id="message" class="updated inline wcj_setting_updated" bis_skin_checked="1"><p><strong>' . sanitize_text_field( wp_unslash( $_REQUEST['msg'] ) ) . '</strong></p></div>' );
```

### ⚫ XSS — `includes/admin/wcj-settings-header.php:26` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/wcj-settings-header.php
+++ b/includes/admin/wcj-settings-header.php
@@ -26 +26 @@
+				// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 				<div class="wcj-menubar" data-ga="sidebar-main" data-gtm="booster_click_sidebar" data-gtm-container="sidebar" data-page="<?php echo esc_attr( isset( $_GET['page'] ) ? sanitize_text_field( wp_unslash( $_GET['page'] ) ) : '' ); ?>" data-section="<?php echo esc_attr( isset( $_GET['section'] ) ? sanitize_text_field( wp_unslash( $_GET['section'] ) ) : '' ); ?>">
```

### ⚫ XSS — `includes/admin/wcj-settings-plugins.php:52` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/wcj-settings-plugins.php
+++ b/includes/admin/wcj-settings-plugins.php
@@ -52 +52 @@
+				// FIX: esc_html( $wcj_cat )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<input type="hidden" name="return_url" value="' . esc_url( admin_url( 'admin.php?page=wcj-plugins&wcj-cat=' . $wcj_cat ) . '&section=' . sanitize_text_field( wp_unslash( $_REQUEST['section'] ) ) ) . '">';
```

### ⚫ XSS — `includes/admin/wcj-settings-plugins.php:53` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/wcj-settings-plugins.php
+++ b/includes/admin/wcj-settings-plugins.php
@@ -53 +53 @@
+				// FIX: esc_html( $_REQUEST['section'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<input type="hidden" name="section" value="' . esc_html( sanitize_text_field( wp_unslash( $_REQUEST['section'] ) ) ) . '">';
```

### ⚫ HEADER_INJECTION — `includes/class-wcj-export-import.php:240` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wcj-export-import.php
+++ b/includes/class-wcj-export-import.php
@@ -240 +240 @@
+					// FIX: strip CR/LF and sanitize before header( $_POST['wcj_export'] )
 					header( 'Content-Disposition: attachment; filename=' . sanitize_text_field( wp_unslash( $_POST['wcj_export'] ) ) . '.csv' );
```

### ⚫ XSS — `includes/class-wcj-general.php:256` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wcj-general.php
+++ b/includes/class-wcj-general.php
@@ -256 +256 @@
+				// FIX: esc_html( $_GET['wcj_delete_role'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<p style="color:green;font-weight:bold;">' . sprintf( wp_kses_post( 'Role %s successfully deleted!', 'woocommerce-jetpack' ), wp_kses_post( sanitize_text_field( wp_unslash( $_GET['wcj_delete_role'] ) ) ) ) . '</p>';
```

---

```
======================================
Round Summary

Target:          woocommerce-jetpack
Version:         8.1.0
Finding:         file_upload via move_uploaded_file
Status:          likely_true_positive
Candidates:      9  FalsePositives(x-verified): 7
Root Cause:      if ( move_uploaded_file( $temp_file_name, $tmp_dest_file ) ) {
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
