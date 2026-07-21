# Vulnerability Scan Report — `pie-register` v3.8.4.11

- Generated: 2026-07-17 13:40:09Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `aedb8db3de4d1708a9d57d2e2b39236ce294a24660f2aa2f3cfac30110585a82`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 6 |
| 🟡 likely_true_positive_semgrep | 2 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 28 |

## Findings (candidates / confirmed)

### 🟠 XSS — `classes/unverified_pagination.php:199` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/classes/unverified_pagination.php
+++ b/classes/unverified_pagination.php
@@ -199 +199 @@
+          // FIX: esc_html( $_POST['type-filter'] )   /* or esc_attr / wp_kses_post depending on context */
           <option <?php echo selected(isset($_POST['type-filter']) && $_POST['type-filter'] == 'admin_verify', true); ?> value="admin_verify"><?php esc_html_e('Admin Verification','pie-register'); ?></option>
```

### 🟠 XSS — `classes/unverified_pagination.php:200` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/classes/unverified_pagination.php
+++ b/classes/unverified_pagination.php
@@ -200 +200 @@
+          // FIX: esc_html( $_POST['type-filter'] )   /* or esc_attr / wp_kses_post depending on context */
           <option <?php echo selected(isset($_POST['type-filter']) && $_POST['type-filter'] == 'email_verify', true); ?> value="email_verify"><?php esc_html_e('E-mail Verification','pie-register'); ?></option>
```

### 🟠 XSS — `classes/unverified_pagination.php:201` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/classes/unverified_pagination.php
+++ b/classes/unverified_pagination.php
@@ -201 +201 @@
+          // FIX: esc_html( $_POST['type-filter'] )   /* or esc_attr / wp_kses_post depending on context */
           <option <?php echo selected(isset($_POST['type-filter']) && $_POST['type-filter'] == 'admin_email_verify', true); ?> value="admin_email_verify"><?php esc_html_e('E-mail & Admin Verification','pie-register'); ?></option>
```

### 🟠 XSS — `classes/unverified_pagination.php:202` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/classes/unverified_pagination.php
+++ b/classes/unverified_pagination.php
@@ -202 +202 @@
+          // FIX: esc_html( $_POST['type-filter'] )   /* or esc_attr / wp_kses_post depending on context */
           <option <?php echo selected(isset($_POST['type-filter']) && $_POST['type-filter'] == 'payment_verify', true); ?> value="payment_verify"><?php esc_html_e('Payment Verification','pie-register'); ?></option>
```

### 🟠 XSS — `classes/unverified_pagination.php:214` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/classes/unverified_pagination.php
+++ b/classes/unverified_pagination.php
@@ -214 +214 @@
+            // FIX: esc_html( $_POST['role-filter'] )   /* or esc_attr / wp_kses_post depending on context */
             <option <?php echo selected(isset($_POST['role-filter']) && $_POST['role-filter'] == $key, true); ?> value="<?php echo esc_attr($key) ?>"><?php echo esc_html( trim( $value['name'] ) ); ?></option>
```

### 🟠 SSRF — `pie-register.php:6385` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches wp_remote with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/pie-register.php
+++ b/pie-register.php
@@ -6385 +6385 @@
+				// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 				$response = wp_remote_post($paypal_url, array(
```

### 🟡 DESERIALIZE — `classes/base.php:138` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/base.php
+++ b/classes/base.php
@@ -138 +138 @@
+// FIX: json_decode($data) OR unserialize($data, ['allowed_classes' => false])
 $data 	= maybe_unserialize($data );
```

### 🟡 XSS — `pie-register.php:5342` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/pie-register.php
+++ b/pie-register.php
@@ -5342 +5342 @@
+// FIX: esc_html( $heads )   /* or esc_attr / wp_kses_post depending on context */
 echo '"' . implode('","', array_map('esc_html', $heads)) . '"' . "\r\n";
```

### ⚪ SQLI — `classes/invitation_code_pagination.php:44` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/invitation_code_pagination.php
+++ b/classes/invitation_code_pagination.php
@@ -44 +44 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
         return $wpdb->get_results("SELECT `id`, `name`, `code_description`, `code_usage`, `expiry_date`, `code_user_role`, `count`, `status` FROM `{$wpdb->prefix}pieregister_code` ORDER BY `$orderby` $order");
```

## Cross-verified false positives

### ⚫ XSS — `classes/invitation_code_pagination.php:69` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/invitation_code_pagination.php
+++ b/classes/invitation_code_pagination.php
@@ -69 +69 @@
+                // FIX: esc_html( $_REQUEST['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
                 echo '<input type="hidden" name="orderby" value="' . esc_attr($_REQUEST['orderby']) . '" />';
```

### ⚫ XSS — `classes/invitation_code_pagination.php:71` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/invitation_code_pagination.php
+++ b/classes/invitation_code_pagination.php
@@ -71 +71 @@
+                // FIX: esc_html( $_REQUEST['order'] )   /* or esc_attr / wp_kses_post depending on context */
                 echo '<input type="hidden" name="order" value="' . esc_attr($_REQUEST['order']) . '" />';
```

### ⚫ XSS — `classes/invitation_code_pagination.php:73` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/invitation_code_pagination.php
+++ b/classes/invitation_code_pagination.php
@@ -73 +73 @@
+                // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
                 echo '<input type="hidden" name="page" value="' . esc_attr($_REQUEST['page']) . '" />';
```

### ⚫ XSS — `classes/invitation_code_pagination.php:77` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/invitation_code_pagination.php
+++ b/classes/invitation_code_pagination.php
@@ -77 +77 @@
+                // FIX: esc_html( $input_id )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="search" id="<?php echo esc_attr($input_id); ?>" name="search" value="<?php echo isset($_REQUEST['search']) ? esc_attr(wp_unslash($_REQUEST['search'])) : ''; ?>" />
```

### ⚫ XSS — `classes/piereg_walker-nav-menu.php:105` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/piereg_walker-nav-menu.php
+++ b/classes/piereg_walker-nav-menu.php
@@ -105 +105 @@
+							// FIX: esc_html( $_GET['edit-menu-item'] )   /* or esc_attr / wp_kses_post depending on context */
 							echo esc_url( ( isset( $_GET['edit-menu-item'] ) && $item_id == $_GET['edit-menu-item'] ) ? admin_url( 'nav-menus.php' ) : add_query_arg( 'edit-menu-item', $item_id, remove_query_arg( $removed_args, admin_url( 'nav-menus.php#menu-item-settings-' . intval($item_id) ) ) ) );
```

### ⚫ XSS — `menus/PieRegBulkEmail.php:14` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/menus/PieRegBulkEmail.php
+++ b/menus/PieRegBulkEmail.php
@@ -14 +14 @@
+					// FIX: esc_html( $_POST['notice'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<div id="message" class="updated fade msg_belowheading"><p>' . wp_kses_post($_POST['notice']) . '</p></div>';
```

### ⚫ XSS — `menus/PieRegBulkEmail.php:16` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/menus/PieRegBulkEmail.php
+++ b/menus/PieRegBulkEmail.php
@@ -16 +16 @@
+					// FIX: esc_html( $_POST['error'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<div id="error" class="error fade msg_belowheading"><p>' . wp_kses_post($_POST['error']) . '</p></div>';
```

### ⚫ XSS — `menus/PieRegBulkEmail.php:19` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/menus/PieRegBulkEmail.php
+++ b/menus/PieRegBulkEmail.php
@@ -19 +19 @@
+					// FIX: esc_html( $_POST['warning'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<div id="warning" class="warning fade msg_belowheading"><p>' . wp_kses_post($_POST['warning']) . '</p></div>';
```

### ⚫ XSS — `menus/PieRegBulkEmail.php:27` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/menus/PieRegBulkEmail.php
+++ b/menus/PieRegBulkEmail.php
@@ -27 +27 @@
+					// FIX: esc_html( $_GET['piereg_bulkemail_drafts'] )   /* or esc_attr / wp_kses_post depending on context */
 					<li <?php if(!isset($_GET['piereg_bulkemail_drafts']) && !isset($_GET['piereg_bulkemail_sent_items'])){ echo 'class="invite-active"'; } ?>><a href="admin.php?page=pie-bulkemail&piereg_bulkemail"><?php esc_html_e("Create Email","pie-register")?></a></li>
```

### ⚫ XSS — `menus/PieRegBulkEmail.php:28` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/menus/PieRegBulkEmail.php
+++ b/menus/PieRegBulkEmail.php
@@ -28 +28 @@
+					// FIX: esc_html( $_GET['piereg_bulkemail_drafts'] )   /* or esc_attr / wp_kses_post depending on context */
 					<li <?php if(isset($_GET['piereg_bulkemail_drafts'])){ echo 'class="invite-active"'; } ?>><a href="admin.php?page=pie-bulkemail&piereg_bulkemail_drafts"><?php esc_html_e("Drafts","pie-register")?></a></li>
```

### ⚫ XSS — `menus/PieRegBulkEmail.php:29` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/menus/PieRegBulkEmail.php
+++ b/menus/PieRegBulkEmail.php
@@ -29 +29 @@
+					// FIX: esc_html( $_GET['piereg_bulkemail_sent_items'] )   /* or esc_attr / wp_kses_post depending on context */
 					<li <?php if(isset($_GET['piereg_bulkemail_sent_items'])){ echo 'class="invite-active"'; } ?>><a href="admin.php?page=pie-bulkemail&piereg_bulkemail_sent_items"><?php esc_html_e("Sent Items","pie-register")?></a></li>
```

### ⚫ XSS — `menus/PieRegEditForm.php:40` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/menus/PieRegEditForm.php
+++ b/menus/PieRegEditForm.php
@@ -40 +40 @@
+			// FIX: esc_html( $_GET['form_id'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '	<input type="hidden" name="form_id" value="'.esc_attr(base64_encode(((int)$_GET['form_id']))).'">
```

### ⚫ XSS — `menus/PieRegExportUsers.php:11` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/menus/PieRegExportUsers.php
+++ b/menus/PieRegExportUsers.php
@@ -11 +11 @@
+				// FIX: esc_html( $_POST['notice'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<div id="message" class="updated fade msg_belowheading"><p>' . wp_kses_post($_POST['notice']) . '</p></div>';
```

### ⚫ XSS — `menus/PieRegExportUsers.php:13` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/menus/PieRegExportUsers.php
+++ b/menus/PieRegExportUsers.php
@@ -13 +13 @@
+				// FIX: esc_html( $_POST['error'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<div id="error" class="error fade msg_belowheading"><p>' . wp_kses_post($_POST['error']) . '</p></div>';
```

### ⚫ XSS — `menus/PieRegExportUsers.php:16` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/menus/PieRegExportUsers.php
+++ b/menus/PieRegExportUsers.php
@@ -16 +16 @@
+				// FIX: esc_html( $_POST['warning'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<div id="warning" class="warning fade msg_belowheading"><p>' . wp_kses_post($_POST['warning']) . '</p></div>';
```

### ⚫ XSS — `menus/PieRegNotifications.php:23` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/menus/PieRegNotifications.php
+++ b/menus/PieRegNotifications.php
@@ -23 +23 @@
+            // FIX: esc_html( $_GET['user_notification'] )   /* or esc_attr / wp_kses_post depending on context */
             <li <?php if(!isset($_GET['user_notification'])){ echo 'class="invite-active"'; } ?>><a href="admin.php?page=pie-notifications&admin_notification"><?php esc_html_e("Admin Notification","pie-register") ?></a></li>
```

### ⚫ XSS — `menus/PieRegNotifications.php:24` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/menus/PieRegNotifications.php
+++ b/menus/PieRegNotifications.php
@@ -24 +24 @@
+            // FIX: esc_html( $_GET['user_notification'] )   /* or esc_attr / wp_kses_post depending on context */
             <li <?php if(isset($_GET['user_notification'])){ echo 'class="invite-active"'; } ?>><a href="admin.php?page=pie-notifications&user_notification"><?php esc_html_e("User Notification","pie-register") ?></a></li>
```

### ⚫ XSS — `menus/PieRegPaymentGateway.php:24` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/menus/PieRegPaymentGateway.php
+++ b/menus/PieRegPaymentGateway.php
@@ -24 +24 @@
+			// FIX: esc_html( $_POST['notice'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<div id="message" class="updated fade msg_belowheading"><p><strong>' . wp_kses_post($_POST['notice']) . '</strong></p></div>';
```

### ⚫ XSS — `menus/PieRegRestrictUsers.php:21` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/menus/PieRegRestrictUsers.php
+++ b/menus/PieRegRestrictUsers.php
@@ -21 +21 @@
+            // FIX: esc_html( $_GET['allowed_users'] )   /* or esc_attr / wp_kses_post depending on context */
             <li <?php if(!isset($_GET['allowed_users'])){ echo 'class="invite-active"'; } ?>><a href="admin.php?page=pie-black-listed-users&block_ussers"><?php esc_html_e("Block Users","pie-register") ?></a></li>
```

### ⚫ XSS — `menus/PieRegRestrictUsers.php:22` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/menus/PieRegRestrictUsers.php
+++ b/menus/PieRegRestrictUsers.php
@@ -22 +22 @@
+            // FIX: esc_html( $_GET['allowed_users'] )   /* or esc_attr / wp_kses_post depending on context */
             <li <?php if(isset($_GET['allowed_users'])){ echo 'class="invite-active"'; } ?>><a href="admin.php?page=pie-black-listed-users&allowed_users"><?php esc_html_e("Allow Users","pie-register") ?></a></li>
```

### ⚫ XSS — `menus/PieRegWooCommerce.php:23` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/menus/PieRegWooCommerce.php
+++ b/menus/PieRegWooCommerce.php
@@ -23 +23 @@
+                        // FIX: esc_html( $_GET['give_products'] )   /* or esc_attr / wp_kses_post depending on context */
                         <li <?php if(!isset($_GET['give_products'])){ echo 'class="invite-active"'; } ?>><a href="admin.php?page=pie-woocommerce&replace_forms"><?php esc_html_e("Replace Login and Registration Forms","pie-register") ?></a></li>
```

### ⚫ XSS — `menus/PieRegWooCommerce.php:24` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/menus/PieRegWooCommerce.php
+++ b/menus/PieRegWooCommerce.php
@@ -24 +24 @@
+                        // FIX: esc_html( $_GET['give_products'] )   /* or esc_attr / wp_kses_post depending on context */
                         <li <?php if(isset($_GET['give_products'])){ echo 'class="invite-active"'; } ?>><a href="admin.php?page=pie-woocommerce&give_products"><?php esc_html_e("Assign Products to Registration Form","pie-register") ?></a></li>
```

### ⚫ OPEN_REDIRECT — `pie-register.php:4371` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pie-register.php
+++ b/pie-register.php
@@ -4371 +4371 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $paypal_url, home_url() ) )
 			wp_redirect(esc_url_raw($paypal_url . $nvpStr));
```

### ⚫ SQLI — `pie-register.php:7516` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pie-register.php
+++ b/pie-register.php
@@ -7516 +7516 @@
+								// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 								$result = $wpdb->query($wpdb->prepare("UPDATE `{$codetable}` SET `name`=%s WHERE `id` = %d", sanitize_text_field($_POST['data']['value']), intval($_POST['data']['id'])));
```

### ⚫ SQLI — `pie-register.php:7523` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pie-register.php
+++ b/pie-register.php
@@ -7523 +7523 @@
+								// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 								$result = $wpdb->query($wpdb->prepare("UPDATE `{$codetable}` SET `code_description`=%s WHERE `id` = %d", sanitize_text_field($_POST['data']['value']), intval($_POST['data']['id'])));
```

### ⚫ SQLI — `pie-register.php:7527` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pie-register.php
+++ b/pie-register.php
@@ -7527 +7527 @@
+								// FIX: $wpdb->prepare( "... WHERE col = %s", $usage_count )   /* never interpolate raw */
 								$usage_count = $wpdb->get_results($wpdb->prepare("SELECT `code_usage`,`count` FROM `{$codetable}` WHERE `id` = %d", intval($_POST['data']['id'])));
```

### ⚫ SQLI — `pie-register.php:7529` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pie-register.php
+++ b/pie-register.php
@@ -7529 +7529 @@
+									// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 									$result = $wpdb->query($wpdb->prepare("UPDATE `{$codetable}` SET `code_usage`=%s WHERE `id` = %d", $_data_value, intval($_POST['data']['id'])));
```

### ⚫ SQLI — `pie-register.php:7540` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pie-register.php
+++ b/pie-register.php
@@ -7540 +7540 @@
+							// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 							$result = $wpdb->query($wpdb->prepare($sql, array($_data_value, intval($_POST['data']['id']))));
```

---

```
======================================
Round Summary

Target:          pie-register
Version:         3.8.4.11
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      9  FalsePositives(x-verified): 28
Root Cause:      <option <?php echo selected(isset($_POST['type-filter']) && $_POST['type-filter'
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
