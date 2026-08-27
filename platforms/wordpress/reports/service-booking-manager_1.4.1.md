# Vulnerability Scan Report — `service-booking-manager` v1.4.1

- Generated: 2026-08-27 06:23:40Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8aed9d173b45e7bce93a43c72687d9c9e484bb1226e9483b726877a8a3933069`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🔶 axis_review | 12 |
| 🟣 authz_review | 13 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 5 |
| 🟣 authz_review | 13 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 8 |

## Findings (candidates / confirmed)

### 🟠 XSS — `Admin/settings/Tax_Settings.php:102` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/Admin/settings/Tax_Settings.php
+++ b/Admin/settings/Tax_Settings.php
@@ -102 +102 @@
+					// FIX: esc_html( $enabled )   /* or esc_attr / wp_kses_post depending on context */
 					<section id="mpwpb_tax_class_row" data-collapse="#mpwpb_tax_class_row" class="<?php echo $enabled ? 'mActive' : ''; ?>" style="display: <?php echo $enabled ? 'block' : 'none'; ?>">
```

### 🟠 XSS — `Frontend/MPWPB_Native_Checkout.php:711` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/Frontend/MPWPB_Native_Checkout.php
+++ b/Frontend/MPWPB_Native_Checkout.php
@@ -711 +711 @@
+						// FIX: esc_html( $_GET['mpwpb_error_msg'] )   /* or esc_attr / wp_kses_post depending on context */
 						echo isset($_GET['mpwpb_error_msg'])
```

### 🟢 PRIVILEGE_ESCALATION — `Admin/MPWPB_Staff_DashBoard.php:834` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_insert_user_role`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PRIVILEGE_ESCALATION candidate via dataflow [multi-hop]: taint reaches wp_insert_user_role

**Suggested fix (diff):**

```diff
--- a/Admin/MPWPB_Staff_DashBoard.php
+++ b/Admin/MPWPB_Staff_DashBoard.php
@@ -834 +834 @@
+// FIX: never take the role/capability from the request: allowlist it (and reject 'administrator'), then current_user_can('promote_users')
 $user_id = wp_update_user($userdata);
```

### 🟢 PRIVILEGE_ESCALATION — `Frontend/MPWPB_User_Dashboard.php:1127` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_insert_user_role`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PRIVILEGE_ESCALATION candidate via dataflow [multi-hop]: taint reaches wp_insert_user_role

**Suggested fix (diff):**

```diff
--- a/Frontend/MPWPB_User_Dashboard.php
+++ b/Frontend/MPWPB_User_Dashboard.php
@@ -1127 +1127 @@
+// FIX: never take the role/capability from the request: allowlist it (and reject 'administrator'), then current_user_can('promote_users')
 $user_id = wp_update_user($userdata);
```

### 🔵 OPTIONS_WRITE — `Admin/MPWPB_Native_Checkout_Settings.php:69` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/Admin/MPWPB_Native_Checkout_Settings.php
+++ b/Admin/MPWPB_Native_Checkout_Settings.php
@@ -69 +69 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				$gateways[$gateway_id]->update_option('enabled', $enabled ? 'yes' : 'no');
```

### 🔵 FILE_UPLOAD — `Frontend/MPWPB_Ajax_File_Upload.php:120` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 engines agree input reaches wp_handle_upload, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/Frontend/MPWPB_Ajax_File_Upload.php
+++ b/Frontend/MPWPB_Ajax_File_Upload.php
@@ -120 +120 @@
+            // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
             $movefile = wp_handle_upload($_FILES['file'], $upload_overrides);
```

### 🔵 FILE_UPLOAD — `Frontend/MPWPB_Ajax_File_Upload.php:136` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_insert_attachment`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 engines agree input reaches wp_insert_attachment, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/Frontend/MPWPB_Ajax_File_Upload.php
+++ b/Frontend/MPWPB_Ajax_File_Upload.php
@@ -136 +136 @@
+                // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
                 $attach_id = wp_insert_attachment($attachment, $movefile['file']);
```

### 🔵 FILE_UPLOAD — `Frontend/MPWPB_Wc_Checkout_Fields_Helper.php:751` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_handle_upload, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/Frontend/MPWPB_Wc_Checkout_Fields_Helper.php
+++ b/Frontend/MPWPB_Wc_Checkout_Fields_Helper.php
@@ -751 +751 @@
+					// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 					$movefile = wp_handle_upload($_FILES[$file_field_name], $upload_overrides);
```

### 🔵 FILE_UPLOAD — `Frontend/MPWPB_Wc_Checkout_Fields_Helper.php:767` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_insert_attachment`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_insert_attachment, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/Frontend/MPWPB_Wc_Checkout_Fields_Helper.php
+++ b/Frontend/MPWPB_Wc_Checkout_Fields_Helper.php
@@ -767 +767 @@
+							// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 							$attach_id = wp_insert_attachment($attachment, $movefile['file']);
```

### ⚪ XSS — `Admin/MPWPB_Analytics_Dashboard.php:71` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/Admin/MPWPB_Analytics_Dashboard.php
+++ b/Admin/MPWPB_Analytics_Dashboard.php
@@ -71 +71 @@
+                            // FIX: esc_html( $_GET['date_range'] )   /* or esc_attr / wp_kses_post depending on context */
                             <div class="mpwpb-filter-group mpwpb-custom-date-range" style="<?php echo (!isset($_GET['date_range']) || $_GET['date_range'] != 'custom') ? 'display: none;' : ''; ?>">
```

### 🟣 BROKEN_ACCESS_CONTROL — `Admin/MPWPB_Staff_DashBoard.php:30` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mpwpb_update_user_profile`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax update_user_profile() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `Frontend/MPWPB_Ajax_File_Upload.php:25` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:mpwpb_upload_checkout_file`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler handle_file_upload() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['mpwpb_file_upload_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `Frontend/MPWPB_Ajax_File_Upload.php:24` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mpwpb_upload_checkout_file`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax handle_file_upload() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `Frontend/MPWPB_Native_Checkout.php:27` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:mpwpb_stripe_webhook`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler handle_stripe_webhook() reads/renders post content or meta with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `Frontend/MPWPB_Native_Checkout.php:33` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:mpwpb_native_checkout_submit`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler handle_checkout_submit() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `Frontend/MPWPB_Native_Checkout.php:32` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mpwpb_native_checkout_submit`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax handle_checkout_submit() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `Frontend/MPWPB_Staff_Booking.php:16` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:mpwpb_get_available_staff`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler mpwpb_get_available_staff() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `Frontend/MPWPB_User_Dashboard.php:23` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mpwpb_update_user_profile`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax update_user_profile() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `Admin/settings/Recurring_Booking.php:15` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:mpwpb_save_recurring_booking`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler save_recurring_booking() reads/renders post content or meta (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `Admin/settings/Recurring_Booking.php:18` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:mpwpb_get_filtered_time_by_date`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler mpwpb_get_filtered_time_by_date() reads/renders post content or meta (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `Admin/settings/Waiting_List.php:14` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:mpwpb_join_waiting_list`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler join_waiting_list() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `Admin/settings/Waiting_List.php:16` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:mpwpb_check_waiting_list`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler check_waiting_list() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `Admin/settings/Waiting_List.php:13` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mpwpb_join_waiting_list`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax join_waiting_list() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `Admin/MPWPB_Staff_Members.php:485` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,SHORTCODE, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `Admin/MPWPB_Staffs.php:430` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,SHORTCODE, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `Admin/settings/Date_Time.php:252` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,SHORTCODE, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `Frontend/MPWPB_Static_Template.php:198` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=mpwpb_service_overview_content)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `Frontend/MPWPB_Static_Template.php:338` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=mpwpb_service_details_content)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `mp_global/MPWPB_Global_File_Load.php:191` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=woocommerce_price_display_suffix)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `Frontend/MPWPB_Native_Checkout.php:711` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `Frontend/MPWPB_User_Dashboard.php:1121` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `secret compared with != not hash_equals`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: secret compared with != not hash_equals (HIGH) from SLASHED-REQUEST in update_user_profile - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `Admin/MPWPB_Reviews_Admin.php:766` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler submit_review is [PUBLIC | HIGH] with guard=mpwpb_nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `Admin/MPWPB_Staff_DashBoard.php:815` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler update_user_profile is [PUBLIC | HIGH+SENSITIVE] with guard=mpwpb_dashboard_nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `Frontend/MPWPB_Ajax_File_Upload.php:50` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `file write / delete`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler handle_file_upload is [PUBLIC | HIGH] with guard=mpwpb_file_upload_nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `Frontend/MPWPB_User_Dashboard.php:815` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler submit_gdpr_request is [PUBLIC | HIGH] with guard=mpwpb_dashboard_nonce and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `Frontend/MPWPB_Native_Checkout.php:1040` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/Frontend/MPWPB_Native_Checkout.php
+++ b/Frontend/MPWPB_Native_Checkout.php
@@ -1040 +1040 @@
+				// FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
 				$payload = file_get_contents('php://input');
```

### ⚫ DESERIALIZE — `Admin/MPWPB_Service_List.php:68` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/Admin/MPWPB_Service_List.php
+++ b/Admin/MPWPB_Service_List.php
@@ -68 +68 @@
+// FIX: json_decode($new_post_id) OR unserialize($new_post_id, ['allowed_classes' => false])
 add_post_meta($new_post_id, $key, maybe_unserialize($value));
```

### ⚫ XSS — `Admin/MPWPB_Analytics_Dashboard.php:73` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/Admin/MPWPB_Analytics_Dashboard.php
+++ b/Admin/MPWPB_Analytics_Dashboard.php
@@ -73 +73 @@
+                                // FIX: esc_html( $_GET['start_date'] )   /* or esc_attr / wp_kses_post depending on context */
                                 <input type="date" name="start_date" id="start_date" value="<?php echo isset($_GET['start_date']) ? esc_attr($_GET['start_date']) : ''; ?>" />
```

### ⚫ XSS — `Admin/MPWPB_Analytics_Dashboard.php:76` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/Admin/MPWPB_Analytics_Dashboard.php
+++ b/Admin/MPWPB_Analytics_Dashboard.php
@@ -76 +76 @@
+                                // FIX: esc_html( $_GET['end_date'] )   /* or esc_attr / wp_kses_post depending on context */
                                 <input type="date" name="end_date" id="end_date" value="<?php echo isset($_GET['end_date']) ? esc_attr($_GET['end_date']) : ''; ?>" />
```

### ⚫ XSS — `Admin/MPWPB_Analytics_Dashboard.php:87` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/Admin/MPWPB_Analytics_Dashboard.php
+++ b/Admin/MPWPB_Analytics_Dashboard.php
@@ -87 +87 @@
+                                        // FIX: esc_html( $service_id )   /* or esc_attr / wp_kses_post depending on context */
                                         echo '<option value="' . esc_attr($service_id) . '" ' . $selected . '>' . esc_html($service_name) . '</option>';
```

### ⚫ XSS — `Admin/MPWPB_Native_Checkout_Settings.php:668` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/Admin/MPWPB_Native_Checkout_Settings.php
+++ b/Admin/MPWPB_Native_Checkout_Settings.php
@@ -668 +668 @@
+								// FIX: esc_html( $enabled )   /* or esc_attr / wp_kses_post depending on context */
 								<span class="mpwpb-gateway-status <?php echo $enabled ? 'is-enabled' : ''; ?>" data-status-for="<?php echo esc_attr($key); ?>">
```

### ⚫ XSS — `Admin/MPWPB_Native_Checkout_Settings.php:669` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/Admin/MPWPB_Native_Checkout_Settings.php
+++ b/Admin/MPWPB_Native_Checkout_Settings.php
@@ -669 +669 @@
+									// FIX: esc_html( $enabled )   /* or esc_attr / wp_kses_post depending on context */
 									<?php echo $enabled ? esc_html__('Enabled', 'service-booking-manager') : esc_html__('Disabled', 'service-booking-manager'); ?>
```

### ⚫ XSS — `Admin/MPWPB_Native_Checkout_Settings.php:679` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/Admin/MPWPB_Native_Checkout_Settings.php
+++ b/Admin/MPWPB_Native_Checkout_Settings.php
@@ -679 +679 @@
+									// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 									<input type="checkbox" class="mpwpb-gw-enable-toggle" data-status-for="<?php echo esc_attr($key); ?>" name="<?php echo esc_attr($option); ?>[<?php echo esc_attr($key); ?>_enabled]" value="on" <?php checked($enabled); ?>/>
```

---

```
======================================
Round Summary

Target:          service-booking-manager
Version:         1.4.1
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      35  FalsePositives(x-verified): 8
Root Cause:      <section id="mpwpb_tax_class_row" data-collapse="#mpwpb_tax_class_row" class="<?
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
