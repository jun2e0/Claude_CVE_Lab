# Vulnerability Scan Report — `eventprime-event-calendar-management` v4.3.4.4

- Generated: 2026-07-21 15:33:19Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `abc878cb1f43913f92d0710165e5f1513f8b68d6531607a688bb866b7b8aba62`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 4 |
| 🟡 likely_true_positive_semgrep | 2 |
| 🔵 inconclusive_authgated | 5 |
| ⚫ likely_false_positive | 7 |

## Findings (candidates / confirmed)

### 🟠 DESERIALIZE — `includes/class-ep-ajax.php:611` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches maybe_unserialize with no sanitizer/guard on the path. Dataflow: DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/includes/class-ep-ajax.php
+++ b/includes/class-ep-ajax.php
@@ -611 +611 @@
+// FIX: json_decode($order_info) OR unserialize($order_info, ['allowed_classes' => false])
 $order_info = maybe_unserialize( get_post_meta( $booking_id, 'em_order_info', true ) );
```

### 🟠 RCE — `includes/class-eventprime-rest-api.php:5481` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/class-eventprime-rest-api.php
+++ b/includes/class-eventprime-rest-api.php
@@ -5481 +5481 @@
+                // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $payload[ $field ] ) + allowlist
                 $payload[ $field ] = call_user_func( $callback, $body[ $field ] );
```

### 🟠 RCE — `includes/class-eventprime-rest-api.php:5584` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/class-eventprime-rest-api.php
+++ b/includes/class-eventprime-rest-api.php
@@ -5584 +5584 @@
+                // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $payload[ $field ] ) + allowlist
                 $payload[ $field ] = call_user_func( $callback, $body[ $field ] );
```

### 🟠 RCE — `includes/class-eventprime-rest-api.php:5775` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/class-eventprime-rest-api.php
+++ b/includes/class-eventprime-rest-api.php
@@ -5775 +5775 @@
+                // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $payload[ $field ] ) + allowlist
                 $payload[ $field ] = call_user_func( $callback, $body[ $field ] );
```

### 🟡 DESERIALIZE — `includes/class-ep-ajax.php:27` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-ep-ajax.php
+++ b/includes/class-ep-ajax.php
@@ -27 +27 @@
+// FIX: json_decode($event_seat_data) OR unserialize($event_seat_data, ['allowed_classes' => false])
 $event_seat_data = maybe_unserialize( $event_seat_data );
```

### 🟡 LFI — `includes/class-eventprime-global-settings.php:885` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-eventprime-global-settings.php
+++ b/includes/class-eventprime-global-settings.php
@@ -885 +885 @@
+// FIX: use an allowlist; validate_file($section) and restrict to a known base dir
 include plugin_dir_path( __DIR__ ) .'admin/partials/settings/emailers/emailer-'.$section.'.php';
```

### 🔵 DESERIALIZE — `includes/class-ep-ajax.php:414` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** 3 engines agree input reaches maybe_unserialize, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-ep-ajax.php
+++ b/includes/class-ep-ajax.php
@@ -414 +414 @@
-                $event_seats_current_details = maybe_unserialize( get_post_meta( absint( $data['ep_event_booking_event_id'] ), 'em_seat_data', true  ) ); 
+                // FIX: json_decode($event_seats_current_details) OR unserialize($event_seats_current_details, ['allowed_classes' => false])
+                $event_seats_current_details = maybe_unserialize( get_post_meta( absint( $data['ep_event_booking_event_id'] ), 'em_seat_data', true  ) );
```

### 🔵 FILE_UPLOAD — `includes/class-ep-ajax.php:1951` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_handle_upload, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-ep-ajax.php
+++ b/includes/class-ep-ajax.php
@@ -1951 +1951 @@
+        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
         $uploaded = wp_handle_upload( $file, $upload_overrides );
```

### 🔵 XSS — `includes/class-ep-ajax.php:2584` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** auth, capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 3 engines agree input reaches echo, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-ep-ajax.php
+++ b/includes/class-ep-ajax.php
@@ -2584 +2584 @@
+                // FIX: esc_html( $booking_controller )   /* or esc_attr / wp_kses_post depending on context */
                 echo $booking_controller->export_bookings_all($data);
```

### 🔵 LFI — `includes/class-ep-user-controller.php:417` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** 3 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-ep-user-controller.php
+++ b/includes/class-ep-user-controller.php
@@ -417 +417 @@
+            // FIX: use an allowlist; validate_file($response) and restrict to a known base dir
             $response = json_decode(file_get_contents("https://www.google.com/recaptcha/api/siteverify?secret=".$ep_functions->ep_get_global_settings('google_recaptcha_secret_key')."&response=".$_POST['g-recaptcha-response']."&remoteip=".$_SERVER['REMOTE_ADDR']), true);
```

### 🔵 LFI — `includes/class-ep-user-controller.php:562` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** 3 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-ep-user-controller.php
+++ b/includes/class-ep-user-controller.php
@@ -562 +562 @@
+                // FIX: use an allowlist; validate_file($response) and restrict to a known base dir
                 $response = json_decode( file_get_contents( "https://www.google.com/recaptcha/api/siteverify?secret=".$ep_functions->ep_get_global_settings( 'google_recaptcha_secret_key' )."&response=".$_POST['g-recaptcha-response']."&remoteip=".$_SERVER['REMOTE_ADDR'] ), true );
```

## Cross-verified false positives

### ⚫ LFI — `includes/class-eventprime-rest-api.php:119` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/class-eventprime-rest-api.php
+++ b/includes/class-eventprime-rest-api.php
@@ -119 +119 @@
+        // FIX: use an allowlist; validate_file($input) and restrict to a known base dir
         $input = file_get_contents( 'php://input' ); // phpcs:ignore WordPressVIPMinimum.Performance.FetchingRemoteData.FileGetContentsUnknown
```

### ⚫ SSRF — `includes/class-ep-ajax.php:3630` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-ep-ajax.php
+++ b/includes/class-ep-ajax.php
@@ -3630 +3630 @@
+// FIX: wp_http_validate_url( $request ) + host allowlist before the request
 $request = wp_remote_post( 'https://theeventprime.com/wp-json/custom/v1/deactivate-all', [
```

### ⚫ XSS — `admin/class-eventprime-event-calendar-management-admin.php:3133` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-eventprime-event-calendar-management-admin.php
+++ b/admin/class-eventprime-event-calendar-management-admin.php
@@ -3133 +3133 @@
+            // FIX: esc_html( $_GET['em_start_date'] )   /* or esc_attr / wp_kses_post depending on context */
             <input type="date" id="ep_booking_start_date" name="em_start_date" value="<?php echo isset( $_GET['em_start_date'] ) ? esc_attr( $start_date ) : ''; ?>" placeholder="<?php esc_html_e( 'Start Date', 'eventprime-event-calendar-management' ); ?>" max="<?php echo esc_attr($today); ?>"/>
```

### ⚫ XSS — `admin/class-eventprime-event-calendar-management-admin.php:3136` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-eventprime-event-calendar-management-admin.php
+++ b/admin/class-eventprime-event-calendar-management-admin.php
@@ -3136 +3136 @@
+            // FIX: esc_html( $_GET['em_end_date'] )   /* or esc_attr / wp_kses_post depending on context */
             <input type="date" id="ep_booking_end_date" name="em_end_date" value="<?php echo isset( $_GET['em_end_date'] ) ? esc_attr( $end_date ) : ''; ?>" placeholder="<?php esc_html_e( 'End Date', 'eventprime-event-calendar-management' ); ?>" max="<?php echo esc_attr($today); ?>"/>
```

### ⚫ XSS — `public/partials/themes/default/login-tpl.php:79` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/partials/themes/default/login-tpl.php
+++ b/public/partials/themes/default/login-tpl.php
@@ -79 +79 @@
+                        // FIX: esc_html( $_POST['user_name'] )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="text" name="user_name" required id="ep_login_user_name" class="ep-form-input ep-input-text ep-form-control" value="<?php echo ( ! empty( $_POST['user_name'] ) ) ? esc_attr( wp_unslash( $_POST['user_name'] ) ) : ''; ?>" />
```

### ⚫ XSS — `public/partials/themes/default/register-tpl.php:96` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/partials/themes/default/register-tpl.php
+++ b/public/partials/themes/default/register-tpl.php
@@ -96 +96 @@
+                            // FIX: esc_html( $_POST['user_name'] )   /* or esc_attr / wp_kses_post depending on context */
                             <input type="text" name="user_name" id="ep_register_user_name" class="ep-form-control ep-form-input ep-input-text" value="<?php echo ( ! empty( $_POST['user_name'] ) ) ? esc_attr( wp_unslash( $_POST['user_name'] ) ) : ''; ?>" <?php if( $args->register_username_mandatory == 1 ) { echo 'required="required"'; }?> />
```

### ⚫ XSS — `public/partials/themes/default/register-tpl.php:105` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/partials/themes/default/register-tpl.php
+++ b/public/partials/themes/default/register-tpl.php
@@ -105 +105 @@
+                        // FIX: esc_html( $_POST['email'] )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="email" name="email" required id="ep_register_email" class="ep-form-control ep-form-input ep-input-email" value="<?php echo ( ! empty( $_POST['email'] ) ) ? esc_attr( wp_unslash( $_POST['email'] ) ) : ''; ?>" />
```

---

```
======================================
Round Summary

Target:          eventprime-event-calendar-management
Version:         4.3.4.4
Finding:         deserialize via maybe_unserialize
Status:          likely_true_positive
Candidates:      11  FalsePositives(x-verified): 7
Root Cause:      $order_info = maybe_unserialize( get_post_meta( $booking_id, 'em_order_info', tr
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
