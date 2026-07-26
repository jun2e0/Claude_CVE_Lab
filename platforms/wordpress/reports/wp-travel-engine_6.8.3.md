# Vulnerability Scan Report — `wp-travel-engine` v6.8.3

- Generated: 2026-07-26 04:13:14Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8bf7c70065ef80791337d8c599bb950c9b6d8a8b30bffc9bd14e10ff0ffd71ba`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 8 |
| 🟡 likely_true_positive_semgrep | 9 |
| 🟢 likely_true_positive_dataflow | 11 |
| 🔵 inconclusive_authgated | 5 |
| 🟣 authz_review | 2 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 28 |

## Findings (candidates / confirmed)

### 🟠 RCE — `includes/class-wp-travel-engine-order-meta.php:77` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/class-wp-travel-engine-order-meta.php
+++ b/includes/class-wp-travel-engine-order-meta.php
@@ -77 +77 @@
+					// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $meta_value ) + allowlist
 					$meta_value = ( isset( $args[ 'sanitize_callback' ] ) ) ? call_user_func( $args[ 'sanitize_callback' ], $_POST[ $meta_key ] ) : wte_clean( wp_unslash( $_POST[ $meta_key ] ) ); // phpcs:ignore
```

### 🟠 HEADER_INJECTION — `includes/classes/Core/Shortcodes/UserAccount.php:330` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/includes/classes/Core/Shortcodes/UserAccount.php
+++ b/includes/classes/Core/Shortcodes/UserAccount.php
@@ -330 +330 @@
+			// FIX: strip CR/LF and sanitize before header( $rp_cookie )
 			setcookie( $rp_cookie, $value, 0, $rp_path, \COOKIE_DOMAIN, is_ssl(), true );
```

### 🟠 HEADER_INJECTION — `includes/classes/Core/Shortcodes/UserAccount.php:332` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/includes/classes/Core/Shortcodes/UserAccount.php
+++ b/includes/classes/Core/Shortcodes/UserAccount.php
@@ -332 +332 @@
+			// FIX: strip CR/LF and sanitize before header( $rp_cookie )
 			setcookie( $rp_cookie, ' ', time() - \YEAR_IN_SECONDS, $rp_path, \COOKIE_DOMAIN, is_ssl(), true );
```

### 🟠 XSS — `includes/classes/Email/Email.php:237` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/classes/Email/Email.php
+++ b/includes/classes/Email/Email.php
@@ -237 +237 @@
+			// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 			echo $this->get_body();
```

### 🟠 HEADER_INJECTION — `includes/dashboard/class-wp-travel-engine-user-account.php:302` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/includes/dashboard/class-wp-travel-engine-user-account.php
+++ b/includes/dashboard/class-wp-travel-engine-user-account.php
@@ -302 +302 @@
+			// FIX: strip CR/LF and sanitize before header( $rp_cookie )
 			setcookie( $rp_cookie, $value, 0, $rp_path, \COOKIE_DOMAIN, is_ssl(), true );
```

### 🟠 HEADER_INJECTION — `includes/dashboard/class-wp-travel-engine-user-account.php:304` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/includes/dashboard/class-wp-travel-engine-user-account.php
+++ b/includes/dashboard/class-wp-travel-engine-user-account.php
@@ -304 +304 @@
+			// FIX: strip CR/LF and sanitize before header( $rp_cookie )
 			setcookie( $rp_cookie, ' ', time() - \YEAR_IN_SECONDS, $rp_path, \COOKIE_DOMAIN, is_ssl(), true );
```

### 🟠 RCE — `includes/tour-packages/packages.php:157` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [second-order stored->read]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/tour-packages/packages.php
+++ b/includes/tour-packages/packages.php
@@ -157 +157 @@
+									// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $posted_data[ $key ] ) + allowlist
 									$posted_data[ $key ] = call_user_func( $args['sanitize_callback'], wp_unslash( $_POST[ $key ] ) );
```

### 🟠 HEADER_INJECTION — `public/class-wp-travel-engine-public.php:106` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/public/class-wp-travel-engine-public.php
+++ b/public/class-wp-travel-engine-public.php
@@ -106 +106 @@
+			// FIX: strip CR/LF and sanitize before header( $_SERVER[ 'HTTP_REFERER' ] )
 			header( 'Location: ' . $_SERVER[ 'HTTP_REFERER' ] );
```

### 🟡 SSRF — `admin/plugin-updates/EDD_SL_Plugin_Updater.php:540` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/plugin-updates/EDD_SL_Plugin_Updater.php
+++ b/admin/plugin-updates/EDD_SL_Plugin_Updater.php
@@ -540 +540 @@
+// FIX: wp_http_validate_url( $request ) + host allowlist before the request
 $request    = wp_remote_post( $this->api_url, array( 'timeout' => 15, 'sslverify' => $verify_ssl, 'body' => $api_params ) );
```

### 🟡 DESERIALIZE — `admin/plugin-updates/EDD_SL_Plugin_Updater.php:547` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/plugin-updates/EDD_SL_Plugin_Updater.php
+++ b/admin/plugin-updates/EDD_SL_Plugin_Updater.php
@@ -547 +547 @@
+// FIX: json_decode($version_info) OR unserialize($version_info, ['allowed_classes' => false])
 $version_info->sections = maybe_unserialize( $version_info->sections );
```

### 🟡 SSRF — `admin/plugin-updates/extensions-update.php:171` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/plugin-updates/extensions-update.php
+++ b/admin/plugin-updates/extensions-update.php
@@ -171 +171 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

### 🟡 SSRF — `admin/plugin-updates/extensions-update.php:247` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/plugin-updates/extensions-update.php
+++ b/admin/plugin-updates/extensions-update.php
@@ -247 +247 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

### 🟡 XSS — `includes/classes/Core/Controllers/Ajax/AddTripInfo.php:73` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/classes/Core/Controllers/Ajax/AddTripInfo.php
+++ b/includes/classes/Core/Controllers/Ajax/AddTripInfo.php
@@ -73 +73 @@
+// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 echo $response; // phpcs:ignore
```

### 🟡 XSS — `includes/classes/Core/Controllers/Ajax/DownloadLog.php:168` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/classes/Core/Controllers/Ajax/DownloadLog.php
+++ b/includes/classes/Core/Controllers/Ajax/DownloadLog.php
@@ -168 +168 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 printf( // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### 🟡 XSS — `includes/classes/Modules/TripSearch.php:872` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/classes/Modules/TripSearch.php
+++ b/includes/classes/Modules/TripSearch.php
@@ -872 +872 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 printf(
```

### 🟡 XSS — `includes/classes/Modules/trip-search/class-wte-show-trip-results.php:283` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/classes/Modules/trip-search/class-wte-show-trip-results.php
+++ b/includes/classes/Modules/trip-search/class-wte-show-trip-results.php
@@ -283 +283 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo paginate_links(
```

### 🟡 XSS — `includes/helpers/helpers.php:1205` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/helpers/helpers.php
+++ b/includes/helpers/helpers.php
@@ -1205 +1205 @@
+// FIX: esc_html( $html )   /* or esc_attr / wp_kses_post depending on context */
 echo $html; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### 🟢 OPEN_REDIRECT — `includes/bookings/class-wte-process-booking-core.php:264` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [second-order stored->read]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/includes/bookings/class-wte-process-booking-core.php
+++ b/includes/bookings/class-wte-process-booking-core.php
@@ -264 +264 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $booking, home_url() ) )
 wp_redirect( self::get_thankyou_url( $booking->ID, $payment_id, 'payfast_enable' ) );
```

### 🟢 OPEN_REDIRECT — `includes/bookings/class-wte-process-booking-core.php:425` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [second-order stored->read]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/includes/bookings/class-wte-process-booking-core.php
+++ b/includes/bookings/class-wte-process-booking-core.php
@@ -425 +425 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $booking, home_url() ) )
 wp_redirect( self::get_thankyou_url( $booking->ID, $payment->ID, 'payu_enable' ) );
```

### 🟢 RCE — `includes/bookings/class-wte-process-booking-core.php:654` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/bookings/class-wte-process-booking-core.php
+++ b/includes/bookings/class-wte-process-booking-core.php
@@ -654 +654 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $payment_data ) + allowlist
 $payment_data = call_user_func( $payment_process[ $gateway ] );
```

### 🟢 XSS — `includes/class-wp-travel-engine-custom-shortcodes.php:343` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-wp-travel-engine-custom-shortcodes.php
+++ b/includes/class-wp-travel-engine-custom-shortcodes.php
@@ -343 +343 @@
+// FIX: esc_html( $iframe_html )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo wptravelengine_esc_iframe( $iframe_html ); ?>
```

### 🟢 XSS — `includes/class-wp-travel-engine-custom-shortcodes.php:353` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-wp-travel-engine-custom-shortcodes.php
+++ b/includes/class-wp-travel-engine-custom-shortcodes.php
@@ -353 +353 @@
+// FIX: esc_html( $iframe_html )   /* or esc_attr / wp_kses_post depending on context */
 echo wptravelengine_esc_iframe( $iframe_html );
```

### 🟢 LFI — `includes/classes/Core/Controllers/Ajax/LoadTabContent.php:51` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/classes/Core/Controllers/Ajax/LoadTabContent.php
+++ b/includes/classes/Core/Controllers/Ajax/LoadTabContent.php
@@ -51 +51 @@
+// FIX: use an allowlist; validate_file($content_path) and restrict to a known base dir
 include $content_path;
```

### 🟢 FILE_UPLOAD — `includes/classes/Core/Controllers/Ajax/UploadProfilePicture.php:62` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/includes/classes/Core/Controllers/Ajax/UploadProfilePicture.php
+++ b/includes/classes/Core/Controllers/Ajax/UploadProfilePicture.php
@@ -62 +62 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 if ( move_uploaded_file( $source, $img_file_location ) ) :
```

### 🟢 DESERIALIZE — `includes/classes/Core/Controllers/RestAPI/V2/TripPackages.php:134` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [multi-hop]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/includes/classes/Core/Controllers/RestAPI/V2/TripPackages.php
+++ b/includes/classes/Core/Controllers/RestAPI/V2/TripPackages.php
@@ -134 +134 @@
+// FIX: json_decode($_meta[ $key ]) OR unserialize($_meta[ $key ], ['allowed_classes' => false])
 $_meta[ $key ] = maybe_unserialize( $value[0] );
```

### 🟢 RCE — `includes/helpers/functions.php:1740` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $data)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/helpers/functions.php
+++ b/includes/helpers/functions.php
@@ -1740 +1740 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $schema['sanitize_callback'] ) + allowlist
 return call_user_func( $schema['sanitize_callback'], $data );
```

### 🟢 LFI — `includes/helpers/helpers-packages.php:34` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $trip_id)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/helpers/helpers-packages.php
+++ b/includes/helpers/helpers-packages.php
@@ -34 +34 @@
+// FIX: use an allowlist; validate_file($package_ids) and restrict to a known base dir
 'include'   => $package_ids,
```

### 🟢 XSS — `public/class-wp-travel-engine-template-hooks.php:1172` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/public/class-wp-travel-engine-template-hooks.php
+++ b/public/class-wp-travel-engine-template-hooks.php
@@ -1172 +1172 @@
+// FIX: esc_html( $enabled_expand_all )   /* or esc_attr / wp_kses_post depending on context */
 class="checkbox" <?php echo $enabled_expand_all != '' ? 'checked' : ''; ?>>
```

### 🔵 RCE — `includes/class-wte-ajax.php:323` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches call_user_func, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-wte-ajax.php
+++ b/includes/class-wte-ajax.php
@@ -323 +323 @@
+							// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $post_data ) + allowlist
 							$post_data = call_user_func( $args['sanitization_callback'], $_REQUEST );
```

### 🔵 RCE — `includes/class-wte-ajax.php:327` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches call_user_func, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-wte-ajax.php
+++ b/includes/class-wte-ajax.php
@@ -327 +327 @@
+						// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $args['callback'] ) + allowlist
 						call_user_func( $args['callback'], $post_data );
```

### 🔵 RCE — `includes/class-wte-ajax.php:356` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches call_user_func, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-wte-ajax.php
+++ b/includes/class-wte-ajax.php
@@ -356 +356 @@
+								// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $post_data ) + allowlist
 								$post_data = call_user_func( $args['sanitization_callback'], $_REQUEST );
```

### 🔵 RCE — `includes/class-wte-ajax.php:360` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches call_user_func, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-wte-ajax.php
+++ b/includes/class-wte-ajax.php
@@ -360 +360 @@
+							// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $args['callback'] ) + allowlist
 							call_user_func( $args['callback'], $post_data );
```

### 🔵 FILE_UPLOAD — `includes/classes/Helpers/Functions.php:148` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches move_uploaded_file, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/classes/Helpers/Functions.php
+++ b/includes/classes/Helpers/Functions.php
@@ -148 +148 @@
+				// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 				if ( move_uploaded_file( $source, $img_file_location ) ) :
```

### ⚪ XSS — `admin/plugin-updates/extensions-update.php:585` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/plugin-updates/extensions-update.php
+++ b/admin/plugin-updates/extensions-update.php
@@ -585 +585 @@
+					// FIX: esc_html( $table )   /* or esc_attr / wp_kses_post depending on context */
 					printf( $table, $message ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### ⚪ RCE — `includes/bookings/class-wte-process-booking-core.php:812` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/bookings/class-wte-process-booking-core.php
+++ b/includes/bookings/class-wte-process-booking-core.php
@@ -812 +812 @@
+		// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $callbacks[ $action ] ) + allowlist
 		call_user_func( $callbacks[ $action ], $payload );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wte-ajax.php:138` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wte_fxn_clone_trip_data`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler wte_fxn_clone_trip_data() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wte_clone_post_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wte-ajax.php:137` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wte_fxn_clone_trip_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wte_fxn_clone_trip_data() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `includes/classes/Abstracts/AjaxController.php:93` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/classes/Abstracts/AjaxController.php
+++ b/includes/classes/Abstracts/AjaxController.php
@@ -93 +93 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request->set_body( file_get_contents( 'php://input' ) );
```

### ⚫ LFI — `includes/classes/Helpers/Functions.php:27` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/classes/Helpers/Functions.php
+++ b/includes/classes/Helpers/Functions.php
@@ -27 +27 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request->set_body( file_get_contents( 'php://input' ) );
```

### ⚫ LFI — `includes/classes/PaymentGateways/StandardPaypal/IPNListener.php:314` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/classes/PaymentGateways/StandardPaypal/IPNListener.php
+++ b/includes/classes/PaymentGateways/StandardPaypal/IPNListener.php
@@ -314 +314 @@
+				// FIX: use an allowlist; validate_file($raw_post_data) and restrict to a known base dir
 				$raw_post_data = file_get_contents( 'php://input' );
```

### ⚫ LFI — `includes/helpers/functions.php:1046` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/helpers/functions.php
+++ b/includes/helpers/functions.php
@@ -1046 +1046 @@
+		// FIX: use an allowlist; validate_file($HTTP_RAW_POST_DATA) and restrict to a known base dir
 		$HTTP_RAW_POST_DATA = file_get_contents( 'php://input' );
```

### ⚫ OPEN_REDIRECT — `public/class-wp-travel-engine-public.php:106` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches header_location with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/public/class-wp-travel-engine-public.php
+++ b/public/class-wp-travel-engine-public.php
@@ -106 +106 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER[ 'HTTP_REFERER' ], home_url() ) )
 			header( 'Location: ' . $_SERVER[ 'HTTP_REFERER' ] );
```

### ⚫ XSS — `includes/classes/Core/Controllers/Ajax/UploadProfilePicture.php:69` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/classes/Core/Controllers/Ajax/UploadProfilePicture.php
+++ b/includes/classes/Core/Controllers/Ajax/UploadProfilePicture.php
@@ -69 +69 @@
+// FIX: esc_html( $file_array )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( $file_array );
```

### ⚫ XSS — `includes/lib/freemius/includes/fs-plugin-info-dialog.php:1067` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/lib/freemius/includes/fs-plugin-info-dialog.php
+++ b/includes/lib/freemius/includes/fs-plugin-info-dialog.php
@@ -1067 +1067 @@
+// FIX: esc_html( $_tab )   /* or esc_attr / wp_kses_post depending on context */
 echo "<div id='{$_tab}-title' class='{$_with_banner}'><div class='vignette'></div><h2>{$api->name}</h2></div>";
```

### ⚫ XSS — `includes/lib/freemius/includes/fs-plugin-info-dialog.php:1119` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/lib/freemius/includes/fs-plugin-info-dialog.php
+++ b/includes/lib/freemius/includes/fs-plugin-info-dialog.php
@@ -1119 +1119 @@
+// FIX: esc_html( $plan )   /* or esc_attr / wp_kses_post depending on context */
 " data-plan-id="<?php echo $plan->id; ?>">
```

### ⚫ XSS — `includes/lib/freemius/includes/fs-plugin-info-dialog.php:1176` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/lib/freemius/includes/fs-plugin-info-dialog.php
+++ b/includes/lib/freemius/includes/fs-plugin-info-dialog.php
@@ -1176 +1176 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 return '<?php printf( fs_text_x_inline( 'Billed %s', 'e.g. billed monthly', 'billed-x', $api->slug ), fs_text_x_inline( 'Monthly', 'as every month', 'monthly', $api->slug ) ); ?>';
```

### ⚫ XSS — `includes/lib/freemius/includes/fs-plugin-info-dialog.php:1180` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/lib/freemius/includes/fs-plugin-info-dialog.php
+++ b/includes/lib/freemius/includes/fs-plugin-info-dialog.php
@@ -1180 +1180 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 return '<?php printf( fs_text_x_inline( 'Billed %s', 'e.g. billed monthly', 'billed-x', $api->slug ), fs_text_x_inline( 'Once', 'as once a year', 'once', $api->slug ) ); ?>';
```

### ⚫ XSS — `includes/lib/freemius/includes/fs-plugin-info-dialog.php:1234` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/lib/freemius/includes/fs-plugin-info-dialog.php
+++ b/includes/lib/freemius/includes/fs-plugin-info-dialog.php
@@ -1234 +1234 @@
+// FIX: esc_html( $plan )   /* or esc_attr / wp_kses_post depending on context */
 var $plan = $('.plugin-information-pricing .fs-plan[data-plan-id=<?php echo $plan->id; ?>]');
```

### ⚫ XSS — `includes/lib/freemius/includes/fs-plugin-info-dialog.php:1265` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/lib/freemius/includes/fs-plugin-info-dialog.php
+++ b/includes/lib/freemius/includes/fs-plugin-info-dialog.php
@@ -1265 +1265 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 html = '<li><label><?php echo fs_esc_attr_x_inline( 'Price', 'noun', 'price', $api->slug ); ?>: ' + _formatPrice(pricing[0], billingCycle, false) + '</label></li>';
```

### ⚫ XSS — `includes/lib/freemius/includes/fs-plugin-info-dialog.php:1313` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/lib/freemius/includes/fs-plugin-info-dialog.php
+++ b/includes/lib/freemius/includes/fs-plugin-info-dialog.php
@@ -1313 +1313 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 printf(
```

### ⚫ XSS — `includes/lib/freemius/includes/fs-plugin-info-dialog.php:1323` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/lib/freemius/includes/fs-plugin-info-dialog.php
+++ b/includes/lib/freemius/includes/fs-plugin-info-dialog.php
@@ -1323 +1323 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo $this->get_actions_dropdown( $api, $plan ); ?>
```

### ⚫ XSS — `includes/lib/freemius/includes/fs-plugin-info-dialog.php:1332` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/lib/freemius/includes/fs-plugin-info-dialog.php
+++ b/includes/lib/freemius/includes/fs-plugin-info-dialog.php
@@ -1332 +1332 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 <i class="dashicons dashicons-yes"></i><?php printf( esc_html( fs_text_inline( 'After your free %s, pay as little as %s', 'after-x-pay-as-little-y', $api->slug ) ), $trial_period, '<var class="fs-price">' . $this->get_price_tag( $plan, $plan->pricing[0] ) . '</var>' ); ?>
```

### ⚫ XSS — `includes/lib/freemius/includes/class-freemius.php:25571` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/lib/freemius/includes/class-freemius.php
+++ b/includes/lib/freemius/includes/class-freemius.php
@@ -25571 +25571 @@
+		// FIX: esc_html( $tabs_html )   /* or esc_attr / wp_kses_post depending on context */
 		echo substr( trim( $tabs_html ), 0, - 6 );
```

### ⚫ XSS — `includes/lib/freemius/templates/contact.php:83` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/lib/freemius/templates/contact.php
+++ b/includes/lib/freemius/templates/contact.php
@@ -83 +83 @@
+					// FIX: esc_html( $query_params )   /* or esc_attr / wp_kses_post depending on context */
 					src = base_url + '/contact/?<?php echo http_build_query( $query_params ); ?>#' + encodeURIComponent(document.location.href),
```

### ⚫ XSS — `admin/class-wp-travel-engine-booking-export.php:2159` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-wp-travel-engine-booking-export.php
+++ b/admin/class-wp-travel-engine-booking-export.php
@@ -2159 +2159 @@
+										// FIX: esc_html( $_POST['wte_booking_range'] )   /* or esc_attr / wp_kses_post depending on context */
 										value="<?php echo esc_attr( isset( $_POST['wte_booking_range'] ) ? wp_unslash( $_POST['wte_booking_range'] ) : '' ); ?>"
```

### ⚫ XSS — `admin/plugin-updates/extensions-update.php:288` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/plugin-updates/extensions-update.php
+++ b/admin/plugin-updates/extensions-update.php
@@ -288 +288 @@
+						// FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
 						<p><?php echo esc_html( $message ); ?></p>
```

### ⚫ XSS — `includes/class-wp-travel-engine-archive-hooks.php:388` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wp-travel-engine-archive-hooks.php
+++ b/includes/class-wp-travel-engine-archive-hooks.php
@@ -388 +388 @@
+					// FIX: esc_html( $search_value )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="search" name="wte_search" id="wte_search" placeholder="<?php esc_html_e( 'Search', 'wp-travel-engine' ); ?>"<?php echo empty( $search_value ) ? '' : ' value="' . esc_attr( $search_value ) . '"'; ?>>
```

### ⚫ XSS — `includes/classes/Core/Controllers/Ajax/LoadGlobalSettings.php:40` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/classes/Core/Controllers/Ajax/LoadGlobalSettings.php
+++ b/includes/classes/Core/Controllers/Ajax/LoadGlobalSettings.php
@@ -40 +40 @@
+			// FIX: esc_html( $post_data['content_key'] )   /* or esc_attr / wp_kses_post depending on context */
 			<div class="wpte-tab-content <?php echo esc_attr( $post_data['content_key'] ?? '' ); ?>-content wpte-global-settngstab">
```

### ⚫ XSS — `includes/classes/Core/Controllers/Ajax/LoadGlobalSettings.php:111` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/classes/Core/Controllers/Ajax/LoadGlobalSettings.php
+++ b/includes/classes/Core/Controllers/Ajax/LoadGlobalSettings.php
@@ -111 +111 @@
+						// FIX: esc_html( $post_data['content_key'] )   /* or esc_attr / wp_kses_post depending on context */
 						<input data-tab="<?php echo esc_attr( $post_data['content_key'] ?? '' ); ?>"
```

### ⚫ XSS — `includes/classes/Modules/TripSearch.php:198` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/classes/Modules/TripSearch.php
+++ b/includes/classes/Modules/TripSearch.php
@@ -198 +198 @@
+			// FIX: esc_html( $args['label'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="text" data-value class="wpte__input" placeholder="<?php echo esc_attr( $args['label'] ); ?>" id="wte-duration-filter-input" />
```

### ⚫ XSS — `includes/classes/Modules/TripSearch.php:234` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/classes/Modules/TripSearch.php
+++ b/includes/classes/Modules/TripSearch.php
@@ -234 +234 @@
+			// FIX: esc_html( $args['label'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="text" class="wpte__input" data-value placeholder="<?php echo esc_attr( $args['label'] ); ?>" id="wte-price-filter-input" />
```

### ⚫ XSS — `includes/classes/Modules/trip-search/backward-compatibility.php:50` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/classes/Modules/trip-search/backward-compatibility.php
+++ b/includes/classes/Modules/trip-search/backward-compatibility.php
@@ -50 +50 @@
+						// FIX: esc_html( $_GET[ $name ] )   /* or esc_attr / wp_kses_post depending on context */
 						<input <?php echo isset( $_GET[ $name ] ) && ( $name_val && $term_slug === $_GET[ $name ] ) ? 'checked' : ''; // phpcs:ignore ?> type='checkbox' name='<?php esc_attr_e( $name, 'wp-travel-engine' ); ?>' class='<?php esc_attr_e( $name, 'wp-travel-engine' ); ?> wte-filter-item' value='<?php esc_attr_e( $term_slug, 'wp-travel-engine' ); ?>'>
```

### ⚫ XSS — `includes/classes/Modules/trip-search/class-wte-show-trip-results.php:213` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/classes/Modules/trip-search/class-wte-show-trip-results.php
+++ b/includes/classes/Modules/trip-search/class-wte-show-trip-results.php
@@ -213 +213 @@
+											// FIX: esc_html( $current_url )   /* or esc_attr / wp_kses_post depending on context */
 											<a href="<?php echo esc_url( add_query_arg( 'view_mode', 'grid', $current_url ) ); ?>">
```

### ⚫ XSS — `includes/classes/Modules/trip-search/class-wte-show-trip-results.php:218` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/classes/Modules/trip-search/class-wte-show-trip-results.php
+++ b/includes/classes/Modules/trip-search/class-wte-show-trip-results.php
@@ -218 +218 @@
+											// FIX: esc_html( $current_url )   /* or esc_attr / wp_kses_post depending on context */
 											<a href="<?php echo esc_url( add_query_arg( 'view_mode', 'list', $current_url ) ); ?>">
```

### ⚫ XSS — `includes/classes/Modules/trip-search/class-wte-show-trip-results.php:245` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/classes/Modules/trip-search/class-wte-show-trip-results.php
+++ b/includes/classes/Modules/trip-search/class-wte-show-trip-results.php
@@ -245 +245 @@
+											// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 											<option value="<?php echo esc_attr( $id ); ?>" <?php selected( $orderby, $id ); ?>><?php echo esc_html( $name ); ?></option>
```

---

```
======================================
Round Summary

Target:          wp-travel-engine
Version:         6.8.3
Finding:         rce via call_user_func
Status:          likely_true_positive
Candidates:      37  FalsePositives(x-verified): 28
Root Cause:      $meta_value = ( isset( $args[ 'sanitize_callback' ] ) ) ? call_user_func( $args[
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
