# Vulnerability Scan Report — `hydra-booking` v1.2.5

- Generated: 2026-09-08 22:35:08Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5be129de32fb97209a76f50ee7d6b2321c6994fe2534c1f04a6457fc739138e1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 3 |
| 🔶 axis_review | 14 |
| 🟣 authz_review | 11 |
| 🧭 sweep_review | 3 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 11 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 59 |

> Knowledge base has 166 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟡 SSRF — `admin/Controller/NoticeController.php:34` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/Controller/NoticeController.php
+++ b/admin/Controller/NoticeController.php
@@ -34 +34 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post($api_url, [
```

### 🟡 SSRF — `admin/Controller/NoticeController.php:79` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/Controller/NoticeController.php
+++ b/admin/Controller/NoticeController.php
@@ -79 +79 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post($api_url, [
```

### 🟡 SSRF — `app/Shortcode/HydraBookingShortcode.php:1333` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/app/Shortcode/HydraBookingShortcode.php
+++ b/app/Shortcode/HydraBookingShortcode.php
@@ -1333 +1333 @@
+// FIX: wp_http_validate_url( $order_response ) + host allowlist before the request
 $order_response = wp_remote_get(
```

### 🟢 DESERIALIZE — `includes/license/HydraBookingBase.php:700` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [multi-hop]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/includes/license/HydraBookingBase.php
+++ b/includes/license/HydraBookingBase.php
@@ -700 +700 @@
+// FIX: json_decode($license_obj) OR unserialize($license_obj, ['allowed_classes' => false])
 $license_obj = unserialize( $serial_obj );
```

### ⚪ XSS — `admin/Controller/iCalendarController.php:258` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/Controller/iCalendarController.php
+++ b/admin/Controller/iCalendarController.php
@@ -258 +258 @@
+        // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
         echo $this->generate_ical($meeting_id);
```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/Controller/PromoNotice.php:78` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tf_black_friday_notice_dismiss_callback`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax tf_black_friday_notice_dismiss_callback() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/Controller/PromoNotice.php:99` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tfhb_promo_side_notice_dismiss_callback`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax tfhb_promo_side_notice_dismiss_callback() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/Controller/PromoNotice.php:114` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tfhb_dashboard_widget_dismiss`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ajax_dashboard_widget_dismiss() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `app/FrontendDashboard/Shortcode/Login.php:25` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:tfhb_sign_in`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler tfhb_sign_in_callback() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['tfhb_check_login_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `app/FrontendDashboard/Shortcode/Signup.php:32` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:tfhb_registration`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler tfhb_registration_callback() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['tfhb_check_reg_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `app/Shortcode/HydraBookingShortcode.php:31` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:tfhb_already_booked_times`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler tfhb_already_booked_times_callback() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['tfhb_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `app/Shortcode/HydraBookingShortcode.php:35` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:tfhb_meeting_form_submit`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler tfhb_meeting_form_submit_callback() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['tfhb_nonce', 'tfhb_reschedule_'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `app/Shortcode/HydraBookingShortcode.php:39` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:tfhb_meeting_form_cencel`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler tfhb_meeting_form_cencel_callback() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['tfhb_cancel_'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `app/Shortcode/HydraBookingShortcode.php:44` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:tfhb_meeting_paypal_payment_confirmation`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler tfhb_meeting_paypal_payment_confirmation_callback() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['tfhb_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `app/Shortcode/HydraBookingShortcode.php:40` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tfhb_meeting_form_cencel`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax tfhb_meeting_form_cencel_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `app/Shortcode/HydraBookingShortcode.php:45` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tfhb_meeting_paypal_payment_confirmation`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax tfhb_meeting_paypal_payment_confirmation_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `app/Content/Template/single-meeting.php:11` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=__tfhb_meeting_id)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/license/HydraBooking.php:26` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/license/HydraBooking.php:27` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/license/HydraBooking.php:38` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/license/HydraBooking.php:39` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `admin/Controller/iCalendarController.php:284` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_tfhb_ical_secret, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `admin/Controller/PromoNotice.php:477` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=tf_dismiss_admin_notice, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `admin/Controller/PromoNotice.php:479` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=tf_dismiss_admin_notice, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `admin/Controller/PromoNotice.php:547` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=tfhb_dismiss_post_notice, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `app/FrontendDashboard/Shortcode/Signup.php:326` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=first_name, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `app/FrontendDashboard/Shortcode/Signup.php:328` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=last_name, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `app/Shortcode/HydraBookingShortcode.php:1482` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `app/Shortcode/HydraBookingShortcode.php:316` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler tfhb_meeting_form_submit_callback is [PUBLIC | HIGH] with guard=tfhb_nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `app/Shortcode/HydraBookingShortcode.php:1211` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler tfhb_meeting_paypal_payment_confirmation_callback is [PUBLIC | HIGH] with guard=tfhb_nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `?:0` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `wp_ajax_nopriv_tfhb_forgot_password -> tfhb_forgot_password_callback`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** engine8 sweep: entry point wp_ajax_nopriv_tfhb_forgot_password reaches tfhb_forgot_password_callback() with NO authorization guard, and that path touches password/auth material. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `?:0` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `wp_ajax_nopriv_tfhb_sign_in -> tfhb_sign_in_callback`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** engine8 sweep: entry point wp_ajax_nopriv_tfhb_sign_in reaches tfhb_sign_in_callback() with NO authorization guard, and that path touches password/auth material. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `?:0` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `wp_ajax_nopriv_tfhb_registration -> tfhb_registration_callback`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** engine8 sweep: entry point wp_ajax_nopriv_tfhb_registration reaches tfhb_registration_callback() with NO authorization guard, and that path touches password/auth material. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `admin/Controller/BookingController.php:275` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/BookingController.php
+++ b/admin/Controller/BookingController.php
@@ -275 +275 @@
-		$request = json_decode( file_get_contents( 'php://input' ), true ); 
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
+		$request = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `admin/Controller/BookingController.php:707` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/BookingController.php
+++ b/admin/Controller/BookingController.php
@@ -707 +707 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request    = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `admin/Controller/BookingController.php:822` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/BookingController.php
+++ b/admin/Controller/BookingController.php
@@ -822 +822 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request    = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `admin/Controller/BookingController.php:911` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/BookingController.php
+++ b/admin/Controller/BookingController.php
@@ -911 +911 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `admin/Controller/BookingController.php:1015` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/BookingController.php
+++ b/admin/Controller/BookingController.php
@@ -1015 +1015 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request       = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `admin/Controller/BookingController.php:1104` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/BookingController.php
+++ b/admin/Controller/BookingController.php
@@ -1104 +1104 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `admin/Controller/BookingController.php:1163` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/BookingController.php
+++ b/admin/Controller/BookingController.php
@@ -1163 +1163 @@
-		$request = json_decode( file_get_contents( 'php://input' ), true ); 
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
+		$request = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `admin/Controller/BookingController.php:1222` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/BookingController.php
+++ b/admin/Controller/BookingController.php
@@ -1222 +1222 @@
-			$request = json_decode( file_get_contents( 'php://input' ), true ); 
+			// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
+			$request = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `admin/Controller/BookingController.php:1312` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/BookingController.php
+++ b/admin/Controller/BookingController.php
@@ -1312 +1312 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `admin/Controller/BookingController.php:1715` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/BookingController.php
+++ b/admin/Controller/BookingController.php
@@ -1715 +1715 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request       = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `admin/Controller/BookingController.php:1822` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/BookingController.php
+++ b/admin/Controller/BookingController.php
@@ -1822 +1822 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request       = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `admin/Controller/BookingController.php:1920` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/BookingController.php
+++ b/admin/Controller/BookingController.php
@@ -1920 +1920 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `admin/Controller/DashboardController.php:52` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/DashboardController.php
+++ b/admin/Controller/DashboardController.php
@@ -52 +52 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request   = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `admin/Controller/DashboardController.php:216` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/DashboardController.php
+++ b/admin/Controller/DashboardController.php
@@ -216 +216 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request       = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `admin/Controller/FrontendDashboard.php:145` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/FrontendDashboard.php
+++ b/admin/Controller/FrontendDashboard.php
@@ -145 +145 @@
+        // FIX: use an allowlist; validate_file($request) and restrict to a known base dir
         $request =  json_decode(file_get_contents('php://input'), true);
```

### ⚫ LFI — `admin/Controller/FrontendDashboard.php:202` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/FrontendDashboard.php
+++ b/admin/Controller/FrontendDashboard.php
@@ -202 +202 @@
+        // FIX: use an allowlist; validate_file($request) and restrict to a known base dir
         $request =  json_decode(file_get_contents('php://input'), true);
```

### ⚫ LFI — `admin/Controller/FrontendDashboard.php:256` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/FrontendDashboard.php
+++ b/admin/Controller/FrontendDashboard.php
@@ -256 +256 @@
+        // FIX: use an allowlist; validate_file($request) and restrict to a known base dir
         $request =  json_decode(file_get_contents('php://input'), true);
```

### ⚫ LFI — `admin/Controller/FrontendDashboard.php:291` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/FrontendDashboard.php
+++ b/admin/Controller/FrontendDashboard.php
@@ -291 +291 @@
+        // FIX: use an allowlist; validate_file($request) and restrict to a known base dir
         $request =  json_decode(file_get_contents('php://input'), true);
```

### ⚫ LFI — `admin/Controller/FrontendDashboard.php:376` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/FrontendDashboard.php
+++ b/admin/Controller/FrontendDashboard.php
@@ -376 +376 @@
+        // FIX: use an allowlist; validate_file($request) and restrict to a known base dir
         $request =  json_decode(file_get_contents('php://input'), true);
```

### ⚫ LFI — `admin/Controller/HostsController.php:378` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/HostsController.php
+++ b/admin/Controller/HostsController.php
@@ -378 +378 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request = json_decode(file_get_contents('php://input'), true);
```

### ⚫ LFI — `admin/Controller/HostsController.php:506` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/HostsController.php
+++ b/admin/Controller/HostsController.php
@@ -506 +506 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request = json_decode(file_get_contents('php://input'), true);
```

### ⚫ LFI — `admin/Controller/HostsController.php:583` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/HostsController.php
+++ b/admin/Controller/HostsController.php
@@ -583 +583 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request = json_decode(file_get_contents('php://input'), true);
```

### ⚫ LFI — `admin/Controller/HostsController.php:654` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/HostsController.php
+++ b/admin/Controller/HostsController.php
@@ -654 +654 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request = json_decode(file_get_contents('php://input'), true);
```

### ⚫ LFI — `admin/Controller/HostsController.php:879` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/HostsController.php
+++ b/admin/Controller/HostsController.php
@@ -879 +879 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request = json_decode(file_get_contents('php://input'), true);
```

### ⚫ LFI — `admin/Controller/HostsController.php:1101` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/HostsController.php
+++ b/admin/Controller/HostsController.php
@@ -1101 +1101 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request = json_decode(file_get_contents('php://input'), true);
```

### ⚫ LFI — `admin/Controller/HostsController.php:1130` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/HostsController.php
+++ b/admin/Controller/HostsController.php
@@ -1130 +1130 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request = json_decode(file_get_contents('php://input'), true);
```

### ⚫ LFI — `admin/Controller/HostsController.php:1198` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/HostsController.php
+++ b/admin/Controller/HostsController.php
@@ -1198 +1198 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request = json_decode(file_get_contents('php://input'), true);
```

### ⚫ LFI — `admin/Controller/HostsController.php:1219` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/HostsController.php
+++ b/admin/Controller/HostsController.php
@@ -1219 +1219 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request = json_decode(file_get_contents('php://input'), true);
```

### ⚫ LFI — `admin/Controller/HostsController.php:1385` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/HostsController.php
+++ b/admin/Controller/HostsController.php
@@ -1385 +1385 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request = json_decode(file_get_contents('php://input'), true);
```

### ⚫ LFI — `admin/Controller/MeetingController.php:319` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/MeetingController.php
+++ b/admin/Controller/MeetingController.php
@@ -319 +319 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request = json_decode(file_get_contents('php://input'), true);
```

### ⚫ LFI — `admin/Controller/MeetingController.php:409` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/MeetingController.php
+++ b/admin/Controller/MeetingController.php
@@ -409 +409 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request = json_decode(file_get_contents('php://input'), true);
```

### ⚫ LFI — `admin/Controller/MeetingController.php:535` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/MeetingController.php
+++ b/admin/Controller/MeetingController.php
@@ -535 +535 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request = json_decode(file_get_contents('php://input'), true);
```

### ⚫ LFI — `admin/Controller/MeetingController.php:664` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/MeetingController.php
+++ b/admin/Controller/MeetingController.php
@@ -664 +664 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request = json_decode(file_get_contents('php://input'), true);
```

### ⚫ LFI — `admin/Controller/MeetingController.php:741` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/MeetingController.php
+++ b/admin/Controller/MeetingController.php
@@ -741 +741 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request      = json_decode(file_get_contents('php://input'), true);
```

### ⚫ LFI — `admin/Controller/MeetingController.php:901` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/MeetingController.php
+++ b/admin/Controller/MeetingController.php
@@ -901 +901 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request = json_decode(file_get_contents('php://input'), true);
```

### ⚫ LFI — `admin/Controller/MeetingController.php:1446` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/MeetingController.php
+++ b/admin/Controller/MeetingController.php
@@ -1446 +1446 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request = json_decode(file_get_contents('php://input'), true);
```

### ⚫ LFI — `admin/Controller/MeetingController.php:1626` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/MeetingController.php
+++ b/admin/Controller/MeetingController.php
@@ -1626 +1626 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request = json_decode(file_get_contents('php://input'), true);
```

### ⚫ LFI — `admin/Controller/MeetingController.php:2026` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/MeetingController.php
+++ b/admin/Controller/MeetingController.php
@@ -2026 +2026 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request       = json_decode(file_get_contents('php://input'), true);
```

### ⚫ LFI — `admin/Controller/Notification.php:101` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/Notification.php
+++ b/admin/Controller/Notification.php
@@ -101 +101 @@
+        // FIX: use an allowlist; validate_file($request) and restrict to a known base dir
         $request = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `admin/Controller/SettingsController.php:242` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/SettingsController.php
+++ b/admin/Controller/SettingsController.php
@@ -242 +242 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request                = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `admin/Controller/SettingsController.php:361` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/SettingsController.php
+++ b/admin/Controller/SettingsController.php
@@ -361 +361 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request                     = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `admin/Controller/SettingsController.php:465` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/SettingsController.php
+++ b/admin/Controller/SettingsController.php
@@ -465 +465 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `admin/Controller/SettingsController.php:491` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/SettingsController.php
+++ b/admin/Controller/SettingsController.php
@@ -491 +491 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `admin/Controller/SettingsController.php:589` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/SettingsController.php
+++ b/admin/Controller/SettingsController.php
@@ -589 +589 @@
-		$request                    = json_decode( file_get_contents( 'php://input' ), true ); 
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
+		$request                    = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `admin/Controller/SettingsController.php:878` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/SettingsController.php
+++ b/admin/Controller/SettingsController.php
@@ -878 +878 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `admin/Controller/SettingsController.php:1076` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/SettingsController.php
+++ b/admin/Controller/SettingsController.php
@@ -1076 +1076 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `admin/Controller/SettingsController.php:1161` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/SettingsController.php
+++ b/admin/Controller/SettingsController.php
@@ -1161 +1161 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request              = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `admin/Controller/SettingsController.php:1251` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/SettingsController.php
+++ b/admin/Controller/SettingsController.php
@@ -1251 +1251 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `admin/Controller/SettingsController.php:1391` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/SettingsController.php
+++ b/admin/Controller/SettingsController.php
@@ -1391 +1391 @@
-		$request = json_decode( file_get_contents( 'php://input' ), true ); 
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
+		$request = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `admin/Controller/SetupWizard.php:70` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/SetupWizard.php
+++ b/admin/Controller/SetupWizard.php
@@ -70 +70 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `admin/Controller/licenseController.php:107` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/licenseController.php
+++ b/admin/Controller/licenseController.php
@@ -107 +107 @@
+        // FIX: use an allowlist; validate_file($request) and restrict to a known base dir
         $request = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ SSRF — `includes/services/Integrations/GoogleCalendar/GoogleCalendar.php:251` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/services/Integrations/GoogleCalendar/GoogleCalendar.php
+++ b/includes/services/Integrations/GoogleCalendar/GoogleCalendar.php
@@ -251 +251 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get($url, array('headers' => array('Authorization' => 'Bearer ' . $data['access_token'])));
```

### ⚫ LFI — `admin/Controller/BookingController.php:468` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/Controller/BookingController.php
+++ b/admin/Controller/BookingController.php
@@ -468 +468 @@
-		$request = json_decode( file_get_contents( 'php://input' ), true );  
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
+		$request = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `admin/Controller/BookingController.php:563` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/Controller/BookingController.php
+++ b/admin/Controller/BookingController.php
@@ -563 +563 @@
-		$request = json_decode( file_get_contents( 'php://input' ), true ); 
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
+		$request = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `admin/Controller/BookingController.php:596` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/Controller/BookingController.php
+++ b/admin/Controller/BookingController.php
@@ -596 +596 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `admin/Controller/HostsController.php:243` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/Controller/HostsController.php
+++ b/admin/Controller/HostsController.php
@@ -243 +243 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request = json_decode(file_get_contents('php://input'), true);
```

### ⚫ PHP_OBJECT_INJECTION — `includes/license/HydraBooking.php:65` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### ⚫ PHP_OBJECT_INJECTION — `includes/license/HydraBooking.php:150` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### ⚫ PHP_OBJECT_INJECTION — `includes/license/HydraBooking.php:151` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=HydraBooking_lic_email, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          hydra-booking
Version:         1.2.5
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      33  FalsePositives(x-verified): 59
Root Cause:      $response = wp_remote_post($api_url, [
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
