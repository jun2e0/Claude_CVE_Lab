# Vulnerability Scan Report — `hydra-booking` v1.2.2

- Generated: 2026-07-25 02:59:15Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `8cf93fe4b046d3c21ce43ae7f3fc21a2529075ebef96a2a90b5f87a97ed1c840`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |
| 🟣 authz_review | 11 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 60 |

## Findings (candidates / confirmed)

### 🟢 XSS — `admin/Controller/SettingsController.php:1386` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/Controller/SettingsController.php
+++ b/admin/Controller/SettingsController.php
@@ -1386 +1386 @@
+// FIX: esc_html( $shortcode )   /* or esc_attr / wp_kses_post depending on context */
 echo do_shortcode( $shortcode );
```

### 🟢 DESERIALIZE — `includes/license/HydraBookingBase.php:699` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [multi-hop]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/includes/license/HydraBookingBase.php
+++ b/includes/license/HydraBookingBase.php
@@ -699 +699 @@
+// FIX: json_decode($license_obj) OR unserialize($license_obj, ['allowed_classes' => false])
 $license_obj = unserialize( $serial_obj );
```

### ⚪ XSS — `admin/Controller/iCalendarController.php:253` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/Controller/iCalendarController.php
+++ b/admin/Controller/iCalendarController.php
@@ -253 +253 @@
+        // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
         echo $this->generate_ical($meeting_id);
```

### 🟣 BROKEN_ACCESS_CONTROL — `app/Shortcode/HydraBookingShortcode.php:28` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:tfhb_already_booked_times`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler tfhb_already_booked_times_callback() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['tfhb_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `app/Shortcode/HydraBookingShortcode.php:32` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:tfhb_meeting_form_submit`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler tfhb_meeting_form_submit_callback() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['tfhb_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `app/Shortcode/HydraBookingShortcode.php:36` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:tfhb_meeting_form_cencel`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler tfhb_meeting_form_cencel_callback() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['tfhb_cancel_'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `app/Shortcode/HydraBookingShortcode.php:41` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:tfhb_meeting_paypal_payment_confirmation`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler tfhb_meeting_paypal_payment_confirmation_callback() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['tfhb_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `app/Shortcode/HydraBookingShortcode.php:37` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tfhb_meeting_form_cencel`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax tfhb_meeting_form_cencel_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `app/Shortcode/HydraBookingShortcode.php:42` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tfhb_meeting_paypal_payment_confirmation`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax tfhb_meeting_paypal_payment_confirmation_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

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

## Cross-verified false positives

### ⚫ LFI — `admin/Controller/BookingController.php:273` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/BookingController.php
+++ b/admin/Controller/BookingController.php
@@ -273 +273 @@
-		$request = json_decode( file_get_contents( 'php://input' ), true ); 
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
+		$request = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `admin/Controller/BookingController.php:705` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [second-order stored->read]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/BookingController.php
+++ b/admin/Controller/BookingController.php
@@ -705 +705 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request    = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `admin/Controller/BookingController.php:820` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/BookingController.php
+++ b/admin/Controller/BookingController.php
@@ -820 +820 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request    = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `admin/Controller/BookingController.php:897` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/BookingController.php
+++ b/admin/Controller/BookingController.php
@@ -897 +897 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `admin/Controller/BookingController.php:992` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/BookingController.php
+++ b/admin/Controller/BookingController.php
@@ -992 +992 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request       = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `admin/Controller/BookingController.php:1081` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/BookingController.php
+++ b/admin/Controller/BookingController.php
@@ -1081 +1081 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `admin/Controller/BookingController.php:1140` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/BookingController.php
+++ b/admin/Controller/BookingController.php
@@ -1140 +1140 @@
-		$request = json_decode( file_get_contents( 'php://input' ), true ); 
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
+		$request = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `admin/Controller/BookingController.php:1199` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/BookingController.php
+++ b/admin/Controller/BookingController.php
@@ -1199 +1199 @@
-			$request = json_decode( file_get_contents( 'php://input' ), true ); 
+			// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
+			$request = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `admin/Controller/BookingController.php:1289` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/BookingController.php
+++ b/admin/Controller/BookingController.php
@@ -1289 +1289 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `admin/Controller/BookingController.php:1674` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/BookingController.php
+++ b/admin/Controller/BookingController.php
@@ -1674 +1674 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request       = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `admin/Controller/BookingController.php:1781` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/BookingController.php
+++ b/admin/Controller/BookingController.php
@@ -1781 +1781 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request       = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `admin/Controller/BookingController.php:1879` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/BookingController.php
+++ b/admin/Controller/BookingController.php
@@ -1879 +1879 @@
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

### ⚫ LFI — `admin/Controller/FrontendDashboard.php:255` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/FrontendDashboard.php
+++ b/admin/Controller/FrontendDashboard.php
@@ -255 +255 @@
+        // FIX: use an allowlist; validate_file($request) and restrict to a known base dir
         $request =  json_decode(file_get_contents('php://input'), true);
```

### ⚫ LFI — `admin/Controller/FrontendDashboard.php:290` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/FrontendDashboard.php
+++ b/admin/Controller/FrontendDashboard.php
@@ -290 +290 @@
+        // FIX: use an allowlist; validate_file($request) and restrict to a known base dir
         $request =  json_decode(file_get_contents('php://input'), true);
```

### ⚫ LFI — `admin/Controller/FrontendDashboard.php:360` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/FrontendDashboard.php
+++ b/admin/Controller/FrontendDashboard.php
@@ -360 +360 @@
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

### ⚫ LFI — `admin/Controller/HostsController.php:495` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/HostsController.php
+++ b/admin/Controller/HostsController.php
@@ -495 +495 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request = json_decode(file_get_contents('php://input'), true);
```

### ⚫ LFI — `admin/Controller/HostsController.php:562` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [second-order stored->read]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/HostsController.php
+++ b/admin/Controller/HostsController.php
@@ -562 +562 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request = json_decode(file_get_contents('php://input'), true);
```

### ⚫ LFI — `admin/Controller/HostsController.php:633` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [second-order stored->read]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/HostsController.php
+++ b/admin/Controller/HostsController.php
@@ -633 +633 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request = json_decode(file_get_contents('php://input'), true);
```

### ⚫ LFI — `admin/Controller/HostsController.php:838` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [second-order stored->read]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/HostsController.php
+++ b/admin/Controller/HostsController.php
@@ -838 +838 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request = json_decode(file_get_contents('php://input'), true);
```

### ⚫ LFI — `admin/Controller/HostsController.php:1039` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [second-order stored->read]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/HostsController.php
+++ b/admin/Controller/HostsController.php
@@ -1039 +1039 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request = json_decode(file_get_contents('php://input'), true);
```

### ⚫ LFI — `admin/Controller/HostsController.php:1058` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [second-order stored->read]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/HostsController.php
+++ b/admin/Controller/HostsController.php
@@ -1058 +1058 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request = json_decode(file_get_contents('php://input'), true);
```

### ⚫ LFI — `admin/Controller/HostsController.php:1107` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [second-order stored->read]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/HostsController.php
+++ b/admin/Controller/HostsController.php
@@ -1107 +1107 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request = json_decode(file_get_contents('php://input'), true);
```

### ⚫ LFI — `admin/Controller/HostsController.php:1128` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [second-order stored->read]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/HostsController.php
+++ b/admin/Controller/HostsController.php
@@ -1128 +1128 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request = json_decode(file_get_contents('php://input'), true);
```

### ⚫ LFI — `admin/Controller/HostsController.php:1267` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/HostsController.php
+++ b/admin/Controller/HostsController.php
@@ -1267 +1267 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request = json_decode(file_get_contents('php://input'), true);
```

### ⚫ LFI — `admin/Controller/ImportExport.php:122` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [second-order stored->read]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/ImportExport.php
+++ b/admin/Controller/ImportExport.php
@@ -122 +122 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `admin/Controller/ImportExport.php:219` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/ImportExport.php
+++ b/admin/Controller/ImportExport.php
@@ -219 +219 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `admin/Controller/ImportExport.php:448` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/ImportExport.php
+++ b/admin/Controller/ImportExport.php
@@ -448 +448 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `admin/Controller/ImportExport.php:540` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/ImportExport.php
+++ b/admin/Controller/ImportExport.php
@@ -540 +540 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `admin/Controller/MeetingController.php:294` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/MeetingController.php
+++ b/admin/Controller/MeetingController.php
@@ -294 +294 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request = json_decode(file_get_contents('php://input'), true);
```

### ⚫ LFI — `admin/Controller/MeetingController.php:384` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/MeetingController.php
+++ b/admin/Controller/MeetingController.php
@@ -384 +384 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request = json_decode(file_get_contents('php://input'), true);
```

### ⚫ LFI — `admin/Controller/MeetingController.php:492` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/MeetingController.php
+++ b/admin/Controller/MeetingController.php
@@ -492 +492 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request = json_decode(file_get_contents('php://input'), true);
```

### ⚫ LFI — `admin/Controller/MeetingController.php:602` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/MeetingController.php
+++ b/admin/Controller/MeetingController.php
@@ -602 +602 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request = json_decode(file_get_contents('php://input'), true);
```

### ⚫ LFI — `admin/Controller/MeetingController.php:679` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [second-order stored->read]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/MeetingController.php
+++ b/admin/Controller/MeetingController.php
@@ -679 +679 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request      = json_decode(file_get_contents('php://input'), true);
```

### ⚫ LFI — `admin/Controller/MeetingController.php:841` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/MeetingController.php
+++ b/admin/Controller/MeetingController.php
@@ -841 +841 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request = json_decode(file_get_contents('php://input'), true);
```

### ⚫ LFI — `admin/Controller/MeetingController.php:1365` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/MeetingController.php
+++ b/admin/Controller/MeetingController.php
@@ -1365 +1365 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request = json_decode(file_get_contents('php://input'), true);
```

### ⚫ LFI — `admin/Controller/MeetingController.php:1536` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/MeetingController.php
+++ b/admin/Controller/MeetingController.php
@@ -1536 +1536 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request = json_decode(file_get_contents('php://input'), true);
```

### ⚫ LFI — `admin/Controller/MeetingController.php:1934` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/MeetingController.php
+++ b/admin/Controller/MeetingController.php
@@ -1934 +1934 @@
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

### ⚫ LFI — `admin/Controller/SettingsController.php:241` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [second-order stored->read]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/SettingsController.php
+++ b/admin/Controller/SettingsController.php
@@ -241 +241 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request                = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `admin/Controller/SettingsController.php:357` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [second-order stored->read]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/SettingsController.php
+++ b/admin/Controller/SettingsController.php
@@ -357 +357 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request                     = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `admin/Controller/SettingsController.php:459` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [second-order stored->read]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/SettingsController.php
+++ b/admin/Controller/SettingsController.php
@@ -459 +459 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `admin/Controller/SettingsController.php:485` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [second-order stored->read]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/SettingsController.php
+++ b/admin/Controller/SettingsController.php
@@ -485 +485 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `admin/Controller/SettingsController.php:583` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [second-order stored->read]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/SettingsController.php
+++ b/admin/Controller/SettingsController.php
@@ -583 +583 @@
-		$request                    = json_decode( file_get_contents( 'php://input' ), true ); 
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
+		$request                    = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `admin/Controller/SettingsController.php:872` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/SettingsController.php
+++ b/admin/Controller/SettingsController.php
@@ -872 +872 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `admin/Controller/SettingsController.php:1067` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [second-order stored->read]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/SettingsController.php
+++ b/admin/Controller/SettingsController.php
@@ -1067 +1067 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `admin/Controller/SettingsController.php:1152` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [second-order stored->read]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/SettingsController.php
+++ b/admin/Controller/SettingsController.php
@@ -1152 +1152 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request              = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `admin/Controller/SettingsController.php:1242` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/SettingsController.php
+++ b/admin/Controller/SettingsController.php
@@ -1242 +1242 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `admin/Controller/SettingsController.php:1382` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/Controller/SettingsController.php
+++ b/admin/Controller/SettingsController.php
@@ -1382 +1382 @@
-		$request = json_decode( file_get_contents( 'php://input' ), true ); 
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
+		$request = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `admin/Controller/SetupWizard.php:70` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [second-order stored->read]: taint reaches file_get_contents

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

### ⚫ SSRF — `includes/services/Integrations/Telegram/Telegram.php:107` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [second-order stored->read]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/services/Integrations/Telegram/Telegram.php
+++ b/includes/services/Integrations/Telegram/Telegram.php
@@ -107 +107 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( $api_url, array(
```

### ⚫ LFI — `admin/Controller/BookingController.php:466` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/Controller/BookingController.php
+++ b/admin/Controller/BookingController.php
@@ -466 +466 @@
-		$request = json_decode( file_get_contents( 'php://input' ), true );  
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
+		$request = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `admin/Controller/BookingController.php:561` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/Controller/BookingController.php
+++ b/admin/Controller/BookingController.php
@@ -561 +561 @@
-		$request = json_decode( file_get_contents( 'php://input' ), true ); 
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
+		$request = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `admin/Controller/BookingController.php:594` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/Controller/BookingController.php
+++ b/admin/Controller/BookingController.php
@@ -594 +594 @@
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

---

```
======================================
Round Summary

Target:          hydra-booking
Version:         1.2.2
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      14  FalsePositives(x-verified): 60
Root Cause:      echo do_shortcode( $shortcode );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
