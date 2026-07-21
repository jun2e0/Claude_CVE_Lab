# Vulnerability Scan Report — `salon-booking-system` v10.30.33

- Generated: 2026-07-20 14:55:05Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6f21b94ee57cda284ab15bc41dbcb11cbff8d7d20bc5fe5fc7ae606106243aed`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 9 |
| 🟡 likely_true_positive_semgrep | 8 |
| 🟢 likely_true_positive_dataflow | 5 |
| 🟣 authz_review | 3 |
| ⚪ needs_review | 4 |
| ⚫ likely_false_positive | 9 |

## Findings (candidates / confirmed)

### 🟠 LFI — `src/SLB_API/Helper/RequestHelper.php:86` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/SLB_API/Helper/RequestHelper.php
+++ b/src/SLB_API/Helper/RequestHelper.php
@@ -86 +86 @@
+		// FIX: use an allowlist; validate_file($raw) and restrict to a known base dir
 		$raw = file_get_contents('php://input');
```

### 🟠 LFI — `src/SLB_API_Mobile/Helper/RequestHelper.php:85` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/SLB_API_Mobile/Helper/RequestHelper.php
+++ b/src/SLB_API_Mobile/Helper/RequestHelper.php
@@ -85 +85 @@
+		// FIX: use an allowlist; validate_file($raw) and restrict to a known base dir
 		$raw = file_get_contents('php://input');
```

### 🟠 FILE_UPLOAD — `src/SLN/Action/Ajax/AbstractImport.php:60` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches move_uploaded_file with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/src/SLN/Action/Ajax/AbstractImport.php
+++ b/src/SLN/Action/Ajax/AbstractImport.php
@@ -60 +60 @@
+        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
         $moved = move_uploaded_file(  $_FILES['file']['tmp_name'] , $filename);
```

### 🟠 FILE_UPLOAD — `src/SLN/Action/Ajax/ImportBookings.php:49` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches move_uploaded_file with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/src/SLN/Action/Ajax/ImportBookings.php
+++ b/src/SLN/Action/Ajax/ImportBookings.php
@@ -49 +49 @@
+        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
         $moved = move_uploaded_file($_FILES['file']['tmp_name'], $filename);
```

### 🟠 XSS — `src/SLN/Shortcode/Salon/AttendantStep.php:9` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/src/SLN/Shortcode/Salon/AttendantStep.php
+++ b/src/SLN/Shortcode/Salon/AttendantStep.php
@@ -9 +9 @@
+        // FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
         SLN_Plugin::addLog('[AttendantStep] RAW $_POST sln data: ' . print_r(isset($_POST['sln']) ? $_POST['sln'] : 'NOT SET', true));
```

### 🟠 XSS — `src/SLN/Shortcode/Salon/ServicesStep.php:35` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** auth
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/src/SLN/Shortcode/Salon/ServicesStep.php
+++ b/src/SLN/Shortcode/Salon/ServicesStep.php
@@ -35 +35 @@
+        // FIX: esc_html( $_REQUEST )   /* or esc_attr / wp_kses_post depending on context */
         SLN_Plugin::addLog('[ServicesStep] RAW $_REQUEST sln data: ' . print_r(isset($_REQUEST['sln']) ? $_REQUEST['sln'] : 'NOT SET', true));
```

### 🟠 XSS — `src/SLN/Shortcode/Salon/ServicesStep.php:42` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** auth
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/src/SLN/Shortcode/Salon/ServicesStep.php
+++ b/src/SLN/Shortcode/Salon/ServicesStep.php
@@ -42 +42 @@
+        // FIX: esc_html( $values )   /* or esc_attr / wp_kses_post depending on context */
         SLN_Plugin::addLog('[ServicesStep] Parsed services: ' . print_r($values, true));
```

### 🟠 XSS — `views/metabox/_booking_head.php:18` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/views/metabox/_booking_head.php
+++ b/views/metabox/_booking_head.php
@@ -18 +18 @@
+                // FIX: esc_html( $_GET['post'] )   /* or esc_attr / wp_kses_post depending on context */
                 console.log(<?php echo get_post($_GET['post'])->post_author ?>);
```

### 🟠 XSS — `views/metabox/_booking_head.php:19` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/views/metabox/_booking_head.php
+++ b/views/metabox/_booking_head.php
@@ -19 +19 @@
+                // FIX: esc_html( $_GET['post'] )   /* or esc_attr / wp_kses_post depending on context */
                 jQuery('#post_author').val(<?php echo get_post($_GET['post'])->post_author ?>);
```

### 🟡 XSS — `sln-booking-debug.php:678` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/sln-booking-debug.php
+++ b/sln-booking-debug.php
@@ -678 +678 @@
+// FIX: esc_html( $results )   /* or esc_attr / wp_kses_post depending on context */
 echo '<h2 style="color: var(--success);">✅ Found ' . count($results) . ' Booking(s) for Email: ' . esc_html($customer_email) . '</h2>';
```

### 🟡 XSS — `sln-booking-debug.php:883` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/sln-booking-debug.php
+++ b/sln-booking-debug.php
@@ -883 +883 @@
+// FIX: esc_html( $log_display )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div class="log-output">' . $log_display . '</div>';
```

### 🟡 XSS — `sln-server-diagnostic.php:296` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/sln-server-diagnostic.php
+++ b/sln-server-diagnostic.php
@@ -296 +296 @@
+// FIX: esc_html( $_SERVER['SERVER_SOFTWARE'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><?php echo isset($_SERVER['SERVER_SOFTWARE']) ? $_SERVER['SERVER_SOFTWARE'] : 'Unknown'; ?></td>
```

### 🟡 SQLI — `src/SLB_API/Controller/Bookings_Controller.php:423` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/SLB_API/Controller/Bookings_Controller.php
+++ b/src/SLB_API/Controller/Bookings_Controller.php
@@ -423 +423 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->get_results("
```

### 🟡 SQLI — `src/SLB_API_Mobile/Controller/Bookings_Controller.php:327` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/SLB_API_Mobile/Controller/Bookings_Controller.php
+++ b/src/SLB_API_Mobile/Controller/Bookings_Controller.php
@@ -327 +327 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->get_results("
```

### 🟡 DESERIALIZE — `src/SLN/Action/Ajax/CheckOverbooking.php:79` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/SLN/Action/Ajax/CheckOverbooking.php
+++ b/src/SLN/Action/Ajax/CheckOverbooking.php
@@ -79 +79 @@
+// FIX: json_decode($unserialized) OR unserialize($unserialized, ['allowed_classes' => false])
 $unserialized = @unserialize($booking_attendants);
```

### 🟡 SSRF — `src/SLN/Admin/Onboarding.php:350` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/SLN/Admin/Onboarding.php
+++ b/src/SLN/Admin/Onboarding.php
@@ -350 +350 @@
+// FIX: wp_http_validate_url( $input ) + host allowlist before the request
 wp_remote_post(
```

### 🟡 XSS — `src/SLN/Metabox/Booking.php:100` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/SLN/Metabox/Booking.php
+++ b/src/SLN/Metabox/Booking.php
@@ -100 +100 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 echo $this->getPlugin()->loadView(
```

### 🟢 HEADER_INJECTION — `src/SLB_API/Controller/Bookings_Controller.php:618` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/src/SLB_API/Controller/Bookings_Controller.php
+++ b/src/SLB_API/Controller/Bookings_Controller.php
@@ -618 +618 @@
+// FIX: strip CR/LF and sanitize before header( $response )
 $response->header( 'X-WP-Total', (int) $total );
```

### 🟢 HEADER_INJECTION — `src/SLB_API/Controller/Bookings_Controller.php:622` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/src/SLB_API/Controller/Bookings_Controller.php
+++ b/src/SLB_API/Controller/Bookings_Controller.php
@@ -622 +622 @@
+// FIX: strip CR/LF and sanitize before header( $response )
 $response->header( 'X-WP-TotalPages', (int) $max_pages );
```

### 🟢 HEADER_INJECTION — `src/SLB_API_Mobile/Controller/Bookings_Controller.php:562` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/src/SLB_API_Mobile/Controller/Bookings_Controller.php
+++ b/src/SLB_API_Mobile/Controller/Bookings_Controller.php
@@ -562 +562 @@
+// FIX: strip CR/LF and sanitize before header( $response )
 $response->header( 'X-WP-Total', (int) $total );
```

### 🟢 HEADER_INJECTION — `src/SLB_API_Mobile/Controller/Bookings_Controller.php:566` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/src/SLB_API_Mobile/Controller/Bookings_Controller.php
+++ b/src/SLB_API_Mobile/Controller/Bookings_Controller.php
@@ -566 +566 @@
+// FIX: strip CR/LF and sanitize before header( $response )
 $response->header( 'X-WP-TotalPages', (int) $max_pages );
```

### 🟢 OPEN_REDIRECT — `src/SLN/PostType/Abstract.php:99` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/src/SLN/PostType/Abstract.php
+++ b/src/SLN/PostType/Abstract.php
@@ -99 +99 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $post, home_url() ) )
 wp_redirect( add_query_arg( array( 'cloned' => 1, 'ids' => $post->ID), admin_url( 'post.php?action=edit&post=' . $new_id ) ) );
```

### ⚪ XSS — `views/shortcode/salon_services.php:37` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/shortcode/salon_services.php
+++ b/views/shortcode/salon_services.php
@@ -37 +37 @@
+		// FIX: esc_html( $loginTabActive )   /* or esc_attr / wp_kses_post depending on context */
 		<li class="sln-content__tabs__nav__item<?php echo $loginTabActive ? '' : ' current' ?>">
```

### ⚪ XSS — `views/shortcode/salon_services.php:42` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/shortcode/salon_services.php
+++ b/views/shortcode/salon_services.php
@@ -42 +42 @@
+		// FIX: esc_html( $loginTabActive )   /* or esc_attr / wp_kses_post depending on context */
 		<li class="sln-content__tabs__nav__item<?php echo $loginTabActive ? ' current' : '' ?>">
```

### ⚪ XSS — `views/shortcode/salon_services.php:49` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/shortcode/salon_services.php
+++ b/views/shortcode/salon_services.php
@@ -49 +49 @@
+	// FIX: esc_html( $loginTabActive )   /* or esc_attr / wp_kses_post depending on context */
 	<div id="sln-services-tab--book" class="tab-pane<?php echo $loginTabActive ? '' : ' active' ?>">
```

### ⚪ XSS — `views/shortcode/salon_services.php:99` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/shortcode/salon_services.php
+++ b/views/shortcode/salon_services.php
@@ -99 +99 @@
+	// FIX: esc_html( $loginTabActive )   /* or esc_attr / wp_kses_post depending on context */
 	<div id="sln-services-tab--login" class="tab-pane<?php echo $loginTabActive ? ' active' : '' ?>">
```

### 🟣 BROKEN_ACCESS_CONTROL — `src/SLN/Third/GoogleScope.php:89` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:startsynch`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax start_synch() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/SLN/Action/Ajax/CacheWarmer.php:23` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:sln_cache_warmer`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler execute() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/SLN/Action/Ajax/CacheWarmer.php:24` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sln_cache_warmer`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax execute() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `src/SLN/Third/GoogleScope.php:408` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/SLN/Third/GoogleScope.php
+++ b/src/SLN/Third/GoogleScope.php
@@ -408 +408 @@
+// FIX: wp_http_validate_url( $oauth_result ) + host allowlist before the request
 $oauth_result = wp_remote_post("https://accounts.google.com/o/oauth2/token", array(
```

### ⚫ SSRF — `src/SLN/Third/GoogleScope.php:431` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/SLN/Third/GoogleScope.php
+++ b/src/SLN/Third/GoogleScope.php
@@ -431 +431 @@
+// FIX: wp_http_validate_url( $idtoken_validation_result ) + host allowlist before the request
 $idtoken_validation_result = wp_remote_get('https://www.googleapis.com/oauth2/v1/tokeninfo?access_token=' . $oauth_access_token);
```

### ⚫ FILE_UPLOAD — `src/SLN/Action/Ajax/UploadFile.php:81` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/src/SLN/Action/Ajax/UploadFile.php
+++ b/src/SLN/Action/Ajax/UploadFile.php
@@ -81 +81 @@
+            // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
             $movefile = wp_handle_upload($tmp_file, $overrides);
```

### ⚫ XSS — `sln-booking-debug.php:314` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/sln-booking-debug.php
+++ b/sln-booking-debug.php
@@ -314 +314 @@
+                           // FIX: esc_html( $_POST['booking_id'] )   /* or esc_attr / wp_kses_post depending on context */
                            value="<?php echo isset($_POST['booking_id']) ? intval($_POST['booking_id']) : ''; ?>">
```

### ⚫ XSS — `sln-booking-debug.php:320` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/sln-booking-debug.php
+++ b/sln-booking-debug.php
@@ -320 +320 @@
+                           // FIX: esc_html( $_POST['customer_email'] )   /* or esc_attr / wp_kses_post depending on context */
                            value="<?php echo isset($_POST['customer_email']) ? esc_attr(sanitize_email($_POST['customer_email'])) : ''; ?>">
```

### ⚫ XSS — `views/admin/_calendar_render_day.php:101` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/_calendar_render_day.php
+++ b/views/admin/_calendar_render_day.php
@@ -101 +101 @@
+                                    // FIX: esc_html( $_GET['shop'] )   /* or esc_attr / wp_kses_post depending on context */
                                     data-shop-id="<?php echo intval(isset($_GET['shop']) ? $_GET['shop'] : 0); ?>"
```

### ⚫ XSS — `views/admin/utilities/settings_inpage_navbar.php:9` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/utilities/settings_inpage_navbar.php
+++ b/views/admin/utilities/settings_inpage_navbar.php
@@ -9 +9 @@
+		// FIX: esc_html( $_GET['tab'] )   /* or esc_attr / wp_kses_post depending on context */
 		<a href="#sln-nav-tab-wrapper" class="sln-inpage_navbar__currenttab <?php if (isset($_GET['tab'])) {echo 'sln-inpage_navbar__icon--' . esc_attr($_GET['tab']);}?>">
```

### ⚫ XSS — `views/shortcode/_forecast_form_actions.php:28` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/shortcode/_forecast_form_actions.php
+++ b/views/shortcode/_forecast_form_actions.php
@@ -28 +28 @@
+    // FIX: esc_html( $_GET['lang'] )   /* or esc_attr / wp_kses_post depending on context */
     echo '<input type="hidden" name="lang" value="' . esc_attr( sanitize_text_field( wp_unslash( $_GET['lang'] ) ) ) . '">';
```

### ⚫ XSS — `views/shortcode/_form_actions.php:36` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/shortcode/_form_actions.php
+++ b/views/shortcode/_form_actions.php
@@ -36 +36 @@
+    // FIX: esc_html( $_GET['lang'] )   /* or esc_attr / wp_kses_post depending on context */
     echo '<input type="hidden" name="lang" value="' . esc_attr(sanitize_text_field(wp_unslash($_GET['lang']))) . '">';
```

---

```
======================================
Round Summary

Target:          salon-booking-system
Version:         10.30.33
Finding:         lfi via file_get_contents
Status:          likely_true_positive
Candidates:      29  FalsePositives(x-verified): 9
Root Cause:      $raw = file_get_contents('php://input');
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
