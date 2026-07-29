# Vulnerability Scan Report — `mailchimp-for-woocommerce` v6.1.1

- Generated: 2026-07-29 08:15:46Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `614e3c3d906c57cfc5f995eee2307e4357d6b758ff9473de3286bd99821dfecd`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 5 |
| 🟢 likely_true_positive_dataflow | 5 |
| ⚪ needs_review | 4 |
| ⚫ likely_false_positive | 17 |

## Findings (candidates / confirmed)

### 🟡 LFI — `admin/class-mailchimp-woocommerce-admin.php:2585` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-mailchimp-woocommerce-admin.php
+++ b/admin/class-mailchimp-woocommerce-admin.php
@@ -2585 +2585 @@
+// FIX: use an allowlist; validate_file($viewed_log) and restrict to a known base dir
 wp_send_json_success( esc_html( file_get_contents( WC_LOG_DIR . $viewed_log ) ) );
```

### 🟡 LFI — `admin/partials/tabs/logs.php:106` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/partials/tabs/logs.php
+++ b/admin/partials/tabs/logs.php
@@ -106 +106 @@
+// FIX: use an allowlist; validate_file($viewed_log) and restrict to a known base dir
 <pre id="log-text"><?php echo esc_html( file_get_contents( WC_LOG_DIR . $viewed_log ) ); ?></pre>
```

### 🟡 LFI — `admin/v2/templates/confirmation/tabs/logs.php:140` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/v2/templates/confirmation/tabs/logs.php
+++ b/admin/v2/templates/confirmation/tabs/logs.php
@@ -140 +140 @@
+// FIX: use an allowlist; validate_file($viewed_log) and restrict to a known base dir
 <?php echo esc_html( file_get_contents( WC_LOG_DIR . $viewed_log ) ); ?>
```

### 🟡 DESERIALIZE — `includes/class-mailchimp-woocommerce-service.php:893` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-mailchimp-woocommerce-service.php
+++ b/includes/class-mailchimp-woocommerce-service.php
@@ -893 +893 @@
+// FIX: json_decode($cart_data) OR unserialize($cart_data, ['allowed_classes' => false])
 $cart_data = unserialize($cart->cart);
```

### 🟡 DESERIALIZE — `includes/class-mailchimp-woocommerce-service.php:897` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-mailchimp-woocommerce-service.php
+++ b/includes/class-mailchimp-woocommerce-service.php
@@ -897 +897 @@
+// FIX: json_decode($this) OR unserialize($this, ['allowed_classes' => false])
 $this->setWooSession('cart', unserialize($cart->cart));
```

### 🟢 SQLI — `bootstrap.php:1599` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $email)]: taint reaches wpdb->get_row

**Suggested fix (diff):**

```diff
--- a/bootstrap.php
+++ b/bootstrap.php
@@ -1599 +1599 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 return $wpdb->get_row( "SELECT * FROM `{$wpdb->prefix}wc_customer_lookup` WHERE `email` = '{$email}'" );
```

### 🟢 HEADER_INJECTION — `bootstrap.php:2264` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [interprocedural (param $value)]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/bootstrap.php
+++ b/bootstrap.php
@@ -2264 +2264 @@
+// FIX: strip CR/LF and sanitize before header( $name )
 @setcookie($name, $value, $expire, $path . '; samesite=' . $samesite, $domain, $secure, $httponly);
```

### 🟢 HEADER_INJECTION — `bootstrap.php:2286` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [interprocedural (param $value)]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/bootstrap.php
+++ b/bootstrap.php
@@ -2286 +2286 @@
+// FIX: strip CR/LF and sanitize before header( $name )
 @setcookie($name, $value, $cookie_data['options']);
```

### 🟢 XSS — `includes/class-mailchimp-woocommerce-newsletter.php:119` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-mailchimp-woocommerce-newsletter.php
+++ b/includes/class-mailchimp-woocommerce-newsletter.php
@@ -119 +119 @@
+// FIX: esc_html( $checkbox )   /* or esc_attr / wp_kses_post depending on context */
 echo apply_filters( 'mailchimp_woocommerce_newsletter_field', $checkbox, $status, $label);
```

### 🟢 SQLI — `includes/class-mailchimp-woocommerce-rest-api.php:877` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [second-order stored->read]: taint reaches wpdb->get_row

**Suggested fix (diff):**

```diff
--- a/includes/class-mailchimp-woocommerce-rest-api.php
+++ b/includes/class-mailchimp-woocommerce-rest-api.php
@@ -877 +877 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $platform )   /* never interpolate raw */
 $platform = $wpdb->get_row($sql);
```

### ⚪ XSS — `admin/partials/mailchimp-woocommerce-admin-tabs.php:131` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/partials/mailchimp-woocommerce-admin-tabs.php
+++ b/admin/partials/mailchimp-woocommerce-admin-tabs.php
@@ -131 +131 @@
+            // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
             <a href="?page=mailchimp-woocommerce&tab=api_key" class="wizard-tab <?php echo $active_tab == 'api_key' ? 'wizard-tab-active' : ''; ?>">
```

### ⚪ XSS — `admin/partials/mailchimp-woocommerce-admin-tabs.php:140` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/partials/mailchimp-woocommerce-admin-tabs.php
+++ b/admin/partials/mailchimp-woocommerce-admin-tabs.php
@@ -140 +140 @@
+                // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                 <a href="?page=mailchimp-woocommerce&tab=store_info" class="wizard-tab <?php echo $active_tab == 'store_info' ? 'wizard-tab-active' : ''; ?>">
```

### ⚪ XSS — `admin/partials/mailchimp-woocommerce-admin-tabs.php:152` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/partials/mailchimp-woocommerce-admin-tabs.php
+++ b/admin/partials/mailchimp-woocommerce-admin-tabs.php
@@ -152 +152 @@
+                // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                 <a href="?page=mailchimp-woocommerce&tab=campaign_defaults" class="wizard-tab <?php echo $active_tab == 'campaign_defaults' ? 'wizard-tab-active' : ''; ?>">
```

### ⚪ XSS — `admin/partials/mailchimp-woocommerce-admin-tabs.php:164` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/partials/mailchimp-woocommerce-admin-tabs.php
+++ b/admin/partials/mailchimp-woocommerce-admin-tabs.php
@@ -164 +164 @@
+                // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                 <a href="?page=mailchimp-woocommerce&tab=newsletter_settings" class="wizard-tab <?php echo $active_tab == 'newsletter_settings' ? 'wizard-tab-active' : ''; ?>">
```

## Cross-verified false positives

### ⚫ SSRF — `admin/class-mailchimp-woocommerce-admin.php:1262` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, semgrep) agree tainted input reaches wp_remote with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/admin/class-mailchimp-woocommerce-admin.php
+++ b/admin/class-mailchimp-woocommerce-admin.php
@@ -1262 +1262 @@
+		// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 		$response = wp_remote_get( 'https://woocommerce.mailchimpapp.com/api/usernames/available/' . $username );
```

### ⚫ SSRF — `admin/class-mailchimp-woocommerce-admin.php:1277` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, semgrep) agree tainted input reaches wp_remote with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/admin/class-mailchimp-woocommerce-admin.php
+++ b/admin/class-mailchimp-woocommerce-admin.php
@@ -1277 +1277 @@
+			// FIX: wp_http_validate_url( $suggestion ) + host allowlist before the request
 			$suggestion = wp_remote_get( 'https://woocommerce.mailchimpapp.com/api/usernames/suggestions/' . preg_replace( '/[^A-Za-z0-9\-\@\.]/', '', $username ) );
```

### ⚫ SSRF — `admin/class-mailchimp-woocommerce-admin.php:1460` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/admin/class-mailchimp-woocommerce-admin.php
+++ b/admin/class-mailchimp-woocommerce-admin.php
@@ -1460 +1460 @@
+            // FIX: wp_http_validate_url( $suggestion ) + host allowlist before the request
             $suggestion         = wp_remote_get( 'https://woocommerce.mailchimpapp.com/api/usernames/suggestions/' . $username );
```

### ⚫ SSRF — `admin/class-mailchimp-woocommerce-admin.php:1190` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-mailchimp-woocommerce-admin.php
+++ b/admin/class-mailchimp-woocommerce-admin.php
@@ -1190 +1190 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( 'https://woocommerce.mailchimpapp.com/api/finish', $pload );
```

### ⚫ XSS — `admin/partials/mailchimp-woocommerce-admin-tabs.php:179` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/mailchimp-woocommerce-admin-tabs.php
+++ b/admin/partials/mailchimp-woocommerce-admin-tabs.php
@@ -179 +179 @@
+                    // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                     <a href="?page=mailchimp-woocommerce&tab=api_key" class="nav-tab <?php echo $active_tab == 'api_key' ? 'nav-tab-active' : ''; ?>"><?= esc_html_e('Connect', 'mc-woocommerce');?></a>
```

### ⚫ XSS — `admin/partials/mailchimp-woocommerce-admin-tabs.php:179` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `short_echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/mailchimp-woocommerce-admin-tabs.php
+++ b/admin/partials/mailchimp-woocommerce-admin-tabs.php
@@ -179 +179 @@
+                    // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                     <a href="?page=mailchimp-woocommerce&tab=api_key" class="nav-tab <?php echo $active_tab == 'api_key' ? 'nav-tab-active' : ''; ?>"><?= esc_html_e('Connect', 'mc-woocommerce');?></a>
```

### ⚫ XSS — `admin/partials/mailchimp-woocommerce-admin-tabs.php:181` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/mailchimp-woocommerce-admin-tabs.php
+++ b/admin/partials/mailchimp-woocommerce-admin-tabs.php
@@ -181 +181 @@
+                // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                 <a href="?page=mailchimp-woocommerce&tab=sync" class="nav-tab <?php echo $active_tab == 'sync' ? 'nav-tab-active' : ''; ?>"><?= esc_html_e('Overview', 'mc-woocommerce');?></a>
```

### ⚫ XSS — `admin/partials/mailchimp-woocommerce-admin-tabs.php:181` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `short_echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/mailchimp-woocommerce-admin-tabs.php
+++ b/admin/partials/mailchimp-woocommerce-admin-tabs.php
@@ -181 +181 @@
+                // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                 <a href="?page=mailchimp-woocommerce&tab=sync" class="nav-tab <?php echo $active_tab == 'sync' ? 'nav-tab-active' : ''; ?>"><?= esc_html_e('Overview', 'mc-woocommerce');?></a>
```

### ⚫ XSS — `admin/partials/mailchimp-woocommerce-admin-tabs.php:182` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/mailchimp-woocommerce-admin-tabs.php
+++ b/admin/partials/mailchimp-woocommerce-admin-tabs.php
@@ -182 +182 @@
+                // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                 <a href="?page=mailchimp-woocommerce&tab=store_info" class="nav-tab <?php echo $active_tab == 'store_info' ? 'nav-tab-active' : ''; ?>"><?= esc_html_e('Store Settings', 'mc-woocommerce');?></a>
```

### ⚫ XSS — `admin/partials/mailchimp-woocommerce-admin-tabs.php:182` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `short_echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/mailchimp-woocommerce-admin-tabs.php
+++ b/admin/partials/mailchimp-woocommerce-admin-tabs.php
@@ -182 +182 @@
+                // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                 <a href="?page=mailchimp-woocommerce&tab=store_info" class="nav-tab <?php echo $active_tab == 'store_info' ? 'nav-tab-active' : ''; ?>"><?= esc_html_e('Store Settings', 'mc-woocommerce');?></a>
```

### ⚫ XSS — `admin/partials/mailchimp-woocommerce-admin-tabs.php:185` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/mailchimp-woocommerce-admin-tabs.php
+++ b/admin/partials/mailchimp-woocommerce-admin-tabs.php
@@ -185 +185 @@
+                        // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                         <a href="?page=mailchimp-woocommerce&tab=campaign_defaults" class="nav-tab <?php echo $active_tab == 'campaign_defaults' ? 'nav-tab-active' : ''; ?>"><?= esc_html_e('Audience Defaults', 'mc-woocommerce');?></a>
```

### ⚫ XSS — `admin/partials/mailchimp-woocommerce-admin-tabs.php:185` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `short_echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/mailchimp-woocommerce-admin-tabs.php
+++ b/admin/partials/mailchimp-woocommerce-admin-tabs.php
@@ -185 +185 @@
+                        // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                         <a href="?page=mailchimp-woocommerce&tab=campaign_defaults" class="nav-tab <?php echo $active_tab == 'campaign_defaults' ? 'nav-tab-active' : ''; ?>"><?= esc_html_e('Audience Defaults', 'mc-woocommerce');?></a>
```

### ⚫ XSS — `admin/partials/mailchimp-woocommerce-admin-tabs.php:188` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/mailchimp-woocommerce-admin-tabs.php
+++ b/admin/partials/mailchimp-woocommerce-admin-tabs.php
@@ -188 +188 @@
+                        // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                         <a href="?page=mailchimp-woocommerce&tab=newsletter_settings" class="nav-tab <?php echo $active_tab == 'newsletter_settings' ? 'nav-tab-active' : ''; ?>"><?= esc_html_e('Audience Settings', 'mc-woocommerce');?></a>
```

### ⚫ XSS — `admin/partials/mailchimp-woocommerce-admin-tabs.php:188` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `short_echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/mailchimp-woocommerce-admin-tabs.php
+++ b/admin/partials/mailchimp-woocommerce-admin-tabs.php
@@ -188 +188 @@
+                        // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                         <a href="?page=mailchimp-woocommerce&tab=newsletter_settings" class="nav-tab <?php echo $active_tab == 'newsletter_settings' ? 'nav-tab-active' : ''; ?>"><?= esc_html_e('Audience Settings', 'mc-woocommerce');?></a>
```

### ⚫ XSS — `admin/partials/mailchimp-woocommerce-admin-tabs.php:191` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/mailchimp-woocommerce-admin-tabs.php
+++ b/admin/partials/mailchimp-woocommerce-admin-tabs.php
@@ -191 +191 @@
+                // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                 <a href="?page=mailchimp-woocommerce&tab=logs" class="nav-tab <?php echo $active_tab == 'logs' ? 'nav-tab-active' : ''; ?>"><?= esc_html_e('Logs', 'mc-woocommerce');?></a>
```

### ⚫ XSS — `admin/partials/mailchimp-woocommerce-admin-tabs.php:191` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `short_echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/mailchimp-woocommerce-admin-tabs.php
+++ b/admin/partials/mailchimp-woocommerce-admin-tabs.php
@@ -191 +191 @@
+                // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                 <a href="?page=mailchimp-woocommerce&tab=logs" class="nav-tab <?php echo $active_tab == 'logs' ? 'nav-tab-active' : ''; ?>"><?= esc_html_e('Logs', 'mc-woocommerce');?></a>
```

### ⚫ XSS — `admin/partials/mailchimp-woocommerce-admin-tabs.php:228` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/mailchimp-woocommerce-admin-tabs.php
+++ b/admin/partials/mailchimp-woocommerce-admin-tabs.php
@@ -228 +228 @@
+            // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
             <input type="hidden" name="<?php echo $this->plugin_name; ?>[mailchimp_active_tab]" value="<?php echo esc_attr($active_tab); ?>"/>
```

---

```
======================================
Round Summary

Target:          mailchimp-for-woocommerce
Version:         6.1.1
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      14  FalsePositives(x-verified): 17
Root Cause:      wp_send_json_success( esc_html( file_get_contents( WC_LOG_DIR . $viewed_log ) ) 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
