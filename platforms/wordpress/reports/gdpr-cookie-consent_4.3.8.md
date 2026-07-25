# Vulnerability Scan Report — `gdpr-cookie-consent` v4.3.8

- Generated: 2026-07-25 09:57:40Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1c409d079cde6764e79a71219a46739b5b29b44445fb4ba9b6be30966d5784df`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 12 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 13 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `admin/modules/cookie-scanner/classes/class-wpl-cookie-consent-cookie-scanner-ajax.php:243` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/modules/cookie-scanner/classes/class-wpl-cookie-consent-cookie-scanner-ajax.php
+++ b/admin/modules/cookie-scanner/classes/class-wpl-cookie-consent-cookie-scanner-ajax.php
@@ -243 +243 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

### 🟡 SQLI — `admin/modules/cookie-scanner/classes/class-wpl-cookie-consent-cookie-scanner-ajax.php:930` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/modules/cookie-scanner/classes/class-wpl-cookie-consent-cookie-scanner-ajax.php
+++ b/admin/modules/cookie-scanner/classes/class-wpl-cookie-consent-cookie-scanner-ajax.php
@@ -930 +930 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $total_rows )   /* never interpolate raw */
 $total_rows   = $wpdb->get_row( $sql1, ARRAY_A );
```

### 🟢 PATH_TRAVERSAL — `admin/class-gdpr-cookie-consent-admin.php:12290` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/admin/class-gdpr-cookie-consent-admin.php
+++ b/admin/class-gdpr-cookie-consent-admin.php
@@ -12290 +12290 @@
+// FIX: sanitize_file_name( basename( $file_path ) ) + base-dir containment check
 file_put_contents($file_path, $image_data);
```

### ⚪ LFI — `admin/class-gdpr-cookie-consent-admin.php:6250` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/class-gdpr-cookie-consent-admin.php
+++ b/admin/class-gdpr-cookie-consent-admin.php
@@ -6250 +6250 @@
+		// FIX: use an allowlist; validate_file($data) and restrict to a known base dir
 		$data = file_get_contents($url);
```

### 🟣 BROKEN_ACCESS_CONTROL — `gdpr-cookie-consent.php:267` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gdpr_complete_tour`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax gdpr_complete_tour() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-gdpr-cookie-consent-admin.php:123` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:set_default_test_banner_1`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax set_default_banner_1() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-gdpr-cookie-consent-admin.php:124` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:set_default_test_banner_2`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax set_default_banner_2() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-gdpr-cookie-consent-app-auth.php:69` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gdpr_save_free_trial_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax save_free_trial_data() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `public/modules/consent-logs/class-wpl-cookie-consent-consent-logs.php:57` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:gdpr_increase_page_view`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler wplcl_increase_page_view() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `public/modules/consent-logs/class-wpl-cookie-consent-consent-logs.php:59` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:gdpr_increase_ignore_rate`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler wplcl_increase_ignore_rate() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `public/modules/consent-logs/class-wpl-cookie-consent-consent-logs.php:62` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:gdpr_collect_abtesting_data_action`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler wplcl_collect_abtesting_data_action() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wpl_consent_logging_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `public/modules/consent-logs/class-wpl-cookie-consent-consent-logs.php:58` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gdpr_increase_page_view`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax wplcl_increase_page_view() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `public/modules/consent-logs/class-wpl-cookie-consent-consent-logs.php:60` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gdpr_increase_ignore_rate`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax wplcl_increase_ignore_rate() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `public/modules/consent-logs/class-wpl-cookie-consent-consent-logs.php:61` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gdpr_collect_abtesting_data_action`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wplcl_collect_abtesting_data_action() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `public/modules/script-blocker/class-wpl-cookie-consent-script-blocker.php:47` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpl_script_add`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax wpl_ajax_script_add() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/modules/cookie-scanner/classes/class-wpl-cookie-consent-cookie-scanner-ajax.php:49` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpl_get_gcm_status`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ajax_get_gcm_status() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ DESERIALIZE — `public/modules/consent-logs/class-wpl-cookie-consent-consent-logs.php:336` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/public/modules/consent-logs/class-wpl-cookie-consent-consent-logs.php
+++ b/public/modules/consent-logs/class-wpl-cookie-consent-consent-logs.php
@@ -336 +336 @@
+// FIX: json_decode($cookies) OR unserialize($cookies, ['allowed_classes' => false])
 $cookies             = unserialize($consent_details);
```

### ⚫ DESERIALIZE — `public/modules/consent-logs/class-wpl-cookie-consent-consent-logs.php:376` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/public/modules/consent-logs/class-wpl-cookie-consent-consent-logs.php
+++ b/public/modules/consent-logs/class-wpl-cookie-consent-consent-logs.php
@@ -376 +376 @@
+// FIX: json_decode($cookies) OR unserialize($cookies, ['allowed_classes' => false])
 $cookies             = unserialize($consent_details);
```

### ⚫ XSS — `admin/class-gdpr-cookie-consent-admin.php:1072` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-gdpr-cookie-consent-admin.php
+++ b/admin/class-gdpr-cookie-consent-admin.php
@@ -1072 +1072 @@
+								// FIX: esc_html( $body['body'] )   /* or esc_attr / wp_kses_post depending on context */
 								echo wp_kses_post( $body['body'] );
```

### ⚫ XSS — `admin/class-gdpr-cookie-consent-admin.php:4684` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-gdpr-cookie-consent-admin.php
+++ b/admin/class-gdpr-cookie-consent-admin.php
@@ -4684 +4684 @@
+												// FIX: esc_html( $template["settings_button"] )   /* or esc_attr / wp_kses_post depending on context */
 												<?php if($template["settings_button"]["is_on"] && $the_options['cookie_usage_for'] !== 'eprivacy') : ?><a style="<?php echo esc_attr( $settings_style_attr ); ?>">{{ settings_text }}</a><?php endif;?>
```

### ⚫ XSS — `admin/class-gdpr-cookie-consent-admin.php:4813` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-gdpr-cookie-consent-admin.php
+++ b/admin/class-gdpr-cookie-consent-admin.php
@@ -4813 +4813 @@
+												// FIX: esc_html( $template["settings_button"] )   /* or esc_attr / wp_kses_post depending on context */
 												<?php if($template["settings_button"]["is_on"] && $the_options['cookie_usage_for'] !== 'eprivacy') : ?><a style="<?php echo esc_attr( $settings_style_attr ); ?>">{{ settings_text }}</a><?php endif;?>
```

### ⚫ XSS — `admin/class-gdpr-cookie-consent-admin.php:7637` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-gdpr-cookie-consent-admin.php
+++ b/admin/class-gdpr-cookie-consent-admin.php
@@ -7637 +7637 @@
+				// FIX: esc_html( $the_options['button_accept_button_color'] )   /* or esc_attr / wp_kses_post depending on context */
 				background-color: <?php echo esc_attr( $the_options['button_accept_button_color'] ); ?> ;
```

### ⚫ XSS — `admin/class-gdpr-cookie-consent-admin.php:7724` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-gdpr-cookie-consent-admin.php
+++ b/admin/class-gdpr-cookie-consent-admin.php
@@ -7724 +7724 @@
+				// FIX: esc_html( $the_options['button_accept_button_color'] )   /* or esc_attr / wp_kses_post depending on context */
 				background-color: <?php echo esc_attr( $the_options['button_accept_button_color'] ); ?> ;
```

### ⚫ SQLI — `admin/class-gdpr-cookie-consent-admin.php:8738` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-gdpr-cookie-consent-admin.php
+++ b/admin/class-gdpr-cookie-consent-admin.php
@@ -8738 +8738 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $total_count )   /* never interpolate raw */
 		$total_count = !empty($params)? $wpdb->get_var($wpdb->prepare($count_query, $params)): $wpdb->get_var($count_query);
```

### ⚫ SQLI — `admin/class-gdpr-cookie-consent-admin.php:8788` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-gdpr-cookie-consent-admin.php
+++ b/admin/class-gdpr-cookie-consent-admin.php
@@ -8788 +8788 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $updated )   /* never interpolate raw */
 		$updated = $wpdb->query($wpdb->prepare($query, $ids));
```

### ⚫ SQLI — `admin/class-gdpr-cookie-consent-admin.php:8826` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-gdpr-cookie-consent-admin.php
+++ b/admin/class-gdpr-cookie-consent-admin.php
@@ -8826 +8826 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $deleted )   /* never interpolate raw */
 		$deleted = $wpdb->query($wpdb->prepare($query, $ids));
```

### ⚫ XSS — `admin/class-gdpr-cookie-consent-admin.php:10175` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-gdpr-cookie-consent-admin.php
+++ b/admin/class-gdpr-cookie-consent-admin.php
@@ -10175 +10175 @@
+				// FIX: esc_html( $the_options['button_accept_button_color'] )   /* or esc_attr / wp_kses_post depending on context */
 				background-color: <?php echo esc_attr( $the_options['button_accept_button_color'] ); ?> ;
```

### ⚫ SQLI — `admin/class-gdpr-cookie-consent-admin.php:11107` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-gdpr-cookie-consent-admin.php
+++ b/admin/class-gdpr-cookie-consent-admin.php
@@ -11107 +11107 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $advanced_scripts )   /* never interpolate raw */
 		$advanced_scripts = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM `{$advanced_scripts_table}`" ), ARRAY_A );
```

### ⚫ XSS — `admin/partials/gdpr-cookie-consent-admin-display.php:50` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/gdpr-cookie-consent-admin-display.php
+++ b/admin/partials/gdpr-cookie-consent-admin-display.php
@@ -50 +50 @@
+			// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo esc_url_raw( wp_unslash( $_SERVER['REQUEST_URI'] ) );}
```

---

```
======================================
Round Summary

Target:          gdpr-cookie-consent
Version:         4.3.8
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      16  FalsePositives(x-verified): 13
Root Cause:      $response = wp_remote_post(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
