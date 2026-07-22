# Vulnerability Scan Report — `gamipress` v7.9.9.1

- Generated: 2026-07-22 08:10:34Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ce803219cffa56719440ab2ea9f42336e1ab96d7ecd0a14c4b90e9c844a528c8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟡 likely_true_positive_semgrep | 11 |
| 🟢 likely_true_positive_dataflow | 7 |
| 🔵 inconclusive_authgated | 5 |
| 🟣 authz_review | 15 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟠 XSS — `integrations/easy-digital-downloads/includes/ajax-functions.php:45` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/integrations/easy-digital-downloads/includes/ajax-functions.php
+++ b/integrations/easy-digital-downloads/includes/ajax-functions.php
@@ -45 +45 @@
+// FIX: esc_html( $output )   /* or esc_attr / wp_kses_post depending on context */
 echo $output;
```

### 🟠 XSS — `integrations/woocommerce/includes/ajax-functions.php:40` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/integrations/woocommerce/includes/ajax-functions.php
+++ b/integrations/woocommerce/includes/ajax-functions.php
@@ -40 +40 @@
+// FIX: esc_html( $output )   /* or esc_attr / wp_kses_post depending on context */
 echo $output;
```

### 🟡 SQLI — `includes/admin/tools/import-export-earnings.php:276` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/tools/import-export-earnings.php
+++ b/includes/admin/tools/import-export-earnings.php
@@ -276 +276 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $earnings )   /* never interpolate raw */
 $earnings = $wpdb->get_results(
```

### 🟡 SQLI — `includes/admin/tools/import-export-earnings.php:286` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/tools/import-export-earnings.php
+++ b/includes/admin/tools/import-export-earnings.php
@@ -286 +286 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $earnings )   /* never interpolate raw */
 $earnings = $wpdb->get_results( "SELECT * FROM {$user_earnings} AS ue WHERE {$where} ORDER BY ue.date DESC LIMIT {$offset}, {$limit}" );
```

### 🟡 SQLI — `includes/admin/tools/import-export-setup.php:286` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/tools/import-export-setup.php
+++ b/includes/admin/tools/import-export-setup.php
@@ -286 +286 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $post_metas )   /* never interpolate raw */
 $post_metas = $wpdb->get_results( "SELECT meta_key, meta_value FROM {$postmeta} WHERE post_id={$post_id}" );
```

### 🟡 SQLI — `includes/ajax-functions.php:443` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/ajax-functions.php
+++ b/includes/ajax-functions.php
@@ -443 +443 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $site_results )   /* never interpolate raw */
 $site_results = $wpdb->get_results(
```

### 🟡 SQLI — `includes/ajax-functions.php:473` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/ajax-functions.php
+++ b/includes/ajax-functions.php
@@ -473 +473 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->get_results(
```

### 🟡 SQLI — `includes/ajax-functions.php:594` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/ajax-functions.php
+++ b/includes/ajax-functions.php
@@ -594 +594 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->get_results(
```

### 🟡 XSS — `includes/ajax-functions.php:757` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/ajax-functions.php
+++ b/includes/ajax-functions.php
@@ -757 +757 @@
+// FIX: esc_html( $output )   /* or esc_attr / wp_kses_post depending on context */
 echo $output;
```

### 🟡 SQLI — `includes/ajax-functions.php:813` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/ajax-functions.php
+++ b/includes/ajax-functions.php
@@ -813 +813 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $ranks )   /* never interpolate raw */
 $ranks = $wpdb->get_results(
```

### 🟡 XSS — `includes/ajax-functions.php:829` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/ajax-functions.php
+++ b/includes/ajax-functions.php
@@ -829 +829 @@
+// FIX: esc_html( $output )   /* or esc_attr / wp_kses_post depending on context */
 echo $output;
```

### 🟡 SSRF — `libraries/cmb2-field-edd-license/includes/CMB_EDD_SL_Plugin_Updater.php:522` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/libraries/cmb2-field-edd-license/includes/CMB_EDD_SL_Plugin_Updater.php
+++ b/libraries/cmb2-field-edd-license/includes/CMB_EDD_SL_Plugin_Updater.php
@@ -522 +522 @@
+// FIX: wp_http_validate_url( $request ) + host allowlist before the request
 $request    = wp_remote_post( $this->api_url, array( 'timeout' => 15, 'sslverify' => $verify_ssl, 'body' => $api_params ) );
```

### 🟡 DESERIALIZE — `libraries/cmb2-field-edd-license/includes/CMB_EDD_SL_Plugin_Updater.php:529` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/libraries/cmb2-field-edd-license/includes/CMB_EDD_SL_Plugin_Updater.php
+++ b/libraries/cmb2-field-edd-license/includes/CMB_EDD_SL_Plugin_Updater.php
@@ -529 +529 @@
+// FIX: json_decode($version_info) OR unserialize($version_info, ['allowed_classes' => false])
 $version_info->sections = maybe_unserialize( $version_info->sections );
```

### 🟢 DESERIALIZE — `includes/functions/achievements.php:660` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $points_type)]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/includes/functions/achievements.php
+++ b/includes/functions/achievements.php
@@ -660 +660 @@
+// FIX: json_decode($achievements) OR unserialize($achievements, ['allowed_classes' => false])
 return (array) maybe_unserialize( $achievements );
```

### 🟢 SQLI — `includes/functions/user-earnings.php:323` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $query)]: taint reaches wpdb->get_var

**Suggested fix (diff):**

```diff
--- a/includes/functions/user-earnings.php
+++ b/includes/functions/user-earnings.php
@@ -323 +323 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 return $wpdb->get_var( "SELECT ue.date FROM {$user_earnings} AS ue WHERE {$where} ORDER BY ue.date DESC LIMIT 1" );
```

### 🟢 LFI — `includes/shortcodes/gamipress_achievements.php:396` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $args)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/shortcodes/gamipress_achievements.php
+++ b/includes/shortcodes/gamipress_achievements.php
@@ -396 +396 @@
+// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 $include    	= isset( $args['include'] )    		? $args['include']    	: array();
```

### 🟢 LFI — `includes/shortcodes/gamipress_achievements.php:448` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $args)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/shortcodes/gamipress_achievements.php
+++ b/includes/shortcodes/gamipress_achievements.php
@@ -448 +448 @@
+// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 if ( ! is_array( $include ) && empty( $include ) ) {
```

### 🟢 LFI — `includes/shortcodes/gamipress_achievements.php:458` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $args)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/shortcodes/gamipress_achievements.php
+++ b/includes/shortcodes/gamipress_achievements.php
@@ -458 +458 @@
+// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 if ( ! is_array( $include ) ) {
```

### 🟢 LFI — `includes/shortcodes/gamipress_achievements.php:524` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $args)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/shortcodes/gamipress_achievements.php
+++ b/includes/shortcodes/gamipress_achievements.php
@@ -524 +524 @@
+// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 if( ! empty( $include ) ) {
```

### 🟢 OPEN_REDIRECT — `libraries/ct/includes/class-ct-edit-view.php:395` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/libraries/ct/includes/class-ct-edit-view.php
+++ b/libraries/ct/includes/class-ct-edit-view.php
@@ -395 +395 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $location, home_url() ) )
 wp_redirect( $location );
```

### 🔵 LFI — `includes/admin/tools/import-export-achievements.php:309` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/tools/import-export-achievements.php
+++ b/includes/admin/tools/import-export-achievements.php
@@ -309 +309 @@
+    // FIX: use an allowlist; validate_file($file_contents) and restrict to a known base dir
     $file_contents = file_get_contents( $import_file );
```

### 🔵 LFI — `includes/admin/tools/import-export-points.php:268` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/tools/import-export-points.php
+++ b/includes/admin/tools/import-export-points.php
@@ -268 +268 @@
+    // FIX: use an allowlist; validate_file($file_contents) and restrict to a known base dir
     $file_contents = file_get_contents( $import_file );
```

### 🔵 LFI — `includes/admin/tools/import-export-ranks.php:297` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/tools/import-export-ranks.php
+++ b/includes/admin/tools/import-export-ranks.php
@@ -297 +297 @@
+    // FIX: use an allowlist; validate_file($file_contents) and restrict to a known base dir
     $file_contents = file_get_contents( $import_file );
```

### 🔵 LFI — `includes/admin/tools/import-export-settings.php:119` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/tools/import-export-settings.php
+++ b/includes/admin/tools/import-export-settings.php
@@ -119 +119 @@
+    // FIX: use an allowlist; validate_file($settings) and restrict to a known base dir
     $settings = json_decode( file_get_contents( $import_file ), true ) ;
```

### 🔵 LFI — `includes/admin/tools/import-export-setup.php:364` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/tools/import-export-setup.php
+++ b/includes/admin/tools/import-export-setup.php
@@ -364 +364 @@
+    // FIX: use an allowlist; validate_file($setup) and restrict to a known base dir
     $setup = json_decode( file_get_contents( $import_file ), true ) ;
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/ajax-functions.php:180` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gamipress_save_email_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Authenticated ajax gamipress_ajax_save_email_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/notices.php:94` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gamipress_hide_review_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax gamipress_ajax_hide_review_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/tools/logs-clean-up.php:213` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gamipress_logs_clean_up_tool`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax gamipress_ajax_logs_clean_up_tool() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/upgrades/1.2.8.php:490` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gamipress_process_128_upgrade`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Authenticated ajax gamipress_ajax_process_128_upgrade() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/upgrades/1.2.8.php:505` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gamipress_stop_process_128_upgrade`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax gamipress_ajax_stop_process_128_upgrade() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/upgrades/1.4.3.php:249` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gamipress_process_143_upgrade`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax gamipress_ajax_process_143_upgrade() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/upgrades/1.4.3.php:264` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gamipress_stop_process_143_upgrade`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax gamipress_ajax_stop_process_143_upgrade() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/upgrades/1.4.7.php:277` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gamipress_process_147_upgrade`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax gamipress_ajax_process_147_upgrade() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/upgrades/1.4.7.php:292` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gamipress_stop_process_147_upgrade`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax gamipress_ajax_stop_process_147_upgrade() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/upgrades/1.5.1.php:369` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gamipress_process_151_upgrade`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax gamipress_ajax_process_151_upgrade() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/upgrades/1.5.1.php:384` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gamipress_stop_process_151_upgrade`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax gamipress_ajax_stop_process_151_upgrade() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/upgrades/2.3.7.php:297` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gamipress_process_237_upgrade`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax gamipress_ajax_process_237_upgrade() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/upgrades/2.3.7.php:312` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gamipress_stop_process_237_upgrade`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax gamipress_ajax_stop_process_237_upgrade() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/upgrades/6.9.4.php:250` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gamipress_process_694_upgrade`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax gamipress_ajax_process_694_upgrade() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/upgrades/6.9.4.php:265` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gamipress_stop_process_694_upgrade`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax gamipress_ajax_stop_process_694_upgrade() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `includes/admin/users.php:912` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/users.php
+++ b/includes/admin/users.php
@@ -912 +912 @@
+            // FIX: wp_safe_redirect( wp_validate_redirect( $_GET['user_id'], home_url() ) )
             wp_redirect( add_query_arg( 'user_id', absint( $_GET['user_id'] ), admin_url( 'user-edit.php' ) ) );
```

### ⚫ OPEN_REDIRECT — `includes/admin/users.php:933` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/users.php
+++ b/includes/admin/users.php
@@ -933 +933 @@
+            // FIX: wp_safe_redirect( wp_validate_redirect( $_GET['user_id'], home_url() ) )
             wp_redirect( add_query_arg( 'user_id', absint( $_GET['user_id'] ), admin_url( 'user-edit.php' ) ) );
```

### ⚫ XSS — `libraries/ct/includes/class-ct-list-table.php:59` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/libraries/ct/includes/class-ct-list-table.php
+++ b/libraries/ct/includes/class-ct-list-table.php
@@ -59 +59 @@
+                    // FIX: esc_html( $_REQUEST['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
                     echo '<input type="hidden" name="orderby" value="' . esc_attr( $_REQUEST['orderby'] ) . '" />';
```

### ⚫ XSS — `libraries/ct/includes/class-ct-list-table.php:64` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/libraries/ct/includes/class-ct-list-table.php
+++ b/libraries/ct/includes/class-ct-list-table.php
@@ -64 +64 @@
+                // FIX: esc_html( $_REQUEST['order'] )   /* or esc_attr / wp_kses_post depending on context */
                 echo '<input type="hidden" name="order" value="' . esc_attr( sanitize_text_field( $_REQUEST['order'] ) ) . '" />';
```

---

```
======================================
Round Summary

Target:          gamipress
Version:         7.9.9.1
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      40  FalsePositives(x-verified): 4
Root Cause:      echo $output;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
