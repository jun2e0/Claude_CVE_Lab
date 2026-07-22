# Vulnerability Scan Report — `advanced-form-integration` v2.6.0

- Generated: 2026-07-22 08:08:34Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `19cc4f0058944236c7804a12661f535aef4fed96e45a782bd322b2db188fc396`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 8 |
| 🟢 likely_true_positive_dataflow | 9 |
| 🔵 inconclusive_authgated | 2 |
| 🟣 authz_review | 14 |
| ⚫ likely_false_positive | 24 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `includes/triggers/wpzoomforms/wpzoomforms.php:290` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/triggers/wpzoomforms/wpzoomforms.php
+++ b/includes/triggers/wpzoomforms/wpzoomforms.php
@@ -290 +290 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

### 🟡 SSRF — `includes/triggers/wpzoomforms/wpzoomforms.php:323` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/triggers/wpzoomforms/wpzoomforms.php
+++ b/includes/triggers/wpzoomforms/wpzoomforms.php
@@ -323 +323 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

### 🟡 SSRF — `platforms/activecampaign/activecampaign.php:437` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/platforms/activecampaign/activecampaign.php
+++ b/platforms/activecampaign/activecampaign.php
@@ -437 +437 @@
+// FIX: wp_http_validate_url( $data ) + host allowlist before the request
 $data  = wp_remote_get( $url, $args );
```

### 🟡 SSRF — `platforms/activecampaign/activecampaign.php:453` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/platforms/activecampaign/activecampaign.php
+++ b/platforms/activecampaign/activecampaign.php
@@ -453 +453 @@
+// FIX: wp_http_validate_url( $user_data ) + host allowlist before the request
 $user_data = wp_remote_get( $user_url, $args );
```

### 🟡 SSRF — `platforms/insightly/insightly.php:234` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/platforms/insightly/insightly.php
+++ b/platforms/insightly/insightly.php
@@ -234 +234 @@
+// FIX: wp_http_validate_url( $data ) + host allowlist before the request
 $data = wp_remote_get( $url, $args );
```

### 🟡 SSRF — `platforms/mailercloud/mailercloud.php:177` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/platforms/mailercloud/mailercloud.php
+++ b/platforms/mailercloud/mailercloud.php
@@ -177 +177 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_request($url, $args);
```

### 🟡 SSRF — `platforms/mailerlite2/mailerlite2.php:174` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/platforms/mailerlite2/mailerlite2.php
+++ b/platforms/mailerlite2/mailerlite2.php
@@ -174 +174 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_request( $url, $args );
```

### 🟡 SSRF — `platforms/mailerlite2/mailerlite2.php:182` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/platforms/mailerlite2/mailerlite2.php
+++ b/platforms/mailerlite2/mailerlite2.php
@@ -182 +182 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_request( $url, $args );
```

### 🟢 DESERIALIZE — `includes/api/credentials.php:9` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $data); second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/includes/api/credentials.php
+++ b/includes/api/credentials.php
@@ -9 +9 @@
+// FIX: json_decode($all_credentials) OR unserialize($all_credentials, ['allowed_classes' => false])
 $all_credentials = (array) maybe_unserialize( get_option( 'adfoin_credentials', array() ) );
```

### 🟢 DESERIALIZE — `includes/api/credentials.php:94` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/includes/api/credentials.php
+++ b/includes/api/credentials.php
@@ -94 +94 @@
+// FIX: json_decode($all_credentials) OR unserialize($all_credentials, ['allowed_classes' => false])
 $all_credentials = (array) maybe_unserialize( get_option( 'adfoin_credentials', array() ) );
```

### 🟢 DESERIALIZE — `includes/api/credentials.php:127` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/includes/api/credentials.php
+++ b/includes/api/credentials.php
@@ -127 +127 @@
+// FIX: json_decode($all_credentials) OR unserialize($all_credentials, ['allowed_classes' => false])
 $all_credentials = ( array ) maybe_unserialize( get_option( 'adfoin_credentials', array() ) );
```

### 🟢 DESERIALIZE — `includes/api/credentials.php:222` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/includes/api/credentials.php
+++ b/includes/api/credentials.php
@@ -222 +222 @@
+// FIX: json_decode($all_credentials) OR unserialize($all_credentials, ['allowed_classes' => false])
 $all_credentials = (array) maybe_unserialize( get_option( 'adfoin_credentials', array() ) );
```

### 🟢 DESERIALIZE — `includes/api/credentials.php:336` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/includes/api/credentials.php
+++ b/includes/api/credentials.php
@@ -336 +336 @@
+// FIX: json_decode($canonical) OR unserialize($canonical, ['allowed_classes' => false])
 $canonical = (array) maybe_unserialize( get_option( 'adfoin_credentials', array() ) );
```

### 🟢 SSRF — `platforms/clinchpad/clinchpad.php:242` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $endpoint)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/platforms/clinchpad/clinchpad.php
+++ b/platforms/clinchpad/clinchpad.php
@@ -242 +242 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_request($url, $args);
```

### 🟢 SSRF — `platforms/demio/demio.php:296` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $endpoint)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/platforms/demio/demio.php
+++ b/platforms/demio/demio.php
@@ -296 +296 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_request( $url, $args );
```

### 🟢 SSRF — `platforms/livestorm/livestorm.php:190` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $endpoint)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/platforms/livestorm/livestorm.php
+++ b/platforms/livestorm/livestorm.php
@@ -190 +190 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_request( $url, $args );
```

### 🟢 SSRF — `platforms/smartsheet/smartsheet.php:363` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $endpoint)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/platforms/smartsheet/smartsheet.php
+++ b/platforms/smartsheet/smartsheet.php
@@ -363 +363 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_request( $url, $args );
```

### 🔵 LFI — `includes/class-adfoin-import-export.php:206` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-adfoin-import-export.php
+++ b/includes/class-adfoin-import-export.php
@@ -206 +206 @@
+        // FIX: use an allowlist; validate_file($contents) and restrict to a known base dir
         $contents = file_get_contents( $file['tmp_name'] );
```

### 🔵 XSS — `platforms/zendesksell/zendesksell.php:132` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches die/exit, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/platforms/zendesksell/zendesksell.php
+++ b/platforms/zendesksell/zendesksell.php
@@ -132 +132 @@
+    // FIX: esc_html( $_POST['_nonce'] )   /* or esc_attr / wp_kses_post depending on context */
     if (!wp_verify_nonce($_POST['_nonce'], 'advanced-form-integration')) die(__('Security check Failed', 'advanced-form-integration'));
```

### 🟣 BROKEN_ACCESS_CONTROL — `platforms/bigin/bigin.php:42` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:adfoin_save_bigin_credentials`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Authenticated ajax save_credentials() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `platforms/constantcontact/constantcontact.php:73` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:adfoin_save_constantcontact_credentials`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Authenticated ajax save_credentials() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `platforms/elasticemail/elasticemail.php:67` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:adfoin_save_elasticemail_credentials`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax adfoin_save_elasticemail_credentials() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `platforms/googlecalendar/googlecalendar.php:44` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:adfoin_save_googlecalendar_credentials`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Authenticated ajax save_credentials() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `platforms/googledrive/googledrive.php:44` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:adfoin_save_googledrive_credentials`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Authenticated ajax save_credentials() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `platforms/googlesheets/googlesheets.php:44` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:adfoin_save_googlesheets_credentials`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Authenticated ajax save_credentials() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `platforms/googletasks/googletasks.php:43` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:adfoin_save_googletasks_credentials`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Authenticated ajax save_credentials() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `platforms/gotowebinar/gotowebinar.php:55` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:adfoin_save_gotowebinar_credentials`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Authenticated ajax save_credentials() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `platforms/liondesk/liondesk.php:68` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:adfoin_save_liondesk_credentials`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Authenticated ajax save_credentials() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `platforms/moneybird/moneybird.php:84` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:adfoin_save_moneybird_credentials`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Authenticated ajax save_credentials() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `platforms/salesforce/salesforce.php:56` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:adfoin_save_salesforce_credentials`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Authenticated ajax save_credentials() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `platforms/zohocrm/zohocrm.php:41` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:adfoin_save_zohocrm_credentials`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Authenticated ajax save_credentials() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `platforms/zohorecruit/zohorecruit.php:46` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:adfoin_save_zohorecruit_credentials`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Authenticated ajax ajax_save_credentials() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `platforms/zoomwebinar/zoomwebinar.php:50` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:adfoin_save_zoomwebinar_credentials`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_credentials() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1058` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1058 +1058 @@
+// FIX: esc_html( $_tab )   /* or esc_attr / wp_kses_post depending on context */
 echo "<div id='{$_tab}-title' class='{$_with_banner}'><div class='vignette'></div><h2>{$api->name}</h2></div>";
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1101` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1101 +1101 @@
+// FIX: esc_html( $plan )   /* or esc_attr / wp_kses_post depending on context */
 } ?>" data-plan-id="<?php echo $plan->id ?>">
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1154` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1154 +1154 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 return '<?php printf( fs_text_x_inline( 'Billed %s', 'e.g. billed monthly', 'billed-x', $api->slug ), fs_text_x_inline( 'Monthly', 'as every month', 'monthly', $api->slug ) ) ?>';
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1158` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1158 +1158 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 return '<?php printf( fs_text_x_inline( 'Billed %s', 'e.g. billed monthly', 'billed-x', $api->slug ), fs_text_x_inline( 'Once', 'as once a year', 'once', $api->slug ) ) ?>';
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1208` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1208 +1208 @@
+// FIX: esc_html( $plan )   /* or esc_attr / wp_kses_post depending on context */
 var $plan = $('.plugin-information-pricing .fs-plan[data-plan-id=<?php echo $plan->id ?>]');
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1239` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1239 +1239 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 html = '<li><label><?php echo fs_esc_attr_x_inline( 'Price', 'noun', 'price', $api->slug ) ?>: ' + _formatPrice(pricing[0], billingCycle, false) + '</label></li>';
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1285` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1285 +1285 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 class="fs-annual-discount"><?php printf(
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1291` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1291 +1291 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo $this->get_actions_dropdown( $api, $plan ) ?>
```

### ⚫ XSS — `freemius/includes/fs-plugin-info-dialog.php:1300` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/fs-plugin-info-dialog.php
+++ b/freemius/includes/fs-plugin-info-dialog.php
@@ -1300 +1300 @@
+// FIX: esc_html( $api )   /* or esc_attr / wp_kses_post depending on context */
 <i class="dashicons dashicons-yes"></i><?php printf( esc_html( fs_text_inline( 'After your free %s, pay as little as %s', 'after-x-pay-as-little-y', $api->slug ) ), $trial_period, '<var class="fs-price">' . $this->get_price_tag( $plan, $plan->pricing[0] ) . '</var>' ) ?>
```

### ⚫ SSRF — `platforms/campaignmonitor/campaignmonitor.php:229` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/platforms/campaignmonitor/campaignmonitor.php
+++ b/platforms/campaignmonitor/campaignmonitor.php
@@ -229 +229 @@
+// FIX: wp_http_validate_url( $accounts ) + host allowlist before the request
 $accounts = wp_remote_get( $url, $args );
```

### ⚫ SSRF — `platforms/campaignmonitor/campaignmonitor.php:283` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/platforms/campaignmonitor/campaignmonitor.php
+++ b/platforms/campaignmonitor/campaignmonitor.php
@@ -283 +283 @@
+// FIX: wp_http_validate_url( $accounts ) + host allowlist before the request
 $accounts = wp_remote_get( $url, $args );
```

### ⚫ SSRF — `platforms/elasticemail/elasticemail.php:94` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/platforms/elasticemail/elasticemail.php
+++ b/platforms/elasticemail/elasticemail.php
@@ -94 +94 @@
+// FIX: wp_http_validate_url( $data ) + host allowlist before the request
 $data = wp_remote_request( $url, $args );
```

### ⚫ SSRF — `platforms/elasticemail/elasticemail.php:162` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/platforms/elasticemail/elasticemail.php
+++ b/platforms/elasticemail/elasticemail.php
@@ -162 +162 @@
+// FIX: wp_http_validate_url( $data ) + host allowlist before the request
 $data = wp_remote_request( $url, $args );
```

### ⚫ SSRF — `platforms/emma/emma.php:70` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/platforms/emma/emma.php
+++ b/platforms/emma/emma.php
@@ -70 +70 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get($url, [
```

### ⚫ SSRF — `platforms/everwebinar/everwebinar.php:245` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/platforms/everwebinar/everwebinar.php
+++ b/platforms/everwebinar/everwebinar.php
@@ -245 +245 @@
+// FIX: wp_http_validate_url( $accounts ) + host allowlist before the request
 $accounts = wp_remote_request( $url, $args );
```

### ⚫ SSRF — `platforms/everwebinar/everwebinar.php:300` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/platforms/everwebinar/everwebinar.php
+++ b/platforms/everwebinar/everwebinar.php
@@ -300 +300 @@
+// FIX: wp_http_validate_url( $webinars ) + host allowlist before the request
 $webinars = wp_remote_request( $url, $args );
```

### ⚫ SSRF — `platforms/icontact/icontact.php:108` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/platforms/icontact/icontact.php
+++ b/platforms/icontact/icontact.php
@@ -108 +108 @@
+// FIX: wp_http_validate_url( $account_res ) + host allowlist before the request
 $account_res  = wp_remote_get( $account_url, array( 'headers' => $headers, 'timeout' => 20 ) );
```

### ⚫ SSRF — `platforms/icontact/icontact.php:126` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/platforms/icontact/icontact.php
+++ b/platforms/icontact/icontact.php
@@ -126 +126 @@
+// FIX: wp_http_validate_url( $folder_res ) + host allowlist before the request
 $folder_res = wp_remote_get( $folder_url, array( 'headers' => $headers, 'timeout' => 20 ) );
```

### ⚫ SSRF — `platforms/pabbly/pabbly.php:244` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/platforms/pabbly/pabbly.php
+++ b/platforms/pabbly/pabbly.php
@@ -244 +244 @@
+// FIX: wp_http_validate_url( $data ) + host allowlist before the request
 $data = wp_remote_request( $url, $args );
```

### ⚫ SSRF — `platforms/trello/trello.php:203` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/platforms/trello/trello.php
+++ b/platforms/trello/trello.php
@@ -203 +203 @@
+// FIX: wp_http_validate_url( $result ) + host allowlist before the request
 $result = wp_remote_get( $url, $args);
```

### ⚫ SSRF — `platforms/trello/trello.php:250` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/platforms/trello/trello.php
+++ b/platforms/trello/trello.php
@@ -250 +250 @@
+// FIX: wp_http_validate_url( $result ) + host allowlist before the request
 $result = wp_remote_get( $url, $args);
```

### ⚫ XSS — `freemius/includes/class-freemius.php:25444` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/class-freemius.php
+++ b/freemius/includes/class-freemius.php
@@ -25444 +25444 @@
+            // FIX: esc_html( $tabs_html )   /* or esc_attr / wp_kses_post depending on context */
             echo substr( trim( $tabs_html ), 0, - 6 );
```

### ⚫ XSS — `freemius/templates/contact.php:82` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/freemius/templates/contact.php
+++ b/freemius/templates/contact.php
@@ -82 +82 @@
+					// FIX: esc_html( $query_params )   /* or esc_attr / wp_kses_post depending on context */
 					src = base_url + '/contact/?<?php echo http_build_query($query_params) ?>#' + encodeURIComponent(document.location.href),
```

### ⚫ LFI — `includes/triggers/tawkto/tawkto.php:393` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/triggers/tawkto/tawkto.php
+++ b/includes/triggers/tawkto/tawkto.php
@@ -393 +393 @@
+	// FIX: use an allowlist; validate_file($raw_payload) and restrict to a known base dir
 	$raw_payload = file_get_contents( 'php://input' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
```

---

```
======================================
Round Summary

Target:          advanced-form-integration
Version:         2.6.0
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      33  FalsePositives(x-verified): 24
Root Cause:      $response = wp_remote_post(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
