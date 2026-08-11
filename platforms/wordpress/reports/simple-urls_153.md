# Vulnerability Scan Report — `simple-urls` v153

- Generated: 2026-08-11 07:49:27Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `63486b1892fb059475b82b6db8f0fd3000ce15ea1e6c4807ee8980cac45b90de`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 8 |
| 🟣 authz_review | 16 |
| 🟢 likely_true_positive_dataflow | 8 |
| 🟣 authz_review | 16 |
| ⚫ likely_false_positive | 5 |

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `classes/class-helper.php:577` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $option_name/$option_value)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/class-helper.php
+++ b/classes/class-helper.php
@@ -577 +577 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 return update_option( SIMPLE_URLS_SLUG . '_' . $option_name, $option_value, $autoload );
```

### 🟢 OPTIONS_WRITE — `classes/class-helper.php:1932` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $url)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/class-helper.php
+++ b/classes/class-helper.php
@@ -1932 +1932 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( $shortlink_cache_key, $final_url );
```

### 🟢 OPTIONS_WRITE — `classes/class-helper.php:1965` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $url)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/class-helper.php
+++ b/classes/class-helper.php
@@ -1965 +1965 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( $shortlink_cache_key, $final_url );
```

### 🟢 OPTIONS_WRITE — `classes/class-license.php:63` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $license_id)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/class-license.php
+++ b/classes/class-license.php
@@ -63 +63 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'lasso_lite_license_email', $response->email );
```

### 🟢 OPTIONS_WRITE — `classes/class-license.php:76` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $license_id)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/class-license.php
+++ b/classes/class-license.php
@@ -76 +76 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 Helper::update_option( Constant::LASSO_OPTION_IS_CONNECTED_AFFILIATE, $is_connected_aff );
```

### 🟢 OPTIONS_WRITE — `classes/class-license.php:84` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $license_id)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/class-license.php
+++ b/classes/class-license.php
@@ -84 +84 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'lasso_lite_license_hash', $response->hash );
```

### 🟢 OPTIONS_WRITE — `classes/class-license.php:90` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $license_id)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/class-license.php
+++ b/classes/class-license.php
@@ -90 +90 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'lasso_lite_license_status', $db_status, true );
```

### 🟢 OPTIONS_WRITE — `classes/class-setting.php:179` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $option_value)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/class-setting.php
+++ b/classes/class-setting.php
@@ -179 +179 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 return update_option( 'lassolite_settings', $options );
```

### 🟣 BROKEN_ACCESS_CONTROL — `pages/class-ajax.php:50` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:lasso_lite_realtime_ingest`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler lasso_lite_realtime_ingest() writes option/meta/user/post (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `pages/class-ajax.php:44` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:lasso_lite_save_lasso_account`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax lasso_lite_save_lasso_account() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `pages/class-ajax.php:45` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:lasso_lite_check_existing_account`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax lasso_lite_check_existing_account() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `pages/class-ajax.php:46` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:lasso_lite_review_snooze`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax lasso_lite_review_snooze() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `pages/class-ajax.php:47` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:lasso_lite_disable_review`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax lasso_lite_disable_review() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `pages/class-ajax.php:48` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:lasso_lite_dismiss_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax lasso_lite_dismiss_notice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `pages/class-ajax.php:49` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:lasso_lite_disable_affiliate_promotions`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax lasso_lite_disable_affiliate_promotions() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `pages/import-urls/class-ajax.php:31` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:lasso_lite_import_all_links`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax lasso_import_all_links() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `pages/import-urls/class-ajax.php:32` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:lasso_lite_revert_all_links`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax lasso_revert_all_links() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `pages/install/class-ajax.php:24` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:lasso_lite_activate_license`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax lasso_lite_activate_license() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `pages/settings/class-ajax.php:28` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:lasso_lite_save_settings_amazon`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax lasso_lite_save_settings_amazon() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `pages/settings/class-ajax.php:29` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:lasso_lite_validate_lite_account_email`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax lasso_lite_validate_lite_account_email() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `pages/settings/class-ajax.php:30` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:lasso_lite_sync_lite_account_via_existing_login`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax lasso_lite_sync_lite_account_via_existing_login() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `pages/settings/class-ajax.php:32` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:lasso_lite_save_settings_general`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax lasso_lite_save_settings_general() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `pages/url-details/class-ajax.php:23` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:lasso_lite_delete_post`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax lasso_lite_delete_post() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `pages/url-details/class-hook.php:28` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:lasso_lite_upload_thumbnail`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax upload_thumbnail() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `admin/views/footer.php:505` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=lasso_license_email)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `admin/views/footer.php:507` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/class-affiliate-link.php:534` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/class-realtime-click.php:94` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/class-realtime-click.php:113` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/processes/class-import-all.php:114` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `models/class-model.php:934` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `pages/class-ajax.php:757` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler lasso_lite_realtime_ingest is [NO-GUARD | CRITICAL] with guard=wp_ajax_lasso_lite_realtime_ingest,wp_ajax_nopriv_lasso_lite_realtime_ingest and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `pages/class-ajax.php:780` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/pages/class-ajax.php
+++ b/pages/class-ajax.php
@@ -780 +780 @@
+			// FIX: use an allowlist; validate_file($raw) and restrict to a known base dir
 			$raw  = file_get_contents( 'php://input' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
```

### ⚫ XSS — `admin/assets/js/import-js.php:44` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/assets/js/import-js.php
+++ b/admin/assets/js/import-js.php
@@ -44 +44 @@
+			// FIX: esc_html( $_GET['search'] )   /* or esc_attr / wp_kses_post depending on context */
 			var search_term = "<?php echo esc_js($_GET['search'] ?? ''); // phpcs:ignore ?>";
```

### ⚫ XSS — `admin/assets/js/import-js.php:45` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/assets/js/import-js.php
+++ b/admin/assets/js/import-js.php
@@ -45 +45 @@
+			// FIX: esc_html( $_GET['filter'] )   /* or esc_attr / wp_kses_post depending on context */
 			var tab_filter = "<?php echo esc_js( $_GET['filter'] ?? '' ) ; // phpcs:ignore ?>";
```

### ⚫ XSS — `admin/assets/js/import-js.php:138` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/assets/js/import-js.php
+++ b/admin/assets/js/import-js.php
@@ -138 +138 @@
+						// FIX: esc_html( $_GET['post_id'] )   /* or esc_attr / wp_kses_post depending on context */
 						post_id: '<?php echo esc_js( $_GET['post_id'] ?? '' ); // phpcs:ignore ?>',
```

### ⚫ XSS — `admin/assets/js/import-js.php:145` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/assets/js/import-js.php
+++ b/admin/assets/js/import-js.php
@@ -145 +145 @@
+						// FIX: esc_html( $_GET['keyword'] )   /* or esc_attr / wp_kses_post depending on context */
 						keyword: '<?php echo esc_js( $_GET['keyword'] ?? '' ); // phpcs:ignore ?>',
```

---

```
======================================
Round Summary

Target:          simple-urls
Version:         153
Finding:         options_write via update_option
Status:          likely_true_positive_dataflow
Candidates:      32  FalsePositives(x-verified): 5
Root Cause:      return update_option( SIMPLE_URLS_SLUG . '_' . $option_name, $option_value, $aut
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
