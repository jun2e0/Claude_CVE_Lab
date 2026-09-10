# Vulnerability Scan Report — `cost-calculator-builder` v4.0.16

- Generated: 2026-09-10 04:47:56Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `793ec2db0b193f31f75ccf7d8cb3dcd0c600d0ace295c14696d3cd92fa42a14b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🔶 axis_review | 3 |
| 🟣 authz_review | 3 |
| 🟢 likely_true_positive_dataflow | 4 |
| 🔵 inconclusive_authgated | 6 |
| 🟣 authz_review | 3 |
| ⚫ likely_false_positive | 31 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟡 SQLI — `includes/classes/models/CalcOrders.php:1169` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/classes/models/CalcOrders.php
+++ b/includes/classes/models/CalcOrders.php
@@ -1169 +1169 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 return $wpdb->get_results( $sql );
```

### 🟡 SQLI — `includes/classes/models/CalcOrders.php:1209` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/classes/models/CalcOrders.php
+++ b/includes/classes/models/CalcOrders.php
@@ -1209 +1209 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 return $wpdb->get_results( $sql );
```

### 🟢 DESERIALIZE — `includes/classes/CCBExportImport.php:377` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/includes/classes/CCBExportImport.php
+++ b/includes/classes/CCBExportImport.php
@@ -377 +377 @@
+// FIX: json_decode($calculator['ccb_fields']) OR unserialize($calculator['ccb_fields'], ['allowed_classes' => false])
 $calculator['ccb_fields']        = unserialize( $post_store['stm-fields'][0] ); //phpcs:ignore
```

### 🟢 DESERIALIZE — `includes/classes/CCBExportImport.php:385` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/includes/classes/CCBExportImport.php
+++ b/includes/classes/CCBExportImport.php
@@ -385 +385 @@
+// FIX: json_decode($calculator['ccb_conditions']) OR unserialize($calculator['ccb_conditions'], ['allowed_classes' => false])
 $calculator['ccb_conditions']    = unserialize( $post_store['stm-conditions'][0] ); //phpcs:ignore
```

### 🟢 OPTIONS_WRITE — `includes/classes/CCBSettingsData.php:778` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $data)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/classes/CCBSettingsData.php
+++ b/includes/classes/CCBSettingsData.php
@@ -778 +778 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'stm_ccb_form_settings_' . sanitize_text_field( $calc_id ), apply_filters( 'stm_ccb_sanitize_array', $data ) );
```

### 🟢 PLUGIN_INSTALL — `includes/lib/admin-notices/classes/STMBulkNotices.php:152` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `activate_plugin`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PLUGIN_INSTALL candidate via dataflow [multi-hop]: taint reaches activate_plugin

**Suggested fix (diff):**

```diff
--- a/includes/lib/admin-notices/classes/STMBulkNotices.php
+++ b/includes/lib/admin-notices/classes/STMBulkNotices.php
@@ -152 +152 @@
+// FIX: require current_user_can('install_plugins'|'activate_plugins') and a nonce; never take the plugin/theme slug from an unauthenticated request
 $activation_result = activate_plugin( $path );
```

### 🔵 LFI — `includes/classes/CCBAdminActions.php:16` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/classes/CCBAdminActions.php
+++ b/includes/classes/CCBAdminActions.php
@@ -16 +16 @@
+				// FIX: use an allowlist; validate_file($dirty_svg) and restrict to a known base dir
 				$dirty_svg     = file_get_contents( $file_info['file'] ); //phpcs:ignore
```

### 🔵 CONTENT_DELETE — `includes/classes/CCBCalculatorsHandler.php:229` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_delete_post`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/classes/CCBCalculatorsHandler.php
+++ b/includes/classes/CCBCalculatorsHandler.php
@@ -229 +229 @@
+				// FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
 				wp_delete_post( $id );
```

### 🔵 LFI — `includes/classes/CCBExportImport.php:29` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/classes/CCBExportImport.php
+++ b/includes/classes/CCBExportImport.php
@@ -29 +29 @@
+			// FIX: use an allowlist; validate_file($content) and restrict to a known base dir
 			$content = file_get_contents( $files['file']['tmp_name'] ); // phpcs:ignore;
```

### 🔵 HEADER_INJECTION — `includes/lib/stm-mailchimp-integration/classes/STMMailChimpBase.php:182` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches header, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/lib/stm-mailchimp-integration/classes/STMMailChimpBase.php
+++ b/includes/lib/stm-mailchimp-integration/classes/STMMailChimpBase.php
@@ -182 +182 @@
+		// FIX: strip CR/LF and sanitize before header( $_SERVER['HTTP_REFERER'] )
 		header( 'Location: ' . $_SERVER['HTTP_REFERER'] );
```

### 🔵 HEADER_INJECTION — `includes/lib/stm-mailchimp-integration/classes/STMMailChimpBase.php:207` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches header, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/lib/stm-mailchimp-integration/classes/STMMailChimpBase.php
+++ b/includes/lib/stm-mailchimp-integration/classes/STMMailChimpBase.php
@@ -207 +207 @@
+		// FIX: strip CR/LF and sanitize before header( $_SERVER['HTTP_REFERER'] )
 		header( 'Location: ' . $_SERVER['HTTP_REFERER'] );
```

### 🔵 HEADER_INJECTION — `includes/lib/stm-mailchimp-integration/classes/STMMailChimpBase.php:228` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches header, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/lib/stm-mailchimp-integration/classes/STMMailChimpBase.php
+++ b/includes/lib/stm-mailchimp-integration/classes/STMMailChimpBase.php
@@ -228 +228 @@
+		// FIX: strip CR/LF and sanitize before header( $_SERVER['HTTP_REFERER'] )
 		header( 'Location: ' . $_SERVER['HTTP_REFERER'] );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/install.php:156` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ccb_ajax_add_feedback`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax ccb_ajax_add_feedback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/lib/admin-notices/classes/STMHandler.php:8` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:stm_notice_status`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax updateNoticeAction() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/lib/admin-notifications-popup/classes/STMHandlerNotification.php:8` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:stm_notification_status`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax updateNoticeAction() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/classes/appearance/presets/CCBPresetGenerator.php:990` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=ccb_calc_preset_idx, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/functions.php:41` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=id, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/functions.php:1020` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=ccb_lock_templates_email, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `includes/lib/stm-mailchimp-integration/classes/STMMailchimpRequest.php:72` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/lib/stm-mailchimp-integration/classes/STMMailchimpRequest.php
+++ b/includes/lib/stm-mailchimp-integration/classes/STMMailchimpRequest.php
@@ -72 +72 @@
+		// FIX: use an allowlist; validate_file($json) and restrict to a known base dir
 		if ( $json = file_get_contents( 'php://input' ) ) {
```

### ⚫ FILE_UPLOAD — `includes/classes/CCBAdminActions.php:12` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches wp_handle_upload, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/classes/CCBAdminActions.php
+++ b/includes/classes/CCBAdminActions.php
@@ -12 +12 @@
+			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 			$file_info = wp_handle_upload( $_FILES['file'], array( 'test_form' => false ) );
```

### ⚫ PATH_TRAVERSAL — `includes/classes/CCBAdminActions.php:18` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches file_put_contents, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/classes/CCBAdminActions.php
+++ b/includes/classes/CCBAdminActions.php
@@ -18 +18 @@
+				// FIX: sanitize_file_name( basename( $file_info['file'] ) ) + base-dir containment check
 				file_put_contents( $file_info['file'], $clean_svg ); //phpcs:ignore
```

### ⚫ LFI — `includes/classes/CCBCalculatorTemplates.php:50` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/classes/CCBCalculatorTemplates.php
+++ b/includes/classes/CCBCalculatorTemplates.php
@@ -50 +50 @@
+		// FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
 		$request_body = file_get_contents( 'php://input' );
```

### ⚫ LFI — `includes/classes/CCBCalculatorTemplates.php:177` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/classes/CCBCalculatorTemplates.php
+++ b/includes/classes/CCBCalculatorTemplates.php
@@ -177 +177 @@
+		// FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
 		$request_body = file_get_contents( 'php://input' );
```

### ⚫ LFI — `includes/classes/CCBCalculators.php:771` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/classes/CCBCalculators.php
+++ b/includes/classes/CCBCalculators.php
@@ -771 +771 @@
+		// FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
 		$request_body = file_get_contents( 'php://input' );
```

### ⚫ LFI — `includes/classes/CCBCalculators.php:1202` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/classes/CCBCalculators.php
+++ b/includes/classes/CCBCalculators.php
@@ -1202 +1202 @@
+		// FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
 		$request_body = file_get_contents( 'php://input' );
```

### ⚫ LFI — `includes/classes/CCBCalculators.php:1244` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/classes/CCBCalculators.php
+++ b/includes/classes/CCBCalculators.php
@@ -1244 +1244 @@
+		// FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
 		$request_body = file_get_contents( 'php://input' );
```

### ⚫ LFI — `includes/classes/CCBCalculators.php:1407` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/classes/CCBCalculators.php
+++ b/includes/classes/CCBCalculators.php
@@ -1407 +1407 @@
+		// FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
 		$request_body = file_get_contents( 'php://input' );
```

### ⚫ LFI — `includes/classes/CCBCalculators.php:1496` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/classes/CCBCalculators.php
+++ b/includes/classes/CCBCalculators.php
@@ -1496 +1496 @@
+		// FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
 		$request_body = file_get_contents( 'php://input' );
```

### ⚫ LFI — `includes/classes/CCBCalculators.php:1529` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/classes/CCBCalculators.php
+++ b/includes/classes/CCBCalculators.php
@@ -1529 +1529 @@
+		// FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
 		$request_body = file_get_contents( 'php://input' );
```

### ⚫ LFI — `includes/classes/CCBCalculators.php:1561` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/classes/CCBCalculators.php
+++ b/includes/classes/CCBCalculators.php
@@ -1561 +1561 @@
+		// FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
 		$request_body = file_get_contents( 'php://input' );
```

### ⚫ LFI — `includes/classes/CCBCalculators.php:1595` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/classes/CCBCalculators.php
+++ b/includes/classes/CCBCalculators.php
@@ -1595 +1595 @@
+		// FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
 		$request_body = file_get_contents( 'php://input' );
```

### ⚫ LFI — `includes/classes/CCBCalculatorsHandler.php:139` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/classes/CCBCalculatorsHandler.php
+++ b/includes/classes/CCBCalculatorsHandler.php
@@ -139 +139 @@
+		// FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
 		$request_body = file_get_contents( 'php://input' );
```

### ⚫ LFI — `includes/classes/CCBCalculatorsHandler.php:188` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/classes/CCBCalculatorsHandler.php
+++ b/includes/classes/CCBCalculatorsHandler.php
@@ -188 +188 @@
+			// FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
 			$request_body = file_get_contents( 'php://input' );
```

### ⚫ LFI — `includes/classes/CCBCalculatorsHandler.php:335` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/classes/CCBCalculatorsHandler.php
+++ b/includes/classes/CCBCalculatorsHandler.php
@@ -335 +335 @@
+		// FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
 		$request_body = file_get_contents( 'php://input' );
```

### ⚫ LFI — `includes/classes/CCBCategory.php:20` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/classes/CCBCategory.php
+++ b/includes/classes/CCBCategory.php
@@ -20 +20 @@
+		// FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
 		$request_body = file_get_contents( 'php://input' );
```

### ⚫ LFI — `includes/classes/CCBCategory.php:112` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/classes/CCBCategory.php
+++ b/includes/classes/CCBCategory.php
@@ -112 +112 @@
+		// FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
 		$request_body = file_get_contents( 'php://input' );
```

### ⚫ LFI — `includes/classes/CCBOrderController.php:533` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/classes/CCBOrderController.php
+++ b/includes/classes/CCBOrderController.php
@@ -533 +533 @@
+		// FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
 		$request_body = file_get_contents( 'php://input' );
```

### ⚫ LFI — `includes/classes/CCBOrderController.php:634` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/classes/CCBOrderController.php
+++ b/includes/classes/CCBOrderController.php
@@ -634 +634 @@
+		// FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
 		$request_body = file_get_contents( 'php://input' );
```

### ⚫ LFI — `includes/classes/CCBOrderController.php:685` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/classes/CCBOrderController.php
+++ b/includes/classes/CCBOrderController.php
@@ -685 +685 @@
+		// FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
 		$request_body = file_get_contents( 'php://input' );
```

### ⚫ LFI — `includes/classes/CCBOrderController.php:716` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/classes/CCBOrderController.php
+++ b/includes/classes/CCBOrderController.php
@@ -716 +716 @@
+		// FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
 		$request_body = file_get_contents( 'php://input' );
```

### ⚫ LFI — `includes/classes/CCBOrderController.php:862` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/classes/CCBOrderController.php
+++ b/includes/classes/CCBOrderController.php
@@ -862 +862 @@
+		// FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
 		$request_body = file_get_contents( 'php://input' );
```

### ⚫ LFI — `includes/classes/CCBOrderController.php:900` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/classes/CCBOrderController.php
+++ b/includes/classes/CCBOrderController.php
@@ -900 +900 @@
+		// FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
 		$request_body = file_get_contents( 'php://input' );
```

### ⚫ LFI — `includes/classes/CCBOrderController.php:979` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/classes/CCBOrderController.php
+++ b/includes/classes/CCBOrderController.php
@@ -979 +979 @@
+		// FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
 		$request_body = file_get_contents( 'php://input' );
```

### ⚫ LFI — `includes/classes/CCBOrderController.php:1015` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/classes/CCBOrderController.php
+++ b/includes/classes/CCBOrderController.php
@@ -1015 +1015 @@
+		// FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
 		$request_body = file_get_contents( 'php://input' );
```

### ⚫ LFI — `includes/classes/CCBOrderController.php:1075` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/classes/CCBOrderController.php
+++ b/includes/classes/CCBOrderController.php
@@ -1075 +1075 @@
+		// FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
 		$request_body = file_get_contents( 'php://input' );
```

### ⚫ LFI — `includes/classes/CCBUpdates.php:211` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/classes/CCBUpdates.php
+++ b/includes/classes/CCBUpdates.php
@@ -211 +211 @@
+			// FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
 			$request_body = file_get_contents( 'php://input' );
```

### ⚫ OPEN_REDIRECT — `includes/lib/stm-mailchimp-integration/classes/STMMailChimpBase.php:182` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches header_location, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/lib/stm-mailchimp-integration/classes/STMMailChimpBase.php
+++ b/includes/lib/stm-mailchimp-integration/classes/STMMailChimpBase.php
@@ -182 +182 @@
+		// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['HTTP_REFERER'], home_url() ) )
 		header( 'Location: ' . $_SERVER['HTTP_REFERER'] );
```

### ⚫ OPEN_REDIRECT — `includes/lib/stm-mailchimp-integration/classes/STMMailChimpBase.php:207` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches header_location, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/lib/stm-mailchimp-integration/classes/STMMailChimpBase.php
+++ b/includes/lib/stm-mailchimp-integration/classes/STMMailChimpBase.php
@@ -207 +207 @@
+		// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['HTTP_REFERER'], home_url() ) )
 		header( 'Location: ' . $_SERVER['HTTP_REFERER'] );
```

### ⚫ OPEN_REDIRECT — `includes/lib/stm-mailchimp-integration/classes/STMMailChimpBase.php:228` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches header_location, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/lib/stm-mailchimp-integration/classes/STMMailChimpBase.php
+++ b/includes/lib/stm-mailchimp-integration/classes/STMMailChimpBase.php
@@ -228 +228 @@
+		// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['HTTP_REFERER'], home_url() ) )
 		header( 'Location: ' . $_SERVER['HTTP_REFERER'] );
```

---

```
======================================
Round Summary

Target:          cost-calculator-builder
Version:         4.0.16
Finding:         sqli via rt-wp-sqli-wpdb
Status:          likely_true_positive_semgrep
Candidates:      18  FalsePositives(x-verified): 31
Root Cause:      return $wpdb->get_results( $sql );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
