# Vulnerability Scan Report — `elementor` v4.2.4

- Generated: 2026-09-01 22:50:19Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `eaff579f54079b72063c4ee67e607228eeb5d7eaff4cb13e889a262a1d3ca7a3`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 4 |
| 🔶 axis_review | 12 |
| 🟣 authz_review | 2 |
| 🟢 likely_true_positive_dataflow | 8 |
| 🔵 inconclusive_authgated | 2 |
| 🟣 authz_review | 2 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 5 |

> Knowledge base has 11 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 LFI — `app/modules/import-export-customization/data/routes/export.php:35` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/app/modules/import-export-customization/data/routes/export.php
+++ b/app/modules/import-export-customization/data/routes/export.php
@@ -35 +35 @@
+				// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 				'include' => $request->get_param( 'include' ),
```

### 🟠 LFI — `app/modules/import-export-customization/data/routes/import.php:36` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/app/modules/import-export-customization/data/routes/import.php
+++ b/app/modules/import-export-customization/data/routes/import.php
@@ -36 +36 @@
+				// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 				'include' => $request->get_param( 'include' ),
```

### 🟠 LFI — `core/kits/manager.php:415` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/core/kits/manager.php
+++ b/core/kits/manager.php
@@ -415 +415 @@
+			// FIX: use an allowlist; validate_file($_GET['force_delete_kit']) and restrict to a known base dir
 			isset( $_GET['force_delete_kit'] ) ||  // phpcs:ignore -- nonce validation is not require here.
```

### 🟠 LFI — `core/logger/log-reporter.php:37` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/core/logger/log-reporter.php
+++ b/core/logger/log-reporter.php
@@ -37 +37 @@
+		// FIX: use an allowlist; validate_file($_GET[ self::CLEAR_LOG_ACTION ]) and restrict to a known base dir
 		if ( empty( $_GET[ self::CLEAR_LOG_ACTION ] ) ) { // phpcs:ignore -- nonce validation is not require here.
```

### 🟢 LFI — `app/modules/import-export-customization/data/routes/process-media.php:59` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/app/modules/import-export-customization/data/routes/process-media.php
+++ b/app/modules/import-export-customization/data/routes/process-media.php
@@ -59 +59 @@
+// FIX: use an allowlist; validate_file($zip_file) and restrict to a known base dir
 $zip_file = ElementorUtils::file_get_contents( $zip_path );
```

### 🟢 PLUGIN_INSTALL — `app/modules/onboarding/data/endpoints/install-theme.php:83` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `switch_theme`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PLUGIN_INSTALL candidate via dataflow [multi-hop]: taint reaches switch_theme

**Suggested fix (diff):**

```diff
--- a/app/modules/onboarding/data/endpoints/install-theme.php
+++ b/app/modules/onboarding/data/endpoints/install-theme.php
@@ -83 +83 @@
+// FIX: require current_user_can('install_plugins'|'activate_plugins') and a nonce; never take the plugin/theme slug from an unauthenticated request
 switch_theme( $theme_slug );
```

### 🟢 OPTIONS_WRITE — `app/modules/site-builder/rest/rest-api.php:111` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/app/modules/site-builder/rest/rest-api.php
+++ b/app/modules/site-builder/rest/rest-api.php
@@ -111 +111 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 $success = update_option( 'elementor_site_builder_snapshot', $sanitized, false );
```

### 🟢 RCE — `core/common/modules/connect/admin.php:91` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/core/common/modules/connect/admin.php
+++ b/core/common/modules/connect/admin.php
@@ -91 +91 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $app ) + allowlist
 call_user_func( [ $app, $method ] );
```

### 🟢 OPTIONS_WRITE — `core/isolation/wordpress-adapter.php:51` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $option_key/$option_value)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/core/isolation/wordpress-adapter.php
+++ b/core/isolation/wordpress-adapter.php
@@ -51 +51 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( $option_key, $option_value );
```

### 🟢 OPTIONS_WRITE — `includes/editor-assets-api.php:79` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $cache_key)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/editor-assets-api.php
+++ b/includes/editor-assets-api.php
@@ -79 +79 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 return update_option( $cache_key, $data, false );
```

### 🟢 XSS — `includes/utils.php:803` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $internal_string)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/utils.php
+++ b/includes/utils.php
@@ -803 +803 @@
+// FIX: esc_html( $internal_string )   /* or esc_attr / wp_kses_post depending on context */
 echo $internal_string; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### 🟢 LFI — `includes/utils.php:880` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $file)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/utils.php
+++ b/includes/utils.php
@@ -880 +880 @@
+// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 return file_get_contents( $file, ...$args );
```

### 🔵 RCE — `includes/template-library/manager.php:922` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/template-library/manager.php
+++ b/includes/template-library/manager.php
@@ -922 +922 @@
+		// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $result ) + allowlist
 		$result = call_user_func( [ $this, $ajax_request ], $data );
```

### 🔵 OPTIONS_WRITE — `modules/wp-rest/classes/elementor-settings.php:74` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/modules/wp-rest/classes/elementor-settings.php
+++ b/modules/wp-rest/classes/elementor-settings.php
@@ -74 +74 @@
+					// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 					$success = update_option( $key, $new_value );
```

### ⚪ RCE — `includes/template-library/sources/local.php:1615` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/template-library/sources/local.php
+++ b/includes/template-library/sources/local.php
@@ -1615 +1615 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $template_label ) + allowlist
 			$template_label = call_user_func( [ $document_types[ $template_type ], 'get_title' ] );
```

### 🟣 BROKEN_ACCESS_CONTROL — `modules/floating-buttons/module.php:105` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:elementor_send_clicks`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler handle_click_tracking() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `modules/floating-buttons/module.php:104` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:elementor_send_clicks`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax handle_click_tracking() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `app/modules/kit-library/data/repository.php:241` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/plugin.php:654` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_elementor_installed_time, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `core/common/modules/connect/apps/base-app.php:708` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/api.php:107` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from RAW-BODY reaches a maybe_unserialize store (key=feed, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/compatibility.php:300` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/editor-assets-api.php:42` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/template-library/sources/base.php:260` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `modules/element-cache/module.php:44` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `modules/global-classes/global-classes-relations.php:218` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=related_posts, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `modules/global-classes/global-classes-relations.php:242` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=related_posts, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `modules/notifications/options.php:21` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/user.php:266` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ajax_set_admin_notice_viewed is [ANY-LOGGED-IN? | HIGH] with guard=elementor_set_admin_notice_viewed and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `core/admin/feedback.php:131` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin/feedback.php
+++ b/core/admin/feedback.php
@@ -131 +131 @@
+							// FIX: esc_html( $reason_key )   /* or esc_attr / wp_kses_post depending on context */
 							<input id="elementor-deactivate-feedback-<?php echo esc_attr( $reason_key ); ?>" class="elementor-deactivate-feedback-dialog-input" type="radio" name="reason_key" value="<?php echo esc_attr( $reason_key ); ?>" />
```

### ⚫ XSS — `core/admin/feedback.php:132` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin/feedback.php
+++ b/core/admin/feedback.php
@@ -132 +132 @@
+							// FIX: esc_html( $reason_key )   /* or esc_attr / wp_kses_post depending on context */
 							<label for="elementor-deactivate-feedback-<?php echo esc_attr( $reason_key ); ?>" class="elementor-deactivate-feedback-dialog-label"><?php echo esc_html( $reason['title'] ); ?></label>
```

### ⚫ XSS — `core/admin/feedback.php:134` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin/feedback.php
+++ b/core/admin/feedback.php
@@ -134 +134 @@
+								// FIX: esc_html( $reason_key )   /* or esc_attr / wp_kses_post depending on context */
 								<input class="elementor-feedback-text" type="text" name="reason_<?php echo esc_attr( $reason_key ); ?>" placeholder="<?php echo esc_attr( $reason['input_placeholder'] ); ?>" />
```

### ⚫ XSS — `core/common/modules/connect/apps/base-app.php:670` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/common/modules/connect/apps/base-app.php
+++ b/core/common/modules/connect/apps/base-app.php
@@ -670 +670 @@
+					// FIX: esc_html( $_REQUEST )   /* or esc_attr / wp_kses_post depending on context */
 					'elementor/connect/success/<?php echo esc_attr( Utils::get_super_global_value( $_REQUEST, 'callback_id' ) ); //phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Nonce verification is not required here. ?>',
```

### ⚫ XSS — `modules/ai/preferences.php:72` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/ai/preferences.php
+++ b/modules/ai/preferences.php
@@ -72 +72 @@
+						// FIX: esc_html( $ai_value )   /* or esc_attr / wp_kses_post depending on context */
 						<input name="<?php echo esc_attr( static::ENABLE_AI ); ?>" id="<?php echo esc_attr( static::ENABLE_AI ); ?>" type="checkbox" value="1"<?php checked( '1', $ai_value ); ?> />
```

---

```
======================================
Round Summary

Target:          elementor
Version:         4.2.4
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      29  FalsePositives(x-verified): 5
Root Cause:      'include' => $request->get_param( 'include' ),
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
