# Vulnerability Scan Report — `smartcrawl-seo` v3.16.4

- Generated: 2026-09-01 04:41:12Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `53f458f82d9a5319c58ef5c1ee95364e3302adae4823dc1713746a0763f049ef`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔶 axis_review | 23 |
| 🟣 authz_review | 3 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 3 |
| ⚪ needs_review | 6 |

> Knowledge base has 10 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 LFI — `includes/core/configs/class-controller.php:186` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/core/configs/class-controller.php
+++ b/includes/core/configs/class-controller.php
@@ -186 +186 @@
+		// FIX: use an allowlist; validate_file($config_json) and restrict to a known base dir
 		$config_json = file_get_contents( $_FILES['file']['tmp_name'] ); // phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput, WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
```

### 🟢 OPTIONS_WRITE — `includes/core/class-settings.php:239` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $options)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/core/class-settings.php
+++ b/includes/core/class-settings.php
@@ -239 +239 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 $updated = update_option( $option_key, $options );
```

### 🟢 PLUGIN_INSTALL — `includes/external/plugins-cross-sell-page/app/rest-endpoints/class-activate-plugin.php:106` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `activate_plugin`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PLUGIN_INSTALL candidate via dataflow [multi-hop]: taint reaches activate_plugin

**Suggested fix (diff):**

```diff
--- a/includes/external/plugins-cross-sell-page/app/rest-endpoints/class-activate-plugin.php
+++ b/includes/external/plugins-cross-sell-page/app/rest-endpoints/class-activate-plugin.php
@@ -106 +106 @@
+// FIX: require current_user_can('install_plugins'|'activate_plugins') and a nonce; never take the plugin/theme slug from an unauthenticated request
 $activate = $this->activate_plugin( $plugin_path );
```

### 🔵 LFI — `includes/core/controllers/class-ajax-search.php:112` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches include/require, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/core/controllers/class-ajax-search.php
+++ b/includes/core/controllers/class-ajax-search.php
@@ -112 +112 @@
+			// FIX: use an allowlist; validate_file($args['include']) and restrict to a known base dir
 			$args['include'] = is_array( $term_id )
```

### ⚪ XSS — `includes/core/admin/templates/lighthouse/lighthouse-extra-actions.php:31` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/core/admin/templates/lighthouse/lighthouse-extra-actions.php
+++ b/includes/core/admin/templates/lighthouse/lighthouse-extra-actions.php
@@ -31 +31 @@
+		// FIX: esc_html( $device )   /* or esc_attr / wp_kses_post depending on context */
 		class="<?php echo 'desktop' === $device ? 'active' : 'sui-tooltip'; ?>"
```

### ⚪ XSS — `includes/core/admin/templates/lighthouse/lighthouse-extra-actions.php:39` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/core/admin/templates/lighthouse/lighthouse-extra-actions.php
+++ b/includes/core/admin/templates/lighthouse/lighthouse-extra-actions.php
@@ -39 +39 @@
+		// FIX: esc_html( $device )   /* or esc_attr / wp_kses_post depending on context */
 		class="<?php echo 'mobile' === $device ? 'active' : 'sui-tooltip'; ?>"
```

### ⚪ PLUGIN_INSTALL — `includes/external/plugins-cross-sell-page/app/rest-endpoints/class-activate-plugin.php:127` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `activate_plugin`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/external/plugins-cross-sell-page/app/rest-endpoints/class-activate-plugin.php
+++ b/includes/external/plugins-cross-sell-page/app/rest-endpoints/class-activate-plugin.php
@@ -127 +127 @@
+	// FIX: require current_user_can('install_plugins'|'activate_plugins') and a nonce; never take the plugin/theme slug from an unauthenticated request
 	public function activate_plugin( string $plugin_slug ) {
```

### ⚪ PLUGIN_INSTALL — `includes/external/plugins-cross-sell-page/app/rest-endpoints/class-activate-plugin.php:133` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `activate_plugin`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/external/plugins-cross-sell-page/app/rest-endpoints/class-activate-plugin.php
+++ b/includes/external/plugins-cross-sell-page/app/rest-endpoints/class-activate-plugin.php
@@ -133 +133 @@
+		// FIX: require current_user_can('install_plugins'|'activate_plugins') and a nonce; never take the plugin/theme slug from an unauthenticated request
 		$activate = activate_plugin( $plugin_slug );
```

### ⚪ LFI — `includes/modules/advanced/redirects/class-controller.php:1281` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/modules/advanced/redirects/class-controller.php
+++ b/includes/modules/advanced/redirects/class-controller.php
@@ -1281 +1281 @@
+		// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 		$file = fopen( $file_name, 'r' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_read_fopen
```

### ⚪ LFI — `includes/modules/advanced/redirects/class-controller.php:1319` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/modules/advanced/redirects/class-controller.php
+++ b/includes/modules/advanced/redirects/class-controller.php
@@ -1319 +1319 @@
+		// FIX: use an allowlist; validate_file($redirects_data) and restrict to a known base dir
 		$redirects_data = file_get_contents( $file_name ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/core/admin/class-admin.php:73` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wds_dismiss_message`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax smartcrawl_dismiss_message() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/core/admin/settings/class-onpage.php:383` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wds-onpage-save-static-home`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax json_save_static_homepage_meta() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/modules/advanced/seomoz/class-controller.php:69` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:smartcrawl_update_moz_conn`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax update_moz_connection() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/core/admin/class-metabox.php:110` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REST-PARAM reaches a maybe_unserialize store (key=_wds_opengraph, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/core/admin/class-metabox.php:126` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REST-PARAM reaches a maybe_unserialize store (key=_wds_twitter, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/core/admin/class-metabox.php:195` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REST-PARAM reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/core/controllers/class-primary-terms.php:417` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=wds_primary_, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/core/sitemaps/video/class-sitemap.php:322` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from RAW-BODY reaches a maybe_unserialize store (key=_vimeo_thumbnail_id-, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/core/sitemaps/video/class-sitemap.php:347` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from RAW-BODY reaches a maybe_unserialize store (key=_blip_thumbnail_id-, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/core/sitemaps/video/class-sitemap.php:382` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from RAW-BODY reaches a maybe_unserialize store (key=_wordpresstv_thumbnail_id-, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/core/third-party-import/class-aioseop.php:591` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/core/upgrade/class-controller.php:270` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/modules/advanced/seomoz/class-api.php:107` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `wpmu-dev-seo.php:108` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/admin/class-survey.php:104` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `arbitrary option NAME`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler count_from_survey is [NO-GUARD | CRITICAL] with guard=wp_ajax_smartcrawl_count_from_survey and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/core/admin/settings/class-dashboard.php:79` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `arbitrary option NAME`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler json_activate_component is [NO-GUARD | CRITICAL] with guard=wp_ajax_wds-activate-component and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/core/admin/settings/class-health.php:66` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `arbitrary option NAME`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler save_health_settings is [NO-GUARD | CRITICAL] with guard=wp_ajax_wds-save-health-settings and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/core/admin/settings/class-onpage.php:1070` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `arbitrary option NAME`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler deactivate_onpage_module is [NO-GUARD | CRITICAL] with guard=wp_ajax_wds-deactivate-onpage-module and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/core/admin/settings/class-schema.php:347` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `arbitrary option NAME`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler change_schema_component_status is [NO-GUARD | CRITICAL] with guard=wp_ajax_wds-change-schema-status and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/core/admin/settings/class-social.php:299` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `arbitrary option NAME`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler change_social_component_status is [NO-GUARD | CRITICAL] with guard=wp_ajax_wds_change_social_status and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/core/controllers/class-onboard.php:41` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `arbitrary option NAME`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ajax_skip is [NO-GUARD | CRITICAL] with guard=wp_ajax_smartcrawl_onboard_skip and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/core/controllers/class-onboard.php:59` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `arbitrary option NAME`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ajax_done is [NO-GUARD | CRITICAL] with guard=wp_ajax_smartcrawl_onboard_done and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/core/controllers/class-welcome.php:51` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `arbitrary option NAME`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler close_modal is [NO-GUARD | CRITICAL] with guard=wp_ajax_wds-close-welcome-modal and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/core/controllers/class-welcome.php:91` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `arbitrary option NAME`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler save_modal is [NO-GUARD | CRITICAL] with guard=wp_ajax_wds_save_welcome_modal and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/modules/advanced/seomoz/class-controller.php:191` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `arbitrary option NAME`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler update_moz_connection is [ANY-LOGGED-IN? | CRITICAL] with guard=wds-admin-nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/core/admin/class-admin.php:324` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler smartcrawl_dismiss_message is [NO-GUARD | HIGH] with guard=wp_ajax_wds_dismiss_message and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          smartcrawl-seo
Version:         3.16.4
Finding:         lfi via file_get_contents
Status:          likely_true_positive
Candidates:      36  FalsePositives(x-verified): 0
Root Cause:      $config_json = file_get_contents( $_FILES['file']['tmp_name'] ); // phpcs:ignore
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
