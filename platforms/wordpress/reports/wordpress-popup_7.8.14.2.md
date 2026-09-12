# Vulnerability Scan Report — `wordpress-popup` v7.8.14.2

- Generated: 2026-09-08 22:37:38Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8dcc4bec8176ba68193d8c57f381fcfdc79bbbe605d47fb8dbc3f728060b7d00`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔶 axis_review | 14 |
| 🟣 authz_review | 3 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🟣 authz_review | 3 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 2 |

> Knowledge base has 5 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 FILE_UPLOAD — `inc/hustle-modules-common-admin-ajax.php:397` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/inc/hustle-modules-common-admin-ajax.php
+++ b/inc/hustle-modules-common-admin-ajax.php
@@ -397 +397 @@
+				// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 				$wp_file = wp_handle_upload( $file, $overrides );
```

### 🟢 LFI — `inc/hustle-modules-common-admin-ajax.php:410` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/inc/hustle-modules-common-admin-ajax.php
+++ b/inc/hustle-modules-common-admin-ajax.php
@@ -410 +410 @@
+// FIX: use an allowlist; validate_file($file_content) and restrict to a known base dir
 $file_content = file_get_contents( $filename ); // phpcs:ignore WordPress.WP.AlternativeFunctions
```

### 🟢 PLUGIN_INSTALL — `lib/plugins-cross-sell-page/app/rest-endpoints/class-activate-plugin.php:106` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `activate_plugin`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PLUGIN_INSTALL candidate via dataflow [multi-hop]: taint reaches activate_plugin

**Suggested fix (diff):**

```diff
--- a/lib/plugins-cross-sell-page/app/rest-endpoints/class-activate-plugin.php
+++ b/lib/plugins-cross-sell-page/app/rest-endpoints/class-activate-plugin.php
@@ -106 +106 @@
+// FIX: require current_user_can('install_plugins'|'activate_plugins') and a nonce; never take the plugin/theme slug from an unauthenticated request
 $activate = $this->activate_plugin( $plugin_path );
```

### ⚪ PLUGIN_INSTALL — `lib/plugins-cross-sell-page/app/rest-endpoints/class-activate-plugin.php:127` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `activate_plugin`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/plugins-cross-sell-page/app/rest-endpoints/class-activate-plugin.php
+++ b/lib/plugins-cross-sell-page/app/rest-endpoints/class-activate-plugin.php
@@ -127 +127 @@
+	// FIX: require current_user_can('install_plugins'|'activate_plugins') and a nonce; never take the plugin/theme slug from an unauthenticated request
 	public function activate_plugin( string $plugin_slug ) {
```

### ⚪ PLUGIN_INSTALL — `lib/plugins-cross-sell-page/app/rest-endpoints/class-activate-plugin.php:133` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `activate_plugin`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/plugins-cross-sell-page/app/rest-endpoints/class-activate-plugin.php
+++ b/lib/plugins-cross-sell-page/app/rest-endpoints/class-activate-plugin.php
@@ -133 +133 @@
+		// FIX: require current_user_can('install_plugins'|'activate_plugins') and a nonce; never take the plugin/theme slug from an unauthenticated request
 		$activate = activate_plugin( $plugin_slug );
```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/hustle-migration.php:94` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:hustle_migrate_tracking`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax migrate_tracking_and_subscriptions() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/front/hustle-module-front-ajax.php:20` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:hustle_module_viewed`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler module_viewed() writes option/meta/user/post (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/front/hustle-module-front-ajax.php:36` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:hustle_sshare_click_counted`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler update_sshare_click_counter() writes option/meta/user/post (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `inc/providers/infusionsoft/hustle-infusion-soft-oauth-non-hub.php:96` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `secret compared with != not hash_equals`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: secret compared with != not hash_equals (HIGH) from UNSLASHED-REQUEST in validate_callback_request - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `inc/front/hustle-module-front-ajax.php:1256` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler module_viewed is [NO-GUARD | CRITICAL] with guard=wp_ajax_hustle_module_viewed,wp_ajax_nopriv_hustle_module_viewed and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `inc/hustle-migration.php:1336` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler migrate_tracking_and_subscriptions is [NO-GUARD | CRITICAL] with guard=wp_ajax_hustle_migrate_tracking and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `inc/provider/class-hustle-provider-admin-ajax.php:509` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `arbitrary option NAME`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler migrate_aweber is [NO-GUARD | CRITICAL] with guard=wp_ajax_hustle_provider_migrate_aweber and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `inc/provider/class-hustle-provider-admin-ajax.php:533` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `arbitrary option NAME`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler migrate_constantcontact is [NO-GUARD | CRITICAL] with guard=wp_ajax_hustle_provider_migrate_constantcontact and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `inc/provider/class-hustle-provider-admin-ajax.php:576` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler migrate_infusionsoft is [NO-GUARD | CRITICAL] with guard=wp_ajax_hustle_provider_migrate_infusionsoft and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `inc/provider/class-hustle-provider-admin-ajax.php:610` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `arbitrary option NAME`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler migrate_convertkit is [NO-GUARD | CRITICAL] with guard=wp_ajax_hustle_provider_migrate_convertkit and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `inc/provider/class-hustle-provider-admin-ajax.php:652` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `arbitrary option NAME`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler migrate_hubspot is [NO-GUARD | CRITICAL] with guard=wp_ajax_hustle_provider_migrate_hubspot and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `inc/hustle-providers-admin.php:146` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `arbitrary option NAME`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler grab_integration_external_redirect_migration is [ANY-LOGGED-IN? | CRITICAL] with guard=hustle_provider_migrate and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `inc/class-hustle-notifications.php:151` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler dismiss_notification is [NO-GUARD | HIGH] with guard=wp_ajax_hustle_dismiss_notification and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `inc/front/hustle-module-front-ajax.php:1291` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler update_sshare_click_counter is [NO-GUARD | HIGH] with guard=wp_ajax_hustle_sshare_click_counted,wp_ajax_nopriv_hustle_sshare_click_counted and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `inc/provider/class-hustle-provider-admin-ajax.php:340` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `runtime-decided call`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler form_settings is [NO-GUARD | HIGH] with guard=wp_ajax_hustle_provider_form_settings and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `inc/provider/class-hustle-provider-admin-ajax.php:481` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler insert_local_list is [NO-GUARD | HIGH] with guard=wp_ajax_hustle_provider_insert_local_list and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `inc/front/hustle-module-front-ajax.php:268` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler submit_form is [ANY-LOGGED-IN? | HIGH] with guard=hustle_module_form_submit and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `inc/front/hustle-module-front-ajax.php:1204` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/inc/front/hustle-module-front-ajax.php
+++ b/inc/front/hustle-module-front-ajax.php
@@ -1204 +1204 @@
+		// FIX: use an allowlist; validate_file($data) and restrict to a known base dir
 		$data = file_get_contents( 'php://input' );
```

### ⚫ LFI — `inc/front/hustle-module-front-ajax.php:1257` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/inc/front/hustle-module-front-ajax.php
+++ b/inc/front/hustle-module-front-ajax.php
@@ -1257 +1257 @@
+		// FIX: use an allowlist; validate_file($data) and restrict to a known base dir
 		$data = json_decode( file_get_contents( 'php://input' ) );
```

---

```
======================================
Round Summary

Target:          wordpress-popup
Version:         7.8.14.2
Finding:         file_upload via wp_handle_upload
Status:          likely_true_positive
Candidates:      22  FalsePositives(x-verified): 2
Root Cause:      $wp_file = wp_handle_upload( $file, $overrides );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
