# Vulnerability Scan Report — `modula-best-grid-gallery` v3.0.22

- Generated: 2026-12-09 11:38:54Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `099c69a74ccae08fc906575f3bbfcaf8b2c631e516f941e9d8dbae884f406009`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| 🔶 axis_review | 9 |
| 🟣 authz_review | 4 |
| 🟢 likely_true_positive_dataflow | 7 |
| 🟣 authz_review | 4 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 2 |

> Knowledge base has 24 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 PLUGIN_INSTALL — `includes/admin/rest-api/class-modula-migrator-rest.php:236` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `activate_plugin`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches activate_plugin with no sanitizer/guard on the path. Dataflow: PLUGIN_INSTALL candidate via dataflow [interprocedural (param $plugin_slug)]: taint reaches activate_plugin

**Suggested fix (diff):**

```diff
--- a/includes/admin/rest-api/class-modula-migrator-rest.php
+++ b/includes/admin/rest-api/class-modula-migrator-rest.php
@@ -236 +236 @@
+		// FIX: require current_user_can('install_plugins'|'activate_plugins') and a nonce; never take the plugin/theme slug from an unauthenticated request
 		$result = activate_plugin( $plugin );
```

### 🟠 PLUGIN_INSTALL — `includes/admin/wpchill/class-wpchill-rest-api.php:132` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `activate_plugin`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches activate_plugin with no sanitizer/guard on the path. Dataflow: PLUGIN_INSTALL candidate via dataflow [multi-hop]: taint reaches activate_plugin

**Suggested fix (diff):**

```diff
--- a/includes/admin/wpchill/class-wpchill-rest-api.php
+++ b/includes/admin/wpchill/class-wpchill-rest-api.php
@@ -132 +132 @@
+		// FIX: require current_user_can('install_plugins'|'activate_plugins') and a nonce; never take the plugin/theme slug from an unauthenticated request
 		return rest_ensure_response( $this->activate_plugin( $plugin_slug ) );
```

### 🟠 PLUGIN_INSTALL — `includes/admin/wpchill/class-wpchill-rest-api.php:154` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `activate_plugin`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches activate_plugin with no sanitizer/guard on the path. Dataflow: PLUGIN_INSTALL candidate via dataflow [interprocedural (param $plugin_slug)]: taint reaches activate_plugin

**Suggested fix (diff):**

```diff
--- a/includes/admin/wpchill/class-wpchill-rest-api.php
+++ b/includes/admin/wpchill/class-wpchill-rest-api.php
@@ -154 +154 @@
+		// FIX: require current_user_can('install_plugins'|'activate_plugins') and a nonce; never take the plugin/theme slug from an unauthenticated request
 		$result = activate_plugin( $plugin_slug );
```

### 🟢 XSS — `includes/admin/cpt/class-modula-field-builder.php:289` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/cpt/class-modula-field-builder.php
+++ b/includes/admin/cpt/class-modula-field-builder.php
@@ -289 +289 @@
+// FIX: esc_html( $option )   /* or esc_attr / wp_kses_post depending on context */
 echo '<input type="radio" id="modula-upload-position-start" name="modula-settings[upload_position]" value="start" ' . checked( $option, 'start', false ) . '>';
```

### 🟢 PLUGIN_INSTALL — `includes/admin/rest-api/class-modula-migrator-rest.php:192` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `install_plugin`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PLUGIN_INSTALL candidate via dataflow [multi-hop]: taint reaches install_plugin

**Suggested fix (diff):**

```diff
--- a/includes/admin/rest-api/class-modula-migrator-rest.php
+++ b/includes/admin/rest-api/class-modula-migrator-rest.php
@@ -192 +192 @@
+// FIX: require current_user_can('install_plugins'|'activate_plugins') and a nonce; never take the plugin/theme slug from an unauthenticated request
 $result   = $upgrader->install( $download_url );
```

### 🟢 RCE — `includes/v2/mcp/class-clients.php:148` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $client)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/v2/mcp/class-clients.php
+++ b/includes/v2/mcp/class-clients.php
@@ -148 +148 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $config ) + allowlist
 $config = call_user_func( self::definitions()[ $client ]['fallback'], $credential, self::server_name() );
```

### 🟢 OPTIONS_WRITE — `includes/v2/mcp/class-connection-switch.php:40` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $on)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/v2/mcp/class-connection-switch.php
+++ b/includes/v2/mcp/class-connection-switch.php
@@ -40 +40 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 if ( ! update_option( self::OPTION, $on ? '1' : '0', true ) ) {
```

### 🟢 OPTIONS_WRITE — `includes/v2/mcp/class-oauth-clients.php:59` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $metadata)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/v2/mcp/class-oauth-clients.php
+++ b/includes/v2/mcp/class-oauth-clients.php
@@ -59 +59 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 if ( ! update_option( self::OPTION, $clients, false ) ) {
```

### 🟢 HEADER_INJECTION — `includes/v2/rest/class-mcp-connections-controller.php:267` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [interprocedural (param $payload)]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/v2/rest/class-mcp-connections-controller.php
+++ b/includes/v2/rest/class-mcp-connections-controller.php
@@ -267 +267 @@
+// FIX: strip CR/LF and sanitize before header( $response )
 $response->header( 'Cache-Control', 'no-store' );
```

### 🟢 HEADER_INJECTION — `includes/v2/rest/class-oauth-controller.php:179` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [interprocedural (param $result)]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/v2/rest/class-oauth-controller.php
+++ b/includes/v2/rest/class-oauth-controller.php
@@ -179 +179 @@
+// FIX: strip CR/LF and sanitize before header( $response )
 $response->header( 'Cache-Control', 'no-store' );
```

### ⚪ PLUGIN_INSTALL — `includes/admin/wpchill/class-wpchill-rest-api.php:141` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `activate_plugin`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin/wpchill/class-wpchill-rest-api.php
+++ b/includes/admin/wpchill/class-wpchill-rest-api.php
@@ -141 +141 @@
+	// FIX: require current_user_can('install_plugins'|'activate_plugins') and a nonce; never take the plugin/theme slug from an unauthenticated request
 	private function activate_plugin( $plugin_slug ) {
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/class-modula-admin.php:15` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:modula_lbu_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax modula_lbu_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/features/migrate/wp-core-gallery/class-modula-wp-core-gallery-importer.php:26` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:modula_importer_wp_core_gallery_import`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wp_core_gallery_import() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/libraries/class-modula-review.php:34` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:epsilon_modula_review`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/uninstall/class-modula-uninstall.php:20` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:modula_uninstall_plugin`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax modula_uninstall_plugin() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/core/compatibility/class-ai-compatibility.php:37` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=modula_ai_api_key, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/features/migrate/class-modula-custom-url-hybrid-migration.php:311` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from RAW-BODY reaches a maybe_unserialize store (key=modula_settings_v2, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/features/migrate/class-modula-migrator-detector.php:324` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/features/telemetry/class-wpchill-telemetry-core.php:141` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/libraries/class-modula-review.php:57` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=modula-rate-time, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/libraries/class-modula-review.php:128` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=modula-rate-time, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/v2/class-meta-sync.php:459` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=freeform_placements, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/v2/class-meta-sync.php:1135` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=modula-images, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/v2/rest/class-gallery-upload-controller.php:704` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=modula-images, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/admin/cpt/class-modula-cpt.php:1868` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/cpt/class-modula-cpt.php
+++ b/includes/admin/cpt/class-modula-cpt.php
@@ -1868 +1868 @@
+			// FIX: esc_html( $_GET['gallery_type'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="gallery_type" class="post_gallery_type_page" value="<?php echo isset( $_GET['gallery_type'] ) ? esc_attr( $_GET['gallery_type'] ) : 'all'; ?>" />
```

### ⚫ XSS — `includes/admin/helpers/class-modula-gallery-upload.php:1179` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/helpers/class-modula-gallery-upload.php
+++ b/includes/admin/helpers/class-modula-gallery-upload.php
@@ -1179 +1179 @@
-			echo '<input type="hidden" value="' . absint($_GET['post_id']) . '" name="post_ID" id="post_ID">'; // phpcs:ignore 
+			// FIX: esc_html( $_GET['post_id'] )   /* or esc_attr / wp_kses_post depending on context */
+			echo '<input type="hidden" value="' . absint($_GET['post_id']) . '" name="post_ID" id="post_ID">'; // phpcs:ignore
```

---

```
======================================
Round Summary

Target:          modula-best-grid-gallery
Version:         3.0.22
Finding:         plugin_install via activate_plugin
Status:          likely_true_positive
Candidates:      24  FalsePositives(x-verified): 2
Root Cause:      $result = activate_plugin( $plugin );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
