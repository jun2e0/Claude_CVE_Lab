# Vulnerability Scan Report — `wp-google-map-plugin` v4.9.6

- Generated: 2026-07-30 08:21:06Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `246e51acafa83767eae89586ab2164579f294a86c0e554b9041d503d9965cbcd`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟡 likely_true_positive_semgrep | 9 |
| 🟢 likely_true_positive_dataflow | 10 |
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 24 |

> Knowledge base has 22 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 XXE — `core/class.importer.php:161` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `simplexml_load`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches simplexml_load with no sanitizer/guard on the path. Dataflow: XXE candidate via dataflow [multi-hop]: taint reaches simplexml_load

**Suggested fix (diff):**

```diff
--- a/core/class.importer.php
+++ b/core/class.importer.php
@@ -161 +161 @@
+				// FIX: libxml_disable_entity_loader(true) / pass LIBXML_NONET|LIBXML_NOENT-free flags and reject DOCTYPE declarations
 				$wpp_xml_datas = simplexml_load_file( $_FILES[ $filename ]['tmp_name'] );
```

### 🟠 OPTIONS_WRITE — `core/class.initiate-core.php:205` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/core/class.initiate-core.php
+++ b/core/class.initiate-core.php
@@ -205 +205 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option( $plugin . '_latest_version', serialize( $response ) );
```

### 🟡 DESERIALIZE — `core/class.initiate-core.php:196` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/class.initiate-core.php
+++ b/core/class.initiate-core.php
@@ -196 +196 @@
+// FIX: json_decode($response) OR unserialize($response, ['allowed_classes' => false])
 $response = (array) maybe_unserialize( $response['body'] );
```

### 🟡 SQLI — `core/class.tabular.php:818` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/class.tabular.php
+++ b/core/class.tabular.php
@@ -818 +818 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $this )   /* never interpolate raw */
 $this->data = $wpdb->get_results( $query_to_run );
```

### 🟡 SQLI — `core/class.tabular.php:833` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/class.tabular.php
+++ b/core/class.tabular.php
@@ -833 +833 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $this )   /* never interpolate raw */
 $this->data = $wpdb->get_results( $query_to_run );
```

### 🟡 DESERIALIZE — `modules/map/model.map.php:445` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/modules/map/model.map.php
+++ b/modules/map/model.map.php
@@ -445 +445 @@
+// FIX: json_decode($map) OR unserialize($map, ['allowed_classes' => false])
 $map->map_all_control = maybe_unserialize( $map->map_all_control );
```

### 🟡 DESERIALIZE — `modules/map/views/form.php:36` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/modules/map/views/form.php
+++ b/modules/map/views/form.php
@@ -36 +36 @@
+// FIX: json_decode($map) OR unserialize($map, ['allowed_classes' => false])
 $map->map_street_view_setting     = maybe_unserialize( $map->map_street_view_setting );
```

### 🟡 DESERIALIZE — `modules/map/views/form.php:40` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/modules/map/views/form.php
+++ b/modules/map/views/form.php
@@ -40 +40 @@
+// FIX: json_decode($map) OR unserialize($map, ['allowed_classes' => false])
 $map->style_google_map            = maybe_unserialize( $map->style_google_map );
```

### 🟡 DESERIALIZE — `modules/map/views/form.php:44` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/modules/map/views/form.php
+++ b/modules/map/views/form.php
@@ -44 +44 @@
+// FIX: json_decode($map) OR unserialize($map, ['allowed_classes' => false])
 $map->map_polyline_setting        = maybe_unserialize( $map->map_polyline_setting );
```

### 🟡 DESERIALIZE — `modules/map/views/form.php:48` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/modules/map/views/form.php
+++ b/modules/map/views/form.php
@@ -48 +48 @@
+// FIX: json_decode($map) OR unserialize($map, ['allowed_classes' => false])
 $map->map_geotags                 = maybe_unserialize( $map->map_geotags );
```

### 🟡 SSRF — `wp-google-map-plugin.php:305` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-google-map-plugin.php
+++ b/wp-google-map-plugin.php
@@ -305 +305 @@
+// FIX: wp_http_validate_url( $input ) + host allowlist before the request
 wp_remote_post(
```

### 🟢 FILE_DELETE — `modules/location/model.location.php:131` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [second-order stored->read]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/modules/location/model.location.php
+++ b/modules/location/model.location.php
@@ -131 +131 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 unlink( $current_csv['file'] );
```

### 🟢 OPTIONS_WRITE — `modules/location/model.location.php:274` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/modules/location/model.location.php
+++ b/modules/location/model.location.php
@@ -274 +274 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'wpgmp_settings', $extra_field_val );
```

### 🟢 OPTIONS_WRITE — `modules/location/model.location.php:348` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/modules/location/model.location.php
+++ b/modules/location/model.location.php
@@ -348 +348 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'wpgmp_settings', $settings );
```

### 🟢 OPTIONS_WRITE — `modules/location/model.location.php:747` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/modules/location/model.location.php
+++ b/modules/location/model.location.php
@@ -747 +747 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'wpgmp_location_extrafields', serialize( $current_extra_fields ) );
```

### 🟢 FILE_DELETE — `modules/location/model.location.php:753` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [second-order stored->read]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/modules/location/model.location.php
+++ b/modules/location/model.location.php
@@ -753 +753 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 unlink( $current_csv['file'] );
```

### 🟢 OPTIONS_WRITE — `modules/location/model.location.php:856` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/modules/location/model.location.php
+++ b/modules/location/model.location.php
@@ -856 +856 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'wpgmp_location_extrafields', array_unique($current_extra_fields) );
```

### 🟢 FILE_DELETE — `modules/location/model.location.php:858` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [second-order stored->read]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/modules/location/model.location.php
+++ b/modules/location/model.location.php
@@ -858 +858 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 unlink( $current_csv['file'] );
```

### 🟢 OPTIONS_WRITE — `modules/settings/model.settings.php:112` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/modules/settings/model.settings.php
+++ b/modules/settings/model.settings.php
@@ -112 +112 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('wpgmp_settings', $settings);
```

### 🟢 OPTIONS_WRITE — `wp-google-map-plugin.php:430` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/wp-google-map-plugin.php
+++ b/wp-google-map-plugin.php
@@ -430 +430 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'wpgmp_settings', $data );
```

### 🟢 OPTIONS_WRITE — `wp-google-map-plugin.php:1345` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/wp-google-map-plugin.php
+++ b/wp-google-map-plugin.php
@@ -1345 +1345 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'wpgmp_settings', $extra_field_val );
```

### 🔵 OPTIONS_WRITE — `modules/location/model.location.php:530` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/modules/location/model.location.php
+++ b/modules/location/model.location.php
@@ -530 +530 @@
+						// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 						update_option( 'wpgmp_current_csv', $movefile );
```

## Cross-verified false positives

### ⚫ LFI — `core/class.importer.php:144` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 independent engines (custom, custom-df) agree tainted input reaches fopen with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/core/class.importer.php
+++ b/core/class.importer.php
@@ -144 +144 @@
+				// FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
 				if ( ( $handle = fopen( $filename, 'r' ) ) !== false ) {
```

### ⚫ LFI — `core/class.importer.php:168` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 independent engines (custom, custom-df) agree tainted input reaches fopen with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/core/class.importer.php
+++ b/core/class.importer.php
@@ -168 +168 @@
+						// FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
 						$handle = fopen( $_FILES[ $filename ]['tmp_name'], 'r' );
```

### ⚫ LFI — `core/class.importer.php:183` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/core/class.importer.php
+++ b/core/class.importer.php
@@ -183 +183 @@
+					// FIX: use an allowlist; validate_file($wpp_json_datas) and restrict to a known base dir
 					$wpp_json_datas = file_get_contents( $_FILES[ $filename ]['tmp_name'] );
```

### ⚫ SSRF — `core/class.initiate-core.php:133` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/class.initiate-core.php
+++ b/core/class.initiate-core.php
@@ -133 +133 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( $url, $args );
```

### ⚫ SSRF — `core/class.initiate-core.php:195` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/class.initiate-core.php
+++ b/core/class.initiate-core.php
@@ -195 +195 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( $url, $args );
```

### ⚫ DESERIALIZE — `classes/wpgmp-helper.php:448` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/classes/wpgmp-helper.php
+++ b/classes/wpgmp-helper.php
@@ -448 +448 @@
+// FIX: json_decode($wpgmp_settings) OR unserialize($wpgmp_settings, ['allowed_classes' => false])
 $wpgmp_settings = maybe_unserialize( get_option( 'wpgmp_settings') );
```

### ⚫ DESERIALIZE — `classes/wpgmp-helper.php:460` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/classes/wpgmp-helper.php
+++ b/classes/wpgmp-helper.php
@@ -460 +460 @@
+// FIX: json_decode($wpgmp_settings) OR unserialize($wpgmp_settings, ['allowed_classes' => false])
 $wpgmp_settings = maybe_unserialize( get_option( 'wpgmp_settings') );
```

### ⚫ DESERIALIZE — `classes/wpgmp-helper.php:475` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/classes/wpgmp-helper.php
+++ b/classes/wpgmp-helper.php
@@ -475 +475 @@
+// FIX: json_decode($wpgmp_settings) OR unserialize($wpgmp_settings, ['allowed_classes' => false])
 $wpgmp_settings = maybe_unserialize( get_option( 'wpgmp_settings') );
```

### ⚫ DESERIALIZE — `classes/wpgmp-helper.php:485` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/classes/wpgmp-helper.php
+++ b/classes/wpgmp-helper.php
@@ -485 +485 @@
+// FIX: json_decode($settings) OR unserialize($settings, ['allowed_classes' => false])
 $settings = maybe_unserialize(get_option('wpgmp_settings'));
```

### ⚫ DESERIALIZE — `classes/wpgmp-template.php:28` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $tableinfo); second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/classes/wpgmp-template.php
+++ b/classes/wpgmp-template.php
@@ -28 +28 @@
+// FIX: json_decode($dubug_info) OR unserialize($dubug_info, ['allowed_classes' => false])
 $dubug_info  = maybe_unserialize( get_option( 'wpgmp_settings' ) );
```

### ⚫ DESERIALIZE — `core/class.notifications.php:33` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/core/class.notifications.php
+++ b/core/class.notifications.php
@@ -33 +33 @@
+// FIX: json_decode($wpgmp_settings) OR unserialize($wpgmp_settings, ['allowed_classes' => false])
 $wpgmp_settings = 	maybe_unserialize( get_option( 'wpgmp_settings' ) );
```

### ⚫ PATH_TRAVERSAL — `modules/location/model.location.php:131` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [second-order stored->read]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/modules/location/model.location.php
+++ b/modules/location/model.location.php
@@ -131 +131 @@
+// FIX: sanitize_file_name( basename( $current_csv['file'] ) ) + base-dir containment check
 unlink( $current_csv['file'] );
```

### ⚫ DESERIALIZE — `modules/location/model.location.php:619` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/modules/location/model.location.php
+++ b/modules/location/model.location.php
@@ -619 +619 @@
+// FIX: json_decode($current_extra_fields) OR unserialize($current_extra_fields, ['allowed_classes' => false])
 $current_extra_fields = maybe_unserialize( get_option( 'wpgmp_location_extrafields' ) );
```

### ⚫ PATH_TRAVERSAL — `modules/location/model.location.php:753` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [second-order stored->read]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/modules/location/model.location.php
+++ b/modules/location/model.location.php
@@ -753 +753 @@
+// FIX: sanitize_file_name( basename( $current_csv['file'] ) ) + base-dir containment check
 unlink( $current_csv['file'] );
```

### ⚫ DESERIALIZE — `modules/location/model.location.php:814` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/modules/location/model.location.php
+++ b/modules/location/model.location.php
@@ -814 +814 @@
+// FIX: json_decode($current_extra_fields) OR unserialize($current_extra_fields, ['allowed_classes' => false])
 $current_extra_fields = (array) maybe_unserialize( get_option( 'wpgmp_location_extrafields' ) );
```

### ⚫ PATH_TRAVERSAL — `modules/location/model.location.php:858` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [second-order stored->read]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/modules/location/model.location.php
+++ b/modules/location/model.location.php
@@ -858 +858 @@
+// FIX: sanitize_file_name( basename( $current_csv['file'] ) ) + base-dir containment check
 unlink( $current_csv['file'] );
```

### ⚫ DESERIALIZE — `modules/settings/model.settings.php:48` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/modules/settings/model.settings.php
+++ b/modules/settings/model.settings.php
@@ -48 +48 @@
+// FIX: json_decode($wpgmp_saved_settings) OR unserialize($wpgmp_saved_settings, ['allowed_classes' => false])
 $wpgmp_saved_settings = maybe_unserialize(get_option('wpgmp_settings'));
```

### ⚫ DESERIALIZE — `wp-google-map-plugin.php:421` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. [authz] entry=unauth; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/wp-google-map-plugin.php
+++ b/wp-google-map-plugin.php
@@ -421 +421 @@
+// FIX: json_decode($data) OR unserialize($data, ['allowed_classes' => false])
 $data = maybe_unserialize( $data );
```

### ⚫ FILE_UPLOAD — `modules/location/model.location.php:525` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 engines agree input reaches wp_handle_upload, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/modules/location/model.location.php
+++ b/modules/location/model.location.php
@@ -525 +525 @@
+					// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 					$movefile = wp_handle_upload( $_FILES['import_file'], array( 'test_form' => false ) );
```

### ⚫ DESERIALIZE — `modules/map/model.map.php:264` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 3 engines agree input reaches maybe_unserialize, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/modules/map/model.map.php
+++ b/modules/map/model.map.php
@@ -264 +264 @@
+					// FIX: json_decode($map_settings) OR unserialize($map_settings, ['allowed_classes' => false])
 					$map_settings = maybe_unserialize( base64_decode( $import_code ) );
```

### ⚫ DESERIALIZE — `modules/location/model.location.php:439` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/modules/location/model.location.php
+++ b/modules/location/model.location.php
@@ -439 +439 @@
+			// FIX: json_decode($extra_fields) OR unserialize($extra_fields, ['allowed_classes' => false])
 			$extra_fields = maybe_unserialize( get_option( 'wpgmp_location_extrafields', [] ) );
```

### ⚫ BROKEN_ACCESS_CONTROL — `wp-google-map-plugin.php:105` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unauth-ajax:wpgmp_submit_uninstall_reason_action`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. unauth-ajax entry 'wpgmp_submit_uninstall_reason_action' -> wpgmp_submit_uninstall_reason_action() (handler unresolved; review authorization)

**Suggested fix (diff):**

```diff

```

### ⚫ BROKEN_ACCESS_CONTROL — `core/class.initiate-core.php:25` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `authed-ajax:fc_communication`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Authenticated ajax fc_communication() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### ⚫ BROKEN_ACCESS_CONTROL — `core/class.initiate-core.php:26` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `authed-ajax:check_products_updates`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Authenticated ajax check_products_updates() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wp-google-map-plugin
Version:         4.9.6
Finding:         xxe via simplexml_load
Status:          likely_true_positive
Candidates:      22  FalsePositives(x-verified): 24
Root Cause:      $wpp_xml_datas = simplexml_load_file( $_FILES[ $filename ]['tmp_name'] );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
