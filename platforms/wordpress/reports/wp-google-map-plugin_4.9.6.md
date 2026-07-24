# Vulnerability Scan Report — `wp-google-map-plugin` v4.9.6

- Generated: 2026-07-24 11:03:44Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `246e51acafa83767eae89586ab2164579f294a86c0e554b9041d503d9965cbcd`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| 🟢 likely_true_positive_dataflow | 13 |
| 🔵 inconclusive_authgated | 2 |
| 🟣 authz_review | 3 |
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### 🟠 LFI — `core/class.importer.php:144` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches fopen with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/core/class.importer.php
+++ b/core/class.importer.php
@@ -144 +144 @@
+				// FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
 				if ( ( $handle = fopen( $filename, 'r' ) ) !== false ) {
```

### 🟠 LFI — `core/class.importer.php:168` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches fopen with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/core/class.importer.php
+++ b/core/class.importer.php
@@ -168 +168 @@
+						// FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
 						$handle = fopen( $_FILES[ $filename ]['tmp_name'], 'r' );
```

### 🟠 LFI — `core/class.importer.php:183` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/core/class.importer.php
+++ b/core/class.importer.php
@@ -183 +183 @@
+					// FIX: use an allowlist; validate_file($wpp_json_datas) and restrict to a known base dir
 					$wpp_json_datas = file_get_contents( $_FILES[ $filename ]['tmp_name'] );
```

### 🟢 DESERIALIZE — `classes/wpgmp-helper.php:448` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/classes/wpgmp-helper.php
+++ b/classes/wpgmp-helper.php
@@ -448 +448 @@
+// FIX: json_decode($wpgmp_settings) OR unserialize($wpgmp_settings, ['allowed_classes' => false])
 $wpgmp_settings = maybe_unserialize( get_option( 'wpgmp_settings') );
```

### 🟢 DESERIALIZE — `classes/wpgmp-helper.php:460` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/classes/wpgmp-helper.php
+++ b/classes/wpgmp-helper.php
@@ -460 +460 @@
+// FIX: json_decode($wpgmp_settings) OR unserialize($wpgmp_settings, ['allowed_classes' => false])
 $wpgmp_settings = maybe_unserialize( get_option( 'wpgmp_settings') );
```

### 🟢 DESERIALIZE — `classes/wpgmp-helper.php:475` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/classes/wpgmp-helper.php
+++ b/classes/wpgmp-helper.php
@@ -475 +475 @@
+// FIX: json_decode($wpgmp_settings) OR unserialize($wpgmp_settings, ['allowed_classes' => false])
 $wpgmp_settings = maybe_unserialize( get_option( 'wpgmp_settings') );
```

### 🟢 DESERIALIZE — `classes/wpgmp-helper.php:485` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/classes/wpgmp-helper.php
+++ b/classes/wpgmp-helper.php
@@ -485 +485 @@
+// FIX: json_decode($settings) OR unserialize($settings, ['allowed_classes' => false])
 $settings = maybe_unserialize(get_option('wpgmp_settings'));
```

### 🟢 DESERIALIZE — `classes/wpgmp-template.php:28` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $tableinfo); second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/classes/wpgmp-template.php
+++ b/classes/wpgmp-template.php
@@ -28 +28 @@
+// FIX: json_decode($dubug_info) OR unserialize($dubug_info, ['allowed_classes' => false])
 $dubug_info  = maybe_unserialize( get_option( 'wpgmp_settings' ) );
```

### 🟢 DESERIALIZE — `core/class.notifications.php:33` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/core/class.notifications.php
+++ b/core/class.notifications.php
@@ -33 +33 @@
+// FIX: json_decode($wpgmp_settings) OR unserialize($wpgmp_settings, ['allowed_classes' => false])
 $wpgmp_settings = 	maybe_unserialize( get_option( 'wpgmp_settings' ) );
```

### 🟢 PATH_TRAVERSAL — `modules/location/model.location.php:131` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [second-order stored->read]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/modules/location/model.location.php
+++ b/modules/location/model.location.php
@@ -131 +131 @@
+// FIX: sanitize_file_name( basename( $current_csv['file'] ) ) + base-dir containment check
 unlink( $current_csv['file'] );
```

### 🟢 DESERIALIZE — `modules/location/model.location.php:619` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/modules/location/model.location.php
+++ b/modules/location/model.location.php
@@ -619 +619 @@
+// FIX: json_decode($current_extra_fields) OR unserialize($current_extra_fields, ['allowed_classes' => false])
 $current_extra_fields = maybe_unserialize( get_option( 'wpgmp_location_extrafields' ) );
```

### 🟢 PATH_TRAVERSAL — `modules/location/model.location.php:753` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [second-order stored->read]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/modules/location/model.location.php
+++ b/modules/location/model.location.php
@@ -753 +753 @@
+// FIX: sanitize_file_name( basename( $current_csv['file'] ) ) + base-dir containment check
 unlink( $current_csv['file'] );
```

### 🟢 DESERIALIZE — `modules/location/model.location.php:814` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/modules/location/model.location.php
+++ b/modules/location/model.location.php
@@ -814 +814 @@
+// FIX: json_decode($current_extra_fields) OR unserialize($current_extra_fields, ['allowed_classes' => false])
 $current_extra_fields = (array) maybe_unserialize( get_option( 'wpgmp_location_extrafields' ) );
```

### 🟢 PATH_TRAVERSAL — `modules/location/model.location.php:858` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [second-order stored->read]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/modules/location/model.location.php
+++ b/modules/location/model.location.php
@@ -858 +858 @@
+// FIX: sanitize_file_name( basename( $current_csv['file'] ) ) + base-dir containment check
 unlink( $current_csv['file'] );
```

### 🟢 DESERIALIZE — `modules/settings/model.settings.php:48` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/modules/settings/model.settings.php
+++ b/modules/settings/model.settings.php
@@ -48 +48 @@
+// FIX: json_decode($wpgmp_saved_settings) OR unserialize($wpgmp_saved_settings, ['allowed_classes' => false])
 $wpgmp_saved_settings = maybe_unserialize(get_option('wpgmp_settings'));
```

### 🟢 DESERIALIZE — `wp-google-map-plugin.php:421` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/wp-google-map-plugin.php
+++ b/wp-google-map-plugin.php
@@ -421 +421 @@
+// FIX: json_decode($data) OR unserialize($data, ['allowed_classes' => false])
 $data = maybe_unserialize( $data );
```

### 🔵 FILE_UPLOAD — `modules/location/model.location.php:525` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_handle_upload, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/modules/location/model.location.php
+++ b/modules/location/model.location.php
@@ -525 +525 @@
+					// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 					$movefile = wp_handle_upload( $_FILES['import_file'], array( 'test_form' => false ) );
```

### 🔵 DESERIALIZE — `modules/map/model.map.php:264` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches maybe_unserialize, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/modules/map/model.map.php
+++ b/modules/map/model.map.php
@@ -264 +264 @@
+					// FIX: json_decode($map_settings) OR unserialize($map_settings, ['allowed_classes' => false])
 					$map_settings = maybe_unserialize( base64_decode( $import_code ) );
```

### ⚪ DESERIALIZE — `modules/location/model.location.php:439` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/modules/location/model.location.php
+++ b/modules/location/model.location.php
@@ -439 +439 @@
+			// FIX: json_decode($extra_fields) OR unserialize($extra_fields, ['allowed_classes' => false])
 			$extra_fields = maybe_unserialize( get_option( 'wpgmp_location_extrafields', [] ) );
```

### 🟣 BROKEN_ACCESS_CONTROL — `wp-google-map-plugin.php:105` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpgmp_submit_uninstall_reason_action`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax entry 'wpgmp_submit_uninstall_reason_action' -> wpgmp_submit_uninstall_reason_action() (handler unresolved; review authorization)

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `core/class.initiate-core.php:25` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:fc_communication`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax fc_communication() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `core/class.initiate-core.php:26` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:check_products_updates`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax check_products_updates() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wp-google-map-plugin
Version:         4.9.6
Finding:         lfi via fopen
Status:          likely_true_positive
Candidates:      22  FalsePositives(x-verified): 0
Root Cause:      if ( ( $handle = fopen( $filename, 'r' ) ) !== false ) {
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
