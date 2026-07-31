# Vulnerability Scan Report — `nextgen-gallery` v4.2.4

- Generated: 2026-07-31 00:59:27Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `bcaec9c672a9167e47ce331babe9a124a536829c5cbbd2e5127725688dd9c981`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 19 |
| ⚪ needs_review | 7 |
| ⚫ likely_false_positive | 6 |

> Knowledge base has 27 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 SQLI — `src/REST/DataMappers/GalleryREST.php:1014` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wpdb->get_var with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [interprocedural (param $gallery)]: taint reaches wpdb->get_var

**Suggested fix (diff):**

```diff
--- a/src/REST/DataMappers/GalleryREST.php
+++ b/src/REST/DataMappers/GalleryREST.php
@@ -1014 +1014 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $gallery )   /* never interpolate raw */
 		$gallery->counter = $wpdb->get_var(
```

### 🟠 PLUGIN_INSTALL — `src/REST/DataMappers/PluginManagementREST.php:212` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `install_plugin`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches install_plugin with no sanitizer/guard on the path. Dataflow: PLUGIN_INSTALL candidate via dataflow [interprocedural (param $request)]: taint reaches install_plugin

**Suggested fix (diff):**

```diff
--- a/src/REST/DataMappers/PluginManagementREST.php
+++ b/src/REST/DataMappers/PluginManagementREST.php
@@ -212 +212 @@
+			// FIX: require current_user_can('install_plugins'|'activate_plugins') and a nonce; never take the plugin/theme slug from an unauthenticated request
 			$result    = $installer->install( $download_url );
```

### 🟡 LFI — `products/photocrati_nextgen/modules/nextgen_addgallery_page/package.module.nextgen_addgallery_page.php:353` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/products/photocrati_nextgen/modules/nextgen_addgallery_page/package.module.nextgen_addgallery_page.php
+++ b/products/photocrati_nextgen/modules/nextgen_addgallery_page/package.module.nextgen_addgallery_page.php
@@ -353 +353 @@
+// FIX: use an allowlist; validate_file($file_data) and restrict to a known base dir
 $file_data = @file_get_contents($abspath);
```

### 🟢 PATH_TRAVERSAL — `products/photocrati_nextgen/modules/legacy_compat/package.module.legacy_compat.php:3464` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `copy`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $image)]: taint reaches copy

**Suggested fix (diff):**

```diff
--- a/products/photocrati_nextgen/modules/legacy_compat/package.module.legacy_compat.php
+++ b/products/photocrati_nextgen/modules/legacy_compat/package.module.legacy_compat.php
@@ -3464 +3464 @@
+// FIX: sanitize_file_name( basename( $backup_abspath ) ) + base-dir containment check
 if (@copy($backup_abspath, $full_abspath)) {
```

### 🟢 LFI — `src/DataStorage/EXIFWriter.php:49` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $filename)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/DataStorage/EXIFWriter.php
+++ b/src/DataStorage/EXIFWriter.php
@@ -49 +49 @@
+// FIX: use an allowlist; validate_file($data) and restrict to a known base dir
 $data = new PelDataWindow( @file_get_contents( $filename ) );
```

### 🟢 XXE — `src/DataStorage/EXIFWriter.php:55` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `DOMDocument_load`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XXE candidate via dataflow [interprocedural (param $filename)]: taint reaches DOMDocument_load

**Suggested fix (diff):**

```diff
--- a/src/DataStorage/EXIFWriter.php
+++ b/src/DataStorage/EXIFWriter.php
@@ -55 +55 @@
+// FIX: libxml_disable_entity_loader(true) / pass LIBXML_NONET|LIBXML_NOENT-free flags and reject DOCTYPE declarations
 @$jpeg->load( $data );
```

### 🟢 XXE — `src/DataStorage/EXIFWriter.php:69` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `DOMDocument_load`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XXE candidate via dataflow [interprocedural (param $filename)]: taint reaches DOMDocument_load

**Suggested fix (diff):**

```diff
--- a/src/DataStorage/EXIFWriter.php
+++ b/src/DataStorage/EXIFWriter.php
@@ -69 +69 @@
+// FIX: libxml_disable_entity_loader(true) / pass LIBXML_NONET|LIBXML_NOENT-free flags and reject DOCTYPE declarations
 $tiff->load( $data );
```

### 🟢 LFI — `src/DataStorage/EXIFWriter.php:259` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $data/$filename)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/DataStorage/EXIFWriter.php
+++ b/src/DataStorage/EXIFWriter.php
@@ -259 +259 @@
+// FIX: use an allowlist; validate_file($new_file_contents) and restrict to a known base dir
 $new_file_contents = @file_get_contents( $filename );
```

### 🟢 LFI — `src/DataStorage/EXIFWriter.php:307` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $data/$filename)]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/src/DataStorage/EXIFWriter.php
+++ b/src/DataStorage/EXIFWriter.php
@@ -307 +307 @@
+// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 $file = @fopen( $filename, 'wb' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen, WordPress.PHP.NoSilencedErrors.Discouraged
```

### 🟢 PATH_TRAVERSAL — `src/DataStorage/EXIFWriter.php:309` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $data/$filename)]: taint reaches fwrite

**Suggested fix (diff):**

```diff
--- a/src/DataStorage/EXIFWriter.php
+++ b/src/DataStorage/EXIFWriter.php
@@ -309 +309 @@
+// FIX: sanitize_file_name( basename( $file ) ) + base-dir containment check
 return @fwrite( $file, $new_iptc . $new_file_contents ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, WordPress.PHP.NoSilencedErrors.Discouraged
```

### 🟢 PATH_TRAVERSAL — `src/DataStorage/Manager.php:1998` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `copy`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $image)]: taint reaches copy

**Suggested fix (diff):**

```diff
--- a/src/DataStorage/Manager.php
+++ b/src/DataStorage/Manager.php
@@ -1998 +1998 @@
+// FIX: sanitize_file_name( basename( $backup_abspath ) ) + base-dir containment check
 if ( @copy( $backup_abspath, $full_abspath ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
```

### 🟢 PATH_TRAVERSAL — `src/REST/DataMappers/GalleryREST.php:800` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `scandir`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches scandir

**Suggested fix (diff):**

```diff
--- a/src/REST/DataMappers/GalleryREST.php
+++ b/src/REST/DataMappers/GalleryREST.php
@@ -800 +800 @@
+// FIX: sanitize_file_name( basename( $new_images_list ) ) + base-dir containment check
 $new_images_list = \nggAdmin::scandir( $gallery_path );
```

### 🟢 OPTIONS_WRITE — `src/REST/DataMappers/ImageOperationsREST.php:673` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $image); second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/src/REST/DataMappers/ImageOperationsREST.php
+++ b/src/REST/DataMappers/ImageOperationsREST.php
@@ -673 +673 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'ngg_options', $ngg_options );
```

### 🟢 OPTIONS_WRITE — `src/REST/DataMappers/ImageOperationsREST.php:680` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $image); second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/src/REST/DataMappers/ImageOperationsREST.php
+++ b/src/REST/DataMappers/ImageOperationsREST.php
@@ -680 +680 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'ngg_options', $original_options );
```

### 🟢 OPTIONS_WRITE — `src/REST/DataMappers/ImageOperationsREST.php:699` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $image); second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/src/REST/DataMappers/ImageOperationsREST.php
+++ b/src/REST/DataMappers/ImageOperationsREST.php
@@ -699 +699 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'ngg_options', $original_options );
```

### 🟢 OPTIONS_WRITE — `src/REST/DataMappers/ImageOperationsREST.php:935` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/src/REST/DataMappers/ImageOperationsREST.php
+++ b/src/REST/DataMappers/ImageOperationsREST.php
@@ -935 +935 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'ngg_options', $ngg_options );
```

### 🟢 OPTIONS_WRITE — `src/REST/DataMappers/ImageOperationsREST.php:1032` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/src/REST/DataMappers/ImageOperationsREST.php
+++ b/src/REST/DataMappers/ImageOperationsREST.php
@@ -1032 +1032 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'ngg_options', $original_ngg_options );
```

### 🟢 OPTIONS_WRITE — `src/REST/DataMappers/ImageOperationsREST.php:1040` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/src/REST/DataMappers/ImageOperationsREST.php
+++ b/src/REST/DataMappers/ImageOperationsREST.php
@@ -1040 +1040 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'ngg_options', $original_ngg_options );
```

### 🟢 PATH_TRAVERSAL — `src/REST/DataMappers/ImageOperationsREST.php:1107` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `copy`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches copy

**Suggested fix (diff):**

```diff
--- a/src/REST/DataMappers/ImageOperationsREST.php
+++ b/src/REST/DataMappers/ImageOperationsREST.php
@@ -1107 +1107 @@
+// FIX: sanitize_file_name( basename( $original_path ) ) + base-dir containment check
 copy( $original_path, $backup_path );
```

### 🟢 PATH_TRAVERSAL — `src/REST/DataMappers/ImageOperationsREST.php:1123` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `copy`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches copy

**Suggested fix (diff):**

```diff
--- a/src/REST/DataMappers/ImageOperationsREST.php
+++ b/src/REST/DataMappers/ImageOperationsREST.php
@@ -1123 +1123 @@
+// FIX: sanitize_file_name( basename( $backup_path ) ) + base-dir containment check
 copy( $backup_path, $original_path );
```

### 🟢 PATH_TRAVERSAL — `src/REST/DataMappers/ImageOperationsREST.php:1151` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `copy`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches copy

**Suggested fix (diff):**

```diff
--- a/src/REST/DataMappers/ImageOperationsREST.php
+++ b/src/REST/DataMappers/ImageOperationsREST.php
@@ -1151 +1151 @@
+// FIX: sanitize_file_name( basename( $backup_path ) ) + base-dir containment check
 copy( $backup_path, $original_path );
```

### 🟢 PATH_TRAVERSAL — `src/REST/DataMappers/SettingsREST.php:699` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/src/REST/DataMappers/SettingsREST.php
+++ b/src/REST/DataMappers/SettingsREST.php
@@ -699 +699 @@
+// FIX: sanitize_file_name( basename( $tmp_path ) ) + base-dir containment check
 file_put_contents( $tmp_path, $body ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
```

### ⚪ PATH_TRAVERSAL — `products/photocrati_nextgen/modules/legacy_compat/package.module.legacy_compat.php:3260` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/products/photocrati_nextgen/modules/legacy_compat/package.module.legacy_compat.php
+++ b/products/photocrati_nextgen/modules/legacy_compat/package.module.legacy_compat.php
@@ -3260 +3260 @@
+                    // FIX: sanitize_file_name( basename( $file ) ) + base-dir containment check
                     @unlink($file->getPathname());
```

### ⚪ FILE_DELETE — `products/photocrati_nextgen/modules/legacy_compat/package.module.legacy_compat.php:3260` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/products/photocrati_nextgen/modules/legacy_compat/package.module.legacy_compat.php
+++ b/products/photocrati_nextgen/modules/legacy_compat/package.module.legacy_compat.php
@@ -3260 +3260 @@
+                    // FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
                     @unlink($file->getPathname());
```

### ⚪ PATH_TRAVERSAL — `products/photocrati_nextgen/modules/legacy_compat/package.module.legacy_compat.php:5491` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `scandir`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/products/photocrati_nextgen/modules/legacy_compat/package.module.legacy_compat.php
+++ b/products/photocrati_nextgen/modules/legacy_compat/package.module.legacy_compat.php
@@ -5491 +5491 @@
+        // FIX: sanitize_file_name( basename( $abspath ) ) + base-dir containment check
         foreach (scandir($abspath) as $file) {
```

### ⚪ PATH_TRAVERSAL — `src/DataStorage/Manager.php:1729` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/DataStorage/Manager.php
+++ b/src/DataStorage/Manager.php
@@ -1729 +1729 @@
+					// FIX: sanitize_file_name( basename( $file ) ) + base-dir containment check
 					@unlink( $file->getPathname() ); // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink, WordPress.PHP.NoSilencedErrors.Discouraged
```

### ⚪ FILE_DELETE — `src/DataStorage/Manager.php:1729` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/DataStorage/Manager.php
+++ b/src/DataStorage/Manager.php
@@ -1729 +1729 @@
+					// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 					@unlink( $file->getPathname() ); // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink, WordPress.PHP.NoSilencedErrors.Discouraged
```

### ⚪ PATH_TRAVERSAL — `src/DataStorage/Manager.php:2830` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `scandir`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/DataStorage/Manager.php
+++ b/src/DataStorage/Manager.php
@@ -2830 +2830 @@
+		// FIX: sanitize_file_name( basename( $abspath ) ) + base-dir containment check
 		foreach ( scandir( $abspath ) as $file ) {
```

### ⚪ SQLI — `src/REST/DataMappers/GalleryREST.php:966` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/REST/DataMappers/GalleryREST.php
+++ b/src/REST/DataMappers/GalleryREST.php
@@ -966 +966 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $gallery )   /* never interpolate raw */
 		$gallery->counter = $wpdb->get_var(
```

## Cross-verified false positives

### ⚫ XSS — `products/photocrati_nextgen/modules/nextgen_admin/templates/nextgen_admin_page.php:45` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/products/photocrati_nextgen/modules/nextgen_admin/templates/nextgen_admin_page.php
+++ b/products/photocrati_nextgen/modules/nextgen_admin/templates/nextgen_admin_page.php
@@ -45 +45 @@
+			// FIX: esc_html( $request_uri )   /* or esc_attr / wp_kses_post depending on context */
 			echo \Imagely\NGG\Util\Router::esc_url( sanitize_text_field( wp_unslash( $request_uri ) ) );
```

### ⚫ XSS — `src/Legacy/admin/tags.php:130` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Legacy/admin/tags.php
+++ b/src/Legacy/admin/tags.php
@@ -130 +130 @@
+								// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 								<input type="hidden" name="page" value="<?php echo esc_attr( isset( $_GET['page'] ) ? sanitize_text_field( wp_unslash( $_GET['page'] ) ) : '' ); ?>" />
```

### ⚫ XSS — `src/Legacy/admin/tags.php:135` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Legacy/admin/tags.php
+++ b/src/Legacy/admin/tags.php
@@ -135 +135 @@
+									// FIX: esc_html( $_GET['search'] )   /* or esc_attr / wp_kses_post depending on context */
 									echo esc_attr( sanitize_text_field( wp_unslash( $_GET['search'] ) ) );}
```

### ⚫ XSS — `src/Legacy/admin/tags.php:176` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Legacy/admin/tags.php
+++ b/src/Legacy/admin/tags.php
@@ -176 +176 @@
+										// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 										<input type="hidden" name="page" value="<?php echo esc_attr( isset( $_GET['page'] ) ? sanitize_text_field( wp_unslash( $_GET['page'] ) ) : '' ); ?>" />
```

### ⚫ XSS — `src/Legacy/admin/tags.php:189` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Legacy/admin/tags.php
+++ b/src/Legacy/admin/tags.php
@@ -189 +189 @@
+										// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 										<input type="hidden" name="page" value="<?php echo esc_attr( isset( $_GET['page'] ) ? sanitize_text_field( wp_unslash( $_GET['page'] ) ) : '' ); ?>" />
```

### ⚫ XSS — `templates/AttachToPost/display_settings_form.php:4` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/AttachToPost/display_settings_form.php
+++ b/templates/AttachToPost/display_settings_form.php
@@ -4 +4 @@
+		// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 		action='<?php echo esc_url( isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '' ); // esc_url + sanitize_text_field: REQUEST_URI is attacker-controllable; esc_url blocks javascript:/data: schemes and sanitize_text_field strips control chars before reflection. ?>'
```

---

```
======================================
Round Summary

Target:          nextgen-gallery
Version:         4.2.4
Finding:         sqli via wpdb->get_var
Status:          likely_true_positive
Candidates:      29  FalsePositives(x-verified): 6
Root Cause:      $gallery->counter = $wpdb->get_var(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
