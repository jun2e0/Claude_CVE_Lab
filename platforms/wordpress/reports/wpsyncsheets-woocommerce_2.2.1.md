# Vulnerability Scan Report — `wpsyncsheets-woocommerce` v2.2.1

- Generated: 2026-09-17 11:26:27Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d91fbbbab91370acf73bc112c93da5acc5464f8f729edfc9f65a53e0ff64fa19`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 2 |
| 🔶 axis_review | 19 |
| 🟢 likely_true_positive_dataflow | 12 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/import-export/class-wpsslw-import-export.php:1986` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/import-export/class-wpsslw-import-export.php
+++ b/includes/import-export/class-wpsslw-import-export.php
@@ -1986 +1986 @@
+			// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 			WPSSLW_IO_Util::log( 'ajax_start_export called: ' . print_r( $_POST, true ) );
```

### 🟡 SSRF — `feedback/users-feedback.php:147` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/feedback/users-feedback.php
+++ b/feedback/users-feedback.php
@@ -147 +147 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response          = wp_remote_post(
```

### 🟡 LFI — `includes/import-export/class-wpsslw-import-export.php:2174` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/import-export/class-wpsslw-import-export.php
+++ b/includes/import-export/class-wpsslw-import-export.php
@@ -2174 +2174 @@
+// FIX: use an allowlist; validate_file($path) and restrict to a known base dir
 readfile( $path ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_readfile
```

### 🟢 OPTIONS_WRITE — `includes/class-wpsslw-google-api.php:37` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_site_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $value)]: taint reaches update_site_option

**Suggested fix (diff):**

```diff
--- a/includes/class-wpsslw-google-api.php
+++ b/includes/class-wpsslw-google-api.php
@@ -37 +37 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_site_option( $key, $value );
```

### 🟢 XSS — `includes/import-export/class-wpsslw-import-export.php:47` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $message)]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/import-export/class-wpsslw-import-export.php
+++ b/includes/import-export/class-wpsslw-import-export.php
@@ -47 +47 @@
+// FIX: esc_html( $log )   /* or esc_attr / wp_kses_post depending on context */
 $log  = "[$time] " . ( is_scalar( $message ) ? $message : print_r( $message, true ) ) . "\n";
```

### 🟢 PATH_TRAVERSAL — `includes/import-export/class-wpsslw-import-export.php:48` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $message)]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/includes/import-export/class-wpsslw-import-export.php
+++ b/includes/import-export/class-wpsslw-import-export.php
@@ -48 +48 @@
+// FIX: sanitize_file_name( basename( $file ) ) + base-dir containment check
 file_put_contents( $file, $log, FILE_APPEND );
```

### 🟢 FILE_UPLOAD — `includes/import-export/class-wpsslw-import-export.php:225` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [interprocedural (param $file)]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/includes/import-export/class-wpsslw-import-export.php
+++ b/includes/import-export/class-wpsslw-import-export.php
@@ -225 +225 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 if ( ! move_uploaded_file( $file['tmp_name'], $target ) ) {
```

### 🟢 PATH_TRAVERSAL — `includes/import-export/class-wpsslw-import-export.php:230` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $file)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/includes/import-export/class-wpsslw-import-export.php
+++ b/includes/import-export/class-wpsslw-import-export.php
@@ -230 +230 @@
+// FIX: sanitize_file_name( basename( $target ) ) + base-dir containment check
 unlink( $target ); // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink
```

### 🟢 FILE_DELETE — `includes/import-export/class-wpsslw-import-export.php:230` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [interprocedural (param $file)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/includes/import-export/class-wpsslw-import-export.php
+++ b/includes/import-export/class-wpsslw-import-export.php
@@ -230 +230 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 unlink( $target ); // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink
```

### 🟢 PATH_TRAVERSAL — `includes/import-export/class-wpsslw-import-export.php:234` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $file)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/includes/import-export/class-wpsslw-import-export.php
+++ b/includes/import-export/class-wpsslw-import-export.php
@@ -234 +234 @@
+// FIX: sanitize_file_name( basename( $target ) ) + base-dir containment check
 unlink( $target ); // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink
```

### 🟢 FILE_DELETE — `includes/import-export/class-wpsslw-import-export.php:234` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [interprocedural (param $file)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/includes/import-export/class-wpsslw-import-export.php
+++ b/includes/import-export/class-wpsslw-import-export.php
@@ -234 +234 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 unlink( $target ); // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink
```

### 🟢 LFI — `includes/import-export/class-wpsslw-import-export.php:265` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $path)]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/includes/import-export/class-wpsslw-import-export.php
+++ b/includes/import-export/class-wpsslw-import-export.php
@@ -265 +265 @@
+// FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
 $handle = fopen( $path, 'rb' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
```

### 🟢 PATH_TRAVERSAL — `includes/import-export/class-wpsslw-import-export.php:790` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `copy`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $format/$source)]: taint reaches copy

**Suggested fix (diff):**

```diff
--- a/includes/import-export/class-wpsslw-import-export.php
+++ b/includes/import-export/class-wpsslw-import-export.php
@@ -790 +790 @@
+// FIX: sanitize_file_name( basename( $source ) ) + base-dir containment check
 if ( ! copy( $source, $target ) ) { // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_copy
```

### 🟢 XXE — `includes/import-export/class-wpsslw-import-export.php:802` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `DOMDocument_load`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XXE candidate via dataflow [interprocedural (param $format/$source)]: taint reaches DOMDocument_load

**Suggested fix (diff):**

```diff
--- a/includes/import-export/class-wpsslw-import-export.php
+++ b/includes/import-export/class-wpsslw-import-export.php
@@ -802 +802 @@
+// FIX: libxml_disable_entity_loader(true) / pass LIBXML_NONET|LIBXML_NOENT-free flags and reject DOCTYPE declarations
 $spreadsheet = $reader->load( $source );
```

### 🟢 HEADER_INJECTION — `includes/import-export/class-wpsslw-import-export.php:2204` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/import-export/class-wpsslw-import-export.php
+++ b/includes/import-export/class-wpsslw-import-export.php
@@ -2204 +2204 @@
+// FIX: strip CR/LF and sanitize before header( $name )
 header( 'Content-Type: ' . self::download_content_type( $name ) );
```

### 🔶 XSS — `setup-wizard/views/step-settings.php:137` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=wpssw_order_spreadsheet_setting)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `setup-wizard/views/step-settings.php:144` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=wpssw_order_spreadsheet_setting)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `setup-wizard/views/step-settings.php:147` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=wpssw_product_spreadsheet_setting)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `setup-wizard/views/step-settings.php:154` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=wpssw_product_spreadsheet_setting)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `setup-wizard/views/step-settings.php:157` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=wpssw_customer_spreadsheet_setting)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `setup-wizard/views/step-settings.php:164` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=wpssw_customer_spreadsheet_setting)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `setup-wizard/views/step-settings.php:167` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=wpssw_coupon_spreadsheet_setting)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `setup-wizard/views/step-settings.php:174` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=wpssw_coupon_spreadsheet_setting)

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `includes/modules/class-wpsslw-coupon.php:38` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in wpsslw_update_coupon_settings (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `includes/modules/class-wpsslw-customer.php:38` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in wpsslw_update_customer_settings (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `setup-wizard/views/step-api.php:1` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in @file:setup-wizard\views\step-api.php (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/class-wpsslw-google-api-functions.php:1482` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=wpsslw_installation_id, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/modules/class-wpsslw-coupon.php:71` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=wpssw_coupon_spreadsheet_id, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/modules/class-wpsslw-customer.php:71` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=wpssw_customer_spreadsheet_id, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/modules/class-wpsslw-general.php:93` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=wpssw_inputoption, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/modules/class-wpsslw-order.php:2788` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=wpssw_sheet_headers_list, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/modules/class-wpsslw-order.php:2790` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=wpssw_sheet_headers_list_custom, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/modules/class-wpsslw-order.php:2807` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=wpssw_sheets, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/modules/class-wpsslw-product.php:944` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=wpssw_product_spreadsheet_id, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `setup-wizard/class-wpsslw-setup-wizard.php:246` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/setup-wizard/class-wpsslw-setup-wizard.php
+++ b/setup-wizard/class-wpsslw-setup-wizard.php
@@ -246 +246 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( add_query_arg( 'action', 'exchange', WPS_CENTRAL_OAUTH_URL ), array(
```

### ⚫ XSS — `includes/import-export/class-wpsslw-import-export.php:1908` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/import-export/class-wpsslw-import-export.php
+++ b/includes/import-export/class-wpsslw-import-export.php
@@ -1908 +1908 @@
+										// FIX: esc_html( $entity )   /* or esc_attr / wp_kses_post depending on context */
 										<a href="<?php echo esc_url( self::template_url( $entity, 'csv' ) ); ?>"><?php echo esc_html( ucfirst( $entity ) . ' CSV template' ); ?></a>
```

### ⚫ XSS — `includes/import-export/class-wpsslw-import-export.php:1909` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/import-export/class-wpsslw-import-export.php
+++ b/includes/import-export/class-wpsslw-import-export.php
@@ -1909 +1909 @@
+										// FIX: esc_html( $entity )   /* or esc_attr / wp_kses_post depending on context */
 										<a href="<?php echo esc_url( self::template_url( $entity, 'xlsx' ) ); ?>"><?php echo esc_html( ucfirst( $entity ) . ' XLSX template' ); ?></a>
```

---

```
======================================
Round Summary

Target:          wpsyncsheets-woocommerce
Version:         2.2.1
Finding:         xss via print_r
Status:          likely_true_positive
Candidates:      34  FalsePositives(x-verified): 3
Root Cause:      WPSSLW_IO_Util::log( 'ajax_start_export called: ' . print_r( $_POST, true ) );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
