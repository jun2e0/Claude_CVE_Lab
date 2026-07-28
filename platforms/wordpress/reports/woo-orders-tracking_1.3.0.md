# Vulnerability Scan Report — `woo-orders-tracking` v1.3.0

- Generated: 2026-07-28 01:31:42Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ce0a2a7b18fcfe09ccf7fd1043e5764aa0bb8113ef90e816fef107e371062ae9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 4 |
| 🔵 inconclusive_authgated | 2 |
| ⚫ likely_false_positive | 7 |

> Knowledge base has 13 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟢 SQLI — `includes/admin/export-order-manage.php:284` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_col`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $export_settings)]: taint reaches wpdb->get_col

**Suggested fix (diff):**

```diff
--- a/includes/admin/export-order-manage.php
+++ b/includes/admin/export-order-manage.php
@@ -284 +284 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->get_col( $sql );// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared , WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
```

### 🟢 SQLI — `includes/admin/export-order-manage.php:403` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_col`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $settings)]: taint reaches wpdb->get_col

**Suggested fix (diff):**

```diff
--- a/includes/admin/export-order-manage.php
+++ b/includes/admin/export-order-manage.php
@@ -403 +403 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->get_col( $sql );// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
```

### 🟢 HEADER_INJECTION — `includes/admin/export-orders-tracking.php:824` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/admin/export-orders-tracking.php
+++ b/includes/admin/export-orders-tracking.php
@@ -824 +824 @@
+// FIX: strip CR/LF and sanitize before header( $filename )
 header( 'Content-Disposition: attachment; filename=' . $filename );
```

### 🟢 FILE_UPLOAD — `includes/admin/import_csv.php:228` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_insert_attachment`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_insert_attachment

**Suggested fix (diff):**

```diff
--- a/includes/admin/import_csv.php
+++ b/includes/admin/import_csv.php
@@ -228 +228 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $id = wp_insert_attachment( $object, $upload['file'] );
```

### 🔵 LFI — `includes/admin/import_csv.php:63` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 3 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/import_csv.php
+++ b/includes/admin/import_csv.php
@@ -63 +63 @@
+		// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 		echo( wp_kses_post( nl2br( file_get_contents( $file ) ) ) );// phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
```

### 🔵 FILE_UPLOAD — `includes/admin/import_csv.php:213` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_handle_upload, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/import_csv.php
+++ b/includes/admin/import_csv.php
@@ -213 +213 @@
+					// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 					$upload    = wp_handle_upload( $import, $overrides );
```

## Cross-verified false positives

### ⚫ XSS — `includes/admin/import_csv.php:63` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/import_csv.php
+++ b/includes/admin/import_csv.php
@@ -63 +63 @@
+		// FIX: esc_html( $file )   /* or esc_attr / wp_kses_post depending on context */
 		echo( wp_kses_post( nl2br( file_get_contents( $file ) ) ) );// phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
```

### ⚫ XSS — `includes/admin/orders-edit-tracking.php:1095` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/orders-edit-tracking.php
+++ b/includes/admin/orders-edit-tracking.php
@@ -1095 +1095 @@
+                              // FIX: esc_html( $order_id )   /* or esc_attr / wp_kses_post depending on context */
                               data-order_id="<?php echo esc_attr( $order_id ) ?>"
```

### ⚫ XSS — `includes/admin/orders-edit-tracking.php:1122` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/orders-edit-tracking.php
+++ b/includes/admin/orders-edit-tracking.php
@@ -1122 +1122 @@
+                                  // FIX: esc_html( $order_id )   /* or esc_attr / wp_kses_post depending on context */
                                   data-order_id="<?php echo esc_attr( $order_id ) ?>">
```

### ⚫ XSS — `includes/admin/orders-edit-tracking.php:1180` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/orders-edit-tracking.php
+++ b/includes/admin/orders-edit-tracking.php
@@ -1180 +1180 @@
+                        // FIX: esc_html( $order_id )   /* or esc_attr / wp_kses_post depending on context */
                         data-order_id="<?php echo esc_attr( $order_id ) ?>"
```

### ⚫ XSS — `includes/admin/orders-track-info.php:503` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/orders-track-info.php
+++ b/includes/admin/orders-track-info.php
@@ -503 +503 @@
+                   // FIX: esc_html( $_GET['woo_orders_tracking_search_tracking'] )   /* or esc_attr / wp_kses_post depending on context */
                    value="<?php echo isset( $_GET['woo_orders_tracking_search_tracking'] ) ? esc_attr( htmlentities( sanitize_text_field( $_GET['woo_orders_tracking_search_tracking'] ) ) ) : '' // phpcs:ignore WordPress.Security.NonceVerification.Recommended ?>">
```

### ⚫ XSS — `includes/frontend/frontend.php:281` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/frontend/frontend.php
+++ b/includes/frontend/frontend.php
@@ -281 +281 @@
+                       // FIX: esc_html( $_GET['page_id'] )   /* or esc_attr / wp_kses_post depending on context */
                        value="<?php echo esc_attr( isset( $_GET['page_id'] ) ? sanitize_text_field( $_GET['page_id'] ) : '' ) // phpcs:ignore WordPress.Security.NonceVerification.Recommended ?>">
```

### ⚫ XSS — `includes/frontend/frontend.php:295` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/frontend/frontend.php
+++ b/includes/frontend/frontend.php
@@ -295 +295 @@
+                       // FIX: esc_html( $_GET['tracking_id'] )   /* or esc_attr / wp_kses_post depending on context */
                        value="<?php echo esc_attr( isset( $_GET['tracking_id'] ) ? sanitize_text_field( $_GET['tracking_id'] ) : '' ) // phpcs:ignore WordPress.Security.NonceVerification.Recommended ?>">
```

---

```
======================================
Round Summary

Target:          woo-orders-tracking
Version:         1.3.0
Finding:         sqli via wpdb->get_col
Status:          likely_true_positive_dataflow
Candidates:      6  FalsePositives(x-verified): 7
Root Cause:      $results = $wpdb->get_col( $sql );// phpcs:ignore WordPress.DB.PreparedSQL.NotPr
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
