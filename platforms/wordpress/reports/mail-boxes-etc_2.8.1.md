# Vulnerability Scan Report — `mail-boxes-etc` v2.8.1

- Generated: 2026-09-03 07:50:32Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b8ab949b7e371ba10337844ecf7158dcb1da7c503029a72397c36be17944b781`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 5 |
| 🔶 axis_review | 7 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 1 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 11 |

## Findings (candidates / confirmed)

### 🟡 LFI — `includes/class-mbe-order.php:465` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-mbe-order.php
+++ b/includes/class-mbe-order.php
@@ -465 +465 @@
+// FIX: use an allowlist; validate_file($outputPdf) and restrict to a known base dir
 $outputPdf   = file_get_contents( $response->CourierWaybill ); // load the remote pdf
```

### 🟡 LFI — `includes/class-mbe-order.php:477` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-mbe-order.php
+++ b/includes/class-mbe-order.php
@@ -477 +477 @@
+// FIX: use an allowlist; validate_file($labelsPdf[]) and restrict to a known base dir
 $labelsPdf[] = $this->convertShippingLabelToPdf( $labelType, file_get_contents( $this->helper->mbeUploadDir() . DIRECTORY_SEPARATOR . $l ) );
```

### 🟡 LFI — `mail-boxes-etc.php:2190` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/mail-boxes-etc.php
+++ b/mail-boxes-etc.php
@@ -2190 +2190 @@
+// FIX: use an allowlist; validate_file($outputPdf) and restrict to a known base dir
 $outputPdf     = file_get_contents( $response->CourierWaybill ); // load the remote pdf
```

### 🟡 SQLI — `mail-boxes-etc.php:2571` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/mail-boxes-etc.php
+++ b/mail-boxes-etc.php
@@ -2571 +2571 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $orders )   /* never interpolate raw */
 $orders         = $wpdb->get_results( $selectOrderIds, ARRAY_A ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.DirectDatabaseQuery.SchemaChange
```

### 🟡 SQLI — `mail-boxes-etc.php:2650` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/mail-boxes-etc.php
+++ b/mail-boxes-etc.php
@@ -2650 +2650 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $orders )   /* never interpolate raw */
 $orders   = $wpdb->get_results( $this->helper->select_pickup_orders_ids( $pickupCustomDataId ), ARRAY_A ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.DirectDatabaseQuery.SchemaChange
```

### 🟢 FILE_DELETE — `includes/class-mbe-csv-to-table.php:56` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_delete_file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [multi-hop]: taint reaches wp_delete_file

**Suggested fix (diff):**

```diff
--- a/includes/class-mbe-csv-to-table.php
+++ b/includes/class-mbe-csv-to-table.php
@@ -56 +56 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 wp_delete_file($uploadedFile);
```

### 🟢 FILE_DELETE — `includes/class-mbe-csv-to-table.php:64` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_delete_file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [multi-hop]: taint reaches wp_delete_file

**Suggested fix (diff):**

```diff
--- a/includes/class-mbe-csv-to-table.php
+++ b/includes/class-mbe-csv-to-table.php
@@ -64 +64 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 wp_delete_file($uploadedFile);
```

### 🔵 OPEN_REDIRECT — `mail-boxes-etc.php:2298` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_redirect, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/mail-boxes-etc.php
+++ b/mail-boxes-etc.php
@@ -2298 +2298 @@
+											// FIX: wp_safe_redirect( wp_validate_redirect( $csvType, home_url() ) )
 											wp_redirect( get_admin_url( get_current_blog_id(), 'admin.php?page=woocommerce_mbe_csv_tabs&csv=' . $csvType . '&message=' . urlencode( $message ) . '&nonce=' . wp_create_nonce( 'woocommerce_mbe_csv_tabs' ) ) );
```

### ⚪ FILE_UPLOAD — `includes/class-mbe-csv-to-table.php:143` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-mbe-csv-to-table.php
+++ b/includes/class-mbe-csv-to-table.php
@@ -143 +143 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		$uploadedFile = wp_handle_upload( $files, $upload_overrides );
```

### 🔶 FILE_UPLOAD — `includes/class-mbe-csv-editor.php:105` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in process_bulk_action (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `mail-boxes-etc.php:2121` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in mbe_download_pickup_manifest (reach=AJAX-AUTH) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `mail-boxes-etc.php:2165` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in mbe_download_delivery_point_waybill (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `lib/Helper/Data.php:2496` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `lib/Helper/Data.php:1100` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `callable injection`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: callable injection (HIGH) reached from STORED(2nd-order) in getTrackings - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `lib/Helper/Data.php:1134` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `callable injection`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: callable injection (HIGH) reached from STORED(2nd-order) in getCourierTrackings - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `mail-boxes-etc.php:2054` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler mbe_generate_api_key is [NO-GUARD | HIGH] with guard=admin_post_mbe_generate_api_key and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SQLI — `includes/class-mbe-csv-editor.php:116` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-mbe-csv-editor.php
+++ b/includes/class-mbe-csv-editor.php
@@ -116 +116 @@
+					// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 					$wpdb->query( $wpdb->prepare("DELETE FROM %i WHERE %i IN ( " . implode( ',', $ids ) . " )" , $table_name, $this->get_ID()) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.DirectDatabaseQuery.SchemaChange
```

### ⚫ XSS — `mail-boxes-etc.php:1398` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mail-boxes-etc.php
+++ b/mail-boxes-etc.php
@@ -1398 +1398 @@
+                               // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
                                value="<?php echo ( ! empty( $_REQUEST['page'] ) ) ? esc_attr( wp_unslash( $_REQUEST['page'] ) ) : ''; ?>"
```

### ⚫ XSS — `mail-boxes-etc.php:1445` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mail-boxes-etc.php
+++ b/mail-boxes-etc.php
@@ -1445 +1445 @@
+                               // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
                                value="<?php /*echo ( ! empty( $_REQUEST['page'] ) ) ? esc_attr( wp_unslash( $_REQUEST['page'] ) ) : ''; */ ?>"
```

### ⚫ XSS — `mail-boxes-etc.php:1484` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mail-boxes-etc.php
+++ b/mail-boxes-etc.php
@@ -1484 +1484 @@
+                                    // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
                                     <p><?php echo wp_kses_post( $message ) ?></p></div>
```

### ⚫ XSS — `mail-boxes-etc.php:1490` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mail-boxes-etc.php
+++ b/mail-boxes-etc.php
@@ -1490 +1490 @@
+                                       // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
                                        value="<?php echo ( ! empty( $_REQUEST['page'] ) ) ? esc_attr( wp_unslash( $_REQUEST['page'] ) ) : ''; ?>"
```

### ⚫ OPEN_REDIRECT — `mail-boxes-etc.php:2282` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mail-boxes-etc.php
+++ b/mail-boxes-etc.php
@@ -2282 +2282 @@
+											// FIX: wp_safe_redirect( wp_validate_redirect( $backPage, home_url() ) )
 											wp_redirect( esc_url_raw( get_admin_url( get_current_blog_id(), 'admin.php?' . $backPage . '&message=' . urlencode( $message ) ) ) );
```

### ⚫ SQLI — `mail-boxes-etc.php:2315` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mail-boxes-etc.php
+++ b/mail-boxes-etc.php
@@ -2315 +2315 @@
+									// FIX: $wpdb->prepare( "... WHERE col = %s", $item )   /* never interpolate raw */
 									$item = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM $table_name WHERE id = %d", $requestId ), ARRAY_A ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.DirectDatabaseQuery.SchemaChange
```

### ⚫ XSS — `mail-boxes-etc.php:2346` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mail-boxes-etc.php
+++ b/mail-boxes-etc.php
@@ -2346 +2346 @@
+                                    // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
                                     <p><?php echo wp_kses_post( $message ) ?></p></div>
```

### ⚫ XSS — `mail-boxes-etc.php:2518` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mail-boxes-etc.php
+++ b/mail-boxes-etc.php
@@ -2518 +2518 @@
+                                // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
                                 <p><?php echo wp_kses_post( $message ) ?></p></div>
```

### ⚫ XSS — `mail-boxes-etc.php:3019` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mail-boxes-etc.php
+++ b/mail-boxes-etc.php
@@ -3019 +3019 @@
+                                // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
                                 <p><?php echo wp_kses_post( $message ) ?></p></div>
```

### ⚫ XSS — `mail-boxes-etc.php:3124` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/mail-boxes-etc.php
+++ b/mail-boxes-etc.php
@@ -3124 +3124 @@
+                                // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
                                 <p><?php echo wp_kses_post( $message ) ?></p></div>
```

---

```
======================================
Round Summary

Target:          mail-boxes-etc
Version:         2.8.1
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      16  FalsePositives(x-verified): 11
Root Cause:      $outputPdf   = file_get_contents( $response->CourierWaybill ); // load the remot
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
