# Vulnerability Scan Report — `shiptastic-for-woocommerce` v5.1.3

- Generated: 2026-08-12 04:52:52Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7a90203d0b418807de2d4c39076c59af649f92afca5bf2f11ebe768dab9a310a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🔶 axis_review | 6 |
| 🟢 likely_true_positive_dataflow | 4 |
| ⚫ likely_false_positive | 9 |

> Knowledge base has 11 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟡 XSS — `src/Admin/Table.php:541` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Table.php
+++ b/src/Admin/Table.php
@@ -541 +541 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 printf(
```

### 🟡 FILE_UPLOAD — `src/Ajax.php:321` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-file-upload`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/Ajax.php
+++ b/src/Ajax.php
@@ -321 +321 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $file = wp_handle_upload( $file_data, array( 'test_form' => false ) );
```

### 🟢 SQLI — `src/Ajax.php:1482` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_col`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_col

**Suggested fix (diff):**

```diff
--- a/src/Ajax.php
+++ b/src/Ajax.php
@@ -1482 +1482 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $ids )   /* never interpolate raw */
 $ids = $wpdb->get_col(
```

### 🟢 PLUGIN_INSTALL — `src/Extensions.php:273` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `activate_plugin`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PLUGIN_INSTALL candidate via dataflow [interprocedural (param $plugin)]: taint reaches activate_plugin

**Suggested fix (diff):**

```diff
--- a/src/Extensions.php
+++ b/src/Extensions.php
@@ -273 +273 @@
+// FIX: require current_user_can('install_plugins'|'activate_plugins') and a nonce; never take the plugin/theme slug from an unauthenticated request
 $result = self::activate_plugins( $plugin );
```

### 🟢 PLUGIN_INSTALL — `src/Extensions.php:278` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `activate_plugin`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PLUGIN_INSTALL candidate via dataflow [interprocedural (param $plugin)]: taint reaches activate_plugin

**Suggested fix (diff):**

```diff
--- a/src/Extensions.php
+++ b/src/Extensions.php
@@ -278 +278 @@
+// FIX: require current_user_can('install_plugins'|'activate_plugins') and a nonce; never take the plugin/theme slug from an unauthenticated request
 $result = self::activate_plugins( $plugin );
```

### 🟢 OPTIONS_WRITE — `src/Packaging/ReportQueue.php:155` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $id)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/src/Packaging/ReportQueue.php
+++ b/src/Packaging/ReportQueue.php
@@ -155 +155 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'woocommerce_shiptastic_packaging_reports_running', $running, false );
```

### 🔶 XSS — `templates/emails/plain/customer-shipment-deleted.php:26` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=blogname)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/emails/plain/customer-shipment.php:27` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=blogname)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/emails/plain/customer-shipment.php:30` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=blogname)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/emails/plain/customer-shipment.php:33` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=blogname)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `src/ShippingProvider/Auto.php:731` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `src/Package.php:789` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=woocommerce_shiptastic_upload_dir_suffix, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `src/Admin/Admin.php:831` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Admin.php
+++ b/src/Admin/Admin.php
@@ -831 +831 @@
+							// FIX: esc_html( $packaging_id )   /* or esc_attr / wp_kses_post depending on context */
 							<a href="<?php echo esc_url( PackagingSettings::get_settings_url( $packaging_id, $tab ) ); ?>" class="nav-tab <?php echo esc_attr( $current_tab === $tab ? 'nav-tab-active' : '' ); ?>"><?php echo esc_html( $title ); ?></a>
```

### ⚫ XSS — `src/Admin/Admin.php:837` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Admin.php
+++ b/src/Admin/Admin.php
@@ -837 +837 @@
+							// FIX: esc_html( $packaging )   /* or esc_attr / wp_kses_post depending on context */
 							<li><a href="<?php echo esc_url( PackagingSettings::get_settings_url( $packaging->get_id(), $current_tab, $section ) ); ?>" class="<?php echo esc_attr( $current_section === $section ? 'current' : '' ); ?>"><?php echo esc_html( $title ); ?></a></li>
```

### ⚫ XSS — `src/Admin/Admin.php:859` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Admin.php
+++ b/src/Admin/Admin.php
@@ -859 +859 @@
+							// FIX: esc_html( $current_section )   /* or esc_attr / wp_kses_post depending on context */
 							<input type="hidden" name="section" value="<?php echo esc_attr( $current_section ); ?>" />
```

### ⚫ XSS — `src/Admin/Admin.php:860` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Admin.php
+++ b/src/Admin/Admin.php
@@ -860 +860 @@
+							// FIX: esc_html( $current_tab )   /* or esc_attr / wp_kses_post depending on context */
 							<input type="hidden" name="tab" value="<?php echo esc_attr( $current_tab ); ?>" />
```

### ⚫ XSS — `src/Admin/Admin.php:867` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Admin.php
+++ b/src/Admin/Admin.php
@@ -867 +867 @@
+						// FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
 						<div class="notice notice-warning inline"><p><?php printf( esc_html_x( 'This provider does not support adjusting settings related to %1$s', 'shipments', 'shiptastic-for-woocommerce' ), esc_html( wc_stc_get_shipment_label_title( $current_section, true ) ) ); ?></p></div>
```

### ⚫ XSS — `src/Admin/Admin.php:1924` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Admin.php
+++ b/src/Admin/Admin.php
@@ -1924 +1924 @@
+				// FIX: esc_html( $_REQUEST['shipment_status'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" name="shipment_status" class="shipment_status_page" value="<?php echo ! empty( $_REQUEST['shipment_status'] ) ? esc_attr( wc_clean( wp_unslash( $_REQUEST['shipment_status'] ) ) ) : 'all'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended ?>" />
```

### ⚫ XSS — `src/Admin/Admin.php:1960` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Admin.php
+++ b/src/Admin/Admin.php
@@ -1960 +1960 @@
+				// FIX: esc_html( $_REQUEST['shipment_status'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" name="shipment_status" class="shipment_status_page" value="<?php echo ! empty( $_REQUEST['shipment_status'] ) ? esc_attr( wc_clean( wp_unslash( $_REQUEST['shipment_status'] ) ) ) : 'all'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended ?>" />
```

### ⚫ XSS — `src/Admin/Table.php:681` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Table.php
+++ b/src/Admin/Table.php
@@ -681 +681 @@
+			// FIX: esc_html( $shipping_provider )   /* or esc_attr / wp_kses_post depending on context */
 			<option value="<?php echo esc_attr( $shipping_provider ); ?>" selected="selected"><?php echo htmlspecialchars( wp_kses_post( $provider_string ) ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?><option>
```

### ⚫ XSS — `src/Ajax.php:1569` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Ajax.php
+++ b/src/Ajax.php
@@ -1569 +1569 @@
+					// FIX: esc_html( $status )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<option value="' . esc_attr( $status ) . '" ' . selected( $status, 'wc-' . $order->get_status( 'edit' ), false ) . '>' . esc_html( $status_name ) . '</option>';
```

---

```
======================================
Round Summary

Target:          shiptastic-for-woocommerce
Version:         5.1.3
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      12  FalsePositives(x-verified): 9
Root Cause:      printf(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
