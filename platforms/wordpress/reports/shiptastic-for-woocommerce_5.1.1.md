# Vulnerability Scan Report — `shiptastic-for-woocommerce` v5.1.1

- Generated: 2026-07-25 05:17:31Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6ee6e17d0e0c09daf1a349072f09e9ec8a368d5eda5857297b0b656be7ae3c96`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 9 |

## Findings (candidates / confirmed)

### 🟡 XSS — `src/Admin/Table.php:540` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Table.php
+++ b/src/Admin/Table.php
@@ -540 +540 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 printf(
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

### ⚫ XSS — `src/Admin/Admin.php:1925` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Admin.php
+++ b/src/Admin/Admin.php
@@ -1925 +1925 @@
+				// FIX: esc_html( $_REQUEST['shipment_status'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" name="shipment_status" class="shipment_status_page" value="<?php echo ! empty( $_REQUEST['shipment_status'] ) ? esc_attr( wc_clean( wp_unslash( $_REQUEST['shipment_status'] ) ) ) : 'all'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended ?>" />
```

### ⚫ XSS — `src/Admin/Admin.php:1961` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Admin.php
+++ b/src/Admin/Admin.php
@@ -1961 +1961 @@
+				// FIX: esc_html( $_REQUEST['shipment_status'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" name="shipment_status" class="shipment_status_page" value="<?php echo ! empty( $_REQUEST['shipment_status'] ) ? esc_attr( wc_clean( wp_unslash( $_REQUEST['shipment_status'] ) ) ) : 'all'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended ?>" />
```

### ⚫ XSS — `src/Admin/Table.php:680` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Table.php
+++ b/src/Admin/Table.php
@@ -680 +680 @@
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
Version:         5.1.1
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 9
Root Cause:      printf(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
