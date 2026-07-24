# Vulnerability Scan Report — `contact-form-plugin` v4.3.9

- Generated: 2026-07-24 08:27:13Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b4eb100d28b53fd74a4660120e461af550803ba8f9be724835d0b998a738e48a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 14 |

## Findings (candidates / confirmed)

### ⚪ XSS — `includes/class-cntctfrm-settings.php:1589` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-cntctfrm-settings.php
+++ b/includes/class-cntctfrm-settings.php
@@ -1589 +1589 @@
+						// FIX: esc_html( $_POST['cntctfrm_change_tab'] )   /* or esc_attr / wp_kses_post depending on context */
 						<div class="cntctfrm_language_tab cntctfrm_tab_default <?php echo ! isset( $_POST['cntctfrm_change_tab'] ) || 'default' === $_POST['cntctfrm_change_tab'] ? '' : 'hidden'; ?>" style="padding: 5px 10px 5px 5px;">
```

### 🟣 BROKEN_ACCESS_CONTROL — `bws_menu/class-bws-settings.php:1475` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:bws_submit_request_feature_action`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax bws_submit_request_feature_action() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `bws_menu/deactivation-form.php:433` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:bws_submit_uninstall_reason_action`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax bws_submit_uninstall_reason_action() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `bws_menu/bws_menu.php:328` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/bws_menu/bws_menu.php
+++ b/bws_menu/bws_menu.php
@@ -328 +328 @@
+					// FIX: esc_html( $is_main_page )   /* or esc_attr / wp_kses_post depending on context */
 					<a href="<?php echo esc_url( ( $is_main_page ) ? self_admin_url( 'admin.php?page=bws_panel' ) : self_admin_url( 'admin.php?page=' . $page ) ); ?>">
```

### ⚫ XSS — `bws_menu/bws_menu.php:534` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/bws_menu/bws_menu.php
+++ b/bws_menu/bws_menu.php
@@ -534 +534 @@
+						// FIX: esc_html( $current_page )   /* or esc_attr / wp_kses_post depending on context */
 						<p><a href="<?php echo esc_url( self_admin_url( $current_page ) ); ?>" target="_parent"><?php esc_html_e( 'Return to BestWebSoft Panel', 'bestwebsoft' ); ?></a></p>
```

### ⚫ XSS — `bws_menu/bws_menu.php:588` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/bws_menu/bws_menu.php
+++ b/bws_menu/bws_menu.php
@@ -588 +588 @@
+											// FIX: esc_html( $current_page )   /* or esc_attr / wp_kses_post depending on context */
 											href="<?php echo esc_url( self_admin_url( $current_page . $sub_in_url ) ); ?>"><?php esc_html_e( 'All', 'bestwebsoft' ); ?>
```

### ⚫ XSS — `bws_menu/bws_menu.php:600` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/bws_menu/bws_menu.php
+++ b/bws_menu/bws_menu.php
@@ -600 +600 @@
+												// FIX: esc_html( $current_page )   /* or esc_attr / wp_kses_post depending on context */
 												href="<?php echo esc_url( self_admin_url( $current_page . $sub_in_url . '&category=' . $category_key ) ); ?>"><?php echo esc_html( $category_value['name'] ); ?>
```

### ⚫ XSS — `bws_menu/bws_menu.php:722` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/bws_menu/bws_menu.php
+++ b/bws_menu/bws_menu.php
@@ -722 +722 @@
+														// FIX: esc_html( $current_page )   /* or esc_attr / wp_kses_post depending on context */
 														<a class="button button-secondary" href="<?php echo esc_url( wp_nonce_url( self_admin_url( $current_page . '&bws_activate_plugin=' . $value_plugin['pro_version'] ), 'bws_activate_plugin' . $value_plugin['pro_version'] ) ); ?>" title="<?php esc_html_e( 'Activate this plugin', 'bestwebsoft' ); ?>"><?php esc_html_e( 'Activate', 'bestwebsoft' ); ?></a>
```

### ⚫ XSS — `bws_menu/bws_menu.php:731` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/bws_menu/bws_menu.php
+++ b/bws_menu/bws_menu.php
@@ -731 +731 @@
+														// FIX: esc_html( $current_page )   /* or esc_attr / wp_kses_post depending on context */
 														<a class="button button-secondary" href="<?php echo esc_url( wp_nonce_url( self_admin_url( $current_page . '&bws_activate_plugin=' . $key_plugin ), 'bws_activate_plugin' . $key_plugin ) ); ?>" title="<?php esc_html_e( 'Activate this plugin', 'bestwebsoft' ); ?>"><?php esc_html_e( 'Activate', 'bestwebsoft' ); ?></a>
```

### ⚫ XSS — `bws_menu/bws_menu.php:764` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/bws_menu/bws_menu.php
+++ b/bws_menu/bws_menu.php
@@ -764 +764 @@
+											// FIX: esc_html( $current_page )   /* or esc_attr / wp_kses_post depending on context */
 											href="<?php echo esc_url( self_admin_url( $current_page . $sub_in_url ) ); ?>"><?php esc_html_e( 'All', 'bestwebsoft' ); ?>
```

### ⚫ XSS — `bws_menu/bws_menu.php:776` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/bws_menu/bws_menu.php
+++ b/bws_menu/bws_menu.php
@@ -776 +776 @@
+												// FIX: esc_html( $current_page )   /* or esc_attr / wp_kses_post depending on context */
 												href="<?php echo esc_url( self_admin_url( $current_page . $sub_in_url . '&category=' . $category_key ) ); ?>"><?php echo esc_html( $category_value['name'] ); ?>
```

### ⚫ XSS — `bws_menu/class-bws-settings.php:301` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/bws_menu/class-bws-settings.php
+++ b/bws_menu/class-bws-settings.php
@@ -301 +301 @@
+					// FIX: esc_html( $_REQUEST['bws_active_tab'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo esc_attr( sanitize_text_field( wp_unslash( $_REQUEST['bws_active_tab'] ) ) );
```

### ⚫ XSS — `includes/class-cntctfrm-settings.php:1454` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-cntctfrm-settings.php
+++ b/includes/class-cntctfrm-settings.php
@@ -1454 +1454 @@
+						// FIX: esc_html( $_POST['cntctfrm_change_tab'] )   /* or esc_attr / wp_kses_post depending on context */
 						<div class="cntctfrm_label_language_tab <?php echo ! isset( $_POST['cntctfrm_change_tab'] ) || 'default' === sanitize_text_field( wp_unslash( $_POST['cntctfrm_change_tab'] ) ) ? 'cntctfrm_active' : ''; ?>" id="cntctfrm_label_default"><?php esc_html_e( 'Default', 'contact-form-plugin' ); ?>
```

### ⚫ XSS — `includes/class-cntctfrm-settings.php:1463` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-cntctfrm-settings.php
+++ b/includes/class-cntctfrm-settings.php
@@ -1463 +1463 @@
+								// FIX: esc_html( $active_tab_class )   /* or esc_attr / wp_kses_post depending on context */
 								echo '<div class="cntctfrm_label_language_tab ' . esc_attr( $active_tab_class ) . '" id="cntctfrm_label_' . esc_attr( $val ) . '">' . esc_html( $cntctfrm_lang_codes[ $val ] ) . ' <span class="cntctfrm_delete" rel="' . esc_html( $val ) . '">X</span><noscript><input type="submit" class="cntctfrm_change_tab" value="' . esc_attr( $val ) . '" name="cntctfrm_change_tab"><span class="cntctfrm_del_button_wrap"><input type="submit" class="cntctfrm_delete_button" value="' . esc_attr( $val ) . '" name="cntctfrm_delete_button"></span></noscript></div>';
```

### ⚫ XSS — `includes/class-cntctfrm-settings.php:1468` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-cntctfrm-settings.php
+++ b/includes/class-cntctfrm-settings.php
@@ -1468 +1468 @@
+						// FIX: esc_html( $_POST['cntctfrm_change_tab'] )   /* or esc_attr / wp_kses_post depending on context */
 						<div class="cntctfrm_language_tab cntctfrm_tab_default <?php echo ! isset( $_POST['cntctfrm_change_tab'] ) || sanitize_text_field( wp_unslash( $_POST['cntctfrm_change_tab'] ) ) === 'default' ? '' : 'hidden'; ?>" style="padding: 1px 3px;">
```

### ⚫ XSS — `includes/class-cntctfrm-settings.php:1575` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-cntctfrm-settings.php
+++ b/includes/class-cntctfrm-settings.php
@@ -1575 +1575 @@
+						// FIX: esc_html( $_POST['cntctfrm_change_tab'] )   /* or esc_attr / wp_kses_post depending on context */
 						<div class="cntctfrm_label_language_tab <?php echo ! isset( $_POST['cntctfrm_change_tab'] ) || 'default' === $_POST['cntctfrm_change_tab'] ? 'cntctfrm_active' : ''; ?>" id="cntctfrm_text_default"><?php esc_html_e( 'Default', 'contact-form-plugin' ); ?>
```

### ⚫ XSS — `includes/class-cntctfrm-settings.php:1584` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-cntctfrm-settings.php
+++ b/includes/class-cntctfrm-settings.php
@@ -1584 +1584 @@
+								// FIX: esc_html( $active_tab_class )   /* or esc_attr / wp_kses_post depending on context */
 								echo '<div class="cntctfrm_label_language_tab ' . esc_html( $active_tab_class ) . '" id="cntctfrm_text_' . esc_attr( $val ) . '">' . esc_html( $cntctfrm_lang_codes[ $val ] ) . ' <span class="cntctfrm_delete" rel="' . esc_html( $val ) . '">X</span><noscript><input type="submit" class="cntctfrm_change_tab" value="' . esc_html( $val ) . '" name="cntctfrm_change_tab"><span class="cntctfrm_del_button_wrap"><input type="submit" class="cntctfrm_delete_button" value="' . esc_html( $val ) . '" name="cntctfrm_delete_button"></span></noscript></div>';
```

---

```
======================================
Round Summary

Target:          contact-form-plugin
Version:         4.3.9
Finding:         xss via echo
Status:          needs_review
Candidates:      3  FalsePositives(x-verified): 14
Root Cause:      <div class="cntctfrm_language_tab cntctfrm_tab_default <?php echo ! isset( $_POS
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
