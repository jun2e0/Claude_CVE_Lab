# Vulnerability Scan Report — `sprout-invoices` v20.8.17

- Generated: 2026-09-09 22:38:31Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2dd6690788fa84c16937733fd79340214abad93f4829b6d935276c2767e404a1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 7 |
| 🟢 likely_true_positive_dataflow | 4 |
| 🔵 inconclusive_authgated | 2 |
| ⚫ likely_false_positive | 19 |

> Knowledge base has 19 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `bundles/Addons.php:277` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $addon_key)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/bundles/Addons.php
+++ b/bundles/Addons.php
@@ -277 +277 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( self::PROGRESS_TRACKER, $addon_key );
```

### 🟢 OPTIONS_WRITE — `bundles/Addons.php:286` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $addon_key)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/bundles/Addons.php
+++ b/bundles/Addons.php
@@ -286 +286 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( self::ADDON_OPTION, $active_addons );
```

### 🟢 OPTIONS_WRITE — `bundles/Addons.php:292` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $addon_key)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/bundles/Addons.php
+++ b/bundles/Addons.php
@@ -292 +292 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( self::PROGRESS_TRACKER, $addon_key );
```

### 🟢 OPTIONS_WRITE — `controllers/payment-processing/Payment_Processors.php:108` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $addon_key)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/controllers/payment-processing/Payment_Processors.php
+++ b/controllers/payment-processing/Payment_Processors.php
@@ -108 +108 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( self::ENABLED_PROCESSORS_OPTION, $active_pp );
```

### 🔵 OPTIONS_WRITE — `controllers/admin/Settings_API.php:418` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/controllers/admin/Settings_API.php
+++ b/controllers/admin/Settings_API.php
@@ -418 +418 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'si_stripe_option', sanitize_text_field( wp_unslash( $_POST['data']['si_stripe_option'] ) ) );
```

### 🔵 OPTIONS_WRITE — `controllers/admin/Settings_API.php:440` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/controllers/admin/Settings_API.php
+++ b/controllers/admin/Settings_API.php
@@ -440 +440 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'si_gtag_option', sanitize_text_field( wp_unslash( $_POST['data']['gtag_option'] ) ) );
```

### 🔶 PHP_OBJECT_INJECTION — `bundles/Addons.php:277` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `bundles/Addons.php:292` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `controllers/admin/Upgrades.php:171` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `controllers/developer/Logs.php:72` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `controllers/notifications/Notifications_Control.php:118` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_shortcodes, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `controllers/_Controller.php:596` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler display_messages is [NO-GUARD | HIGH] with guard=wp_ajax_nopriv_si_display_messages,wp_ajax_si_display_messages and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `controllers/admin/Settings_API.php:235` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `SQL write (non-$wpdb handle)`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ajax_view_sprout_progress_window is [NO-GUARD | HIGH] with guard=wp_ajax_si_progress_view and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `views/admin/addons/free-settings.php:13` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/addons/free-settings.php
+++ b/views/admin/addons/free-settings.php
@@ -13 +13 @@
+				// FIX: esc_html( $ifactive )   /* or esc_attr / wp_kses_post depending on context */
 				<a class="nav-tab <?php echo esc_attr( $ifactive ); ?>" href="<?php echo esc_attr( admin_url( 'admin.php?page=sprout-invoices' ) ); ?>"><?php esc_html_e( 'Getting Started', 'sprout-invoices' ); ?></a>
```

### ⚫ XSS — `views/admin/addons/free-settings.php:18` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/addons/free-settings.php
+++ b/views/admin/addons/free-settings.php
@@ -18 +18 @@
+					// FIX: esc_html( $ifactive )   /* or esc_attr / wp_kses_post depending on context */
 					<a class="nav-tab <?php echo esc_attr( $ifactive ); ?>" href="<?php echo esc_attr( admin_url( 'admin.php?page=sprout-invoices-' . $slug ) ); ?>"><?php echo esc_html( $subpage['menu_title'] ); ?></a>
```

### ⚫ XSS — `views/admin/addons/settings.php:13` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/addons/settings.php
+++ b/views/admin/addons/settings.php
@@ -13 +13 @@
+				// FIX: esc_html( $ifactive )   /* or esc_attr / wp_kses_post depending on context */
 				<a class="nav-tab <?php echo esc_attr( $ifactive ); ?>" href="<?php echo esc_attr( admin_url( 'admin.php?page=sprout-invoices' ) ); ?>"><?php esc_html_e( 'Getting Started', 'sprout-invoices' ); ?></a>
```

### ⚫ XSS — `views/admin/addons/settings.php:18` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/addons/settings.php
+++ b/views/admin/addons/settings.php
@@ -18 +18 @@
+					// FIX: esc_html( $ifactive )   /* or esc_attr / wp_kses_post depending on context */
 					<a class="nav-tab <?php echo esc_attr( $ifactive ); ?>" href="<?php echo esc_attr( admin_url( 'admin.php?page=sprout-invoices-' . $slug ) ); ?>"><?php echo esc_html( $subpage['menu_title'] ); ?></a>
```

### ⚫ XSS — `views/admin/importer/admin.php:14` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/importer/admin.php
+++ b/views/admin/importer/admin.php
@@ -14 +14 @@
+				// FIX: esc_html( $ifactive )   /* or esc_attr / wp_kses_post depending on context */
 				<a class="nav-tab <?php echo esc_attr( $ifactive ); ?>" href="<?php echo esc_attr( admin_url( 'admin.php?page=sprout-invoices' ) ); ?>"><?php esc_html_e( 'Getting Started', 'sprout-invoices' ); ?></a>
```

### ⚫ XSS — `views/admin/importer/admin.php:19` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/importer/admin.php
+++ b/views/admin/importer/admin.php
@@ -19 +19 @@
+					// FIX: esc_html( $ifactive )   /* or esc_attr / wp_kses_post depending on context */
 					<a class="nav-tab <?php echo esc_attr( $ifactive ); ?>" href="<?php echo esc_attr( admin_url( 'admin.php?page=sprout-invoices-' . $slug ) ); ?>"><?php echo esc_html( $subpage['menu_title'] ); ?></a>
```

### ⚫ XSS — `views/admin/importer/importing.php:13` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/importer/importing.php
+++ b/views/admin/importer/importing.php
@@ -13 +13 @@
+					// FIX: esc_html( $importer )   /* or esc_attr / wp_kses_post depending on context */
 					var $importer = '<?php if ( isset($_POST['importer'] ) ) echo esc_js( sanitize_text_field( wp_unslash( $_POST['importer'] ) ) ) // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Read-only: POST importer value echoed into JS for display, no state change ?>',
```

### ⚫ XSS — `views/admin/notifications/admin.php:13` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/notifications/admin.php
+++ b/views/admin/notifications/admin.php
@@ -13 +13 @@
+				// FIX: esc_html( $ifactive )   /* or esc_attr / wp_kses_post depending on context */
 				<a class="nav-tab <?php echo esc_attr( $ifactive ); ?>" href="<?php echo esc_attr( admin_url( 'admin.php?page=sprout-invoices' ) ); ?>"><?php esc_html_e( 'Getting Started', 'sprout-invoices' ); ?></a>
```

### ⚫ XSS — `views/admin/notifications/admin.php:18` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/notifications/admin.php
+++ b/views/admin/notifications/admin.php
@@ -18 +18 @@
+					// FIX: esc_html( $ifactive )   /* or esc_attr / wp_kses_post depending on context */
 					<a class="nav-tab <?php echo esc_attr( $ifactive ); ?>" href="<?php echo esc_attr( admin_url( 'admin.php?page=sprout-invoices-' . $slug ) ); ?>"><?php echo esc_html( $subpage['menu_title'] ); ?></a>
```

### ⚫ XSS — `views/admin/payment-processors/admin-free.php:13` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/payment-processors/admin-free.php
+++ b/views/admin/payment-processors/admin-free.php
@@ -13 +13 @@
+				// FIX: esc_html( $ifactive )   /* or esc_attr / wp_kses_post depending on context */
 				<a class="nav-tab <?php echo esc_attr( $ifactive ); ?>" href="<?php echo esc_attr( admin_url( 'admin.php?page=sprout-invoices' ) ); ?>"><?php esc_html_e( 'Getting Started', 'sprout-invoices' ); ?></a>
```

### ⚫ XSS — `views/admin/payment-processors/admin-free.php:18` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/payment-processors/admin-free.php
+++ b/views/admin/payment-processors/admin-free.php
@@ -18 +18 @@
+					// FIX: esc_html( $ifactive )   /* or esc_attr / wp_kses_post depending on context */
 					<a class="nav-tab <?php echo esc_attr( $ifactive ); ?>" href="<?php echo esc_attr( admin_url( 'admin.php?page=sprout-invoices-' . $slug ) ); ?>"><?php echo esc_html( $subpage['menu_title'] ); ?></a>
```

### ⚫ XSS — `views/admin/payment-processors/admin.php:13` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/payment-processors/admin.php
+++ b/views/admin/payment-processors/admin.php
@@ -13 +13 @@
+				// FIX: esc_html( $ifactive )   /* or esc_attr / wp_kses_post depending on context */
 				<a class="nav-tab <?php echo esc_attr( $ifactive ); ?>" href="<?php echo esc_attr( admin_url( 'admin.php?page=sprout-invoices' ) ); ?>"><?php esc_html_e( 'Getting Started', 'sprout-invoices' ); ?></a>
```

### ⚫ XSS — `views/admin/payment-processors/admin.php:18` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/payment-processors/admin.php
+++ b/views/admin/payment-processors/admin.php
@@ -18 +18 @@
+					// FIX: esc_html( $ifactive )   /* or esc_attr / wp_kses_post depending on context */
 					<a class="nav-tab <?php echo esc_attr( $ifactive ); ?>" href="<?php echo esc_attr( admin_url( 'admin.php?page=sprout-invoices-' . $slug ) ); ?>"><?php echo esc_html( $subpage['menu_title'] ); ?></a>
```

### ⚫ XSS — `views/admin/reports/admin.php:13` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/reports/admin.php
+++ b/views/admin/reports/admin.php
@@ -13 +13 @@
+				// FIX: esc_html( $ifactive )   /* or esc_attr / wp_kses_post depending on context */
 				<a class="nav-tab <?php echo esc_attr( $ifactive ); ?>" href="<?php echo esc_attr( admin_url( 'admin.php?page=sprout-invoices' ) ); ?>"><?php esc_html_e( 'Getting Started', 'sprout-invoices' ); ?></a>
```

### ⚫ XSS — `views/admin/reports/admin.php:18` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/reports/admin.php
+++ b/views/admin/reports/admin.php
@@ -18 +18 @@
+					// FIX: esc_html( $ifactive )   /* or esc_attr / wp_kses_post depending on context */
 					<a class="nav-tab <?php echo esc_attr( $ifactive ); ?>" href="<?php echo esc_attr( admin_url( 'admin.php?page=sprout-invoices-' . $slug ) ); ?>"><?php echo esc_html( $subpage['menu_title'] ); ?></a>
```

### ⚫ XSS — `views/admin/settings.php:13` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/settings.php
+++ b/views/admin/settings.php
@@ -13 +13 @@
+				// FIX: esc_html( $ifactive )   /* or esc_attr / wp_kses_post depending on context */
 				<a class="nav-tab <?php echo esc_attr( $ifactive ); ?>" href="<?php echo esc_attr( admin_url( 'admin.php?page=sprout-invoices' ) ); ?>"><?php esc_html_e( 'Getting Started', 'sprout-invoices' ); ?></a>
```

### ⚫ XSS — `views/admin/settings.php:18` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/settings.php
+++ b/views/admin/settings.php
@@ -18 +18 @@
+					// FIX: esc_html( $ifactive )   /* or esc_attr / wp_kses_post depending on context */
 					<a class="nav-tab <?php echo esc_attr( $ifactive ); ?>" href="<?php echo esc_attr( admin_url( 'admin.php?page=sprout-invoices-' . $slug ) ); ?>"><?php echo esc_html( $subpage['menu_title'] ); ?></a>
```

### ⚫ XSS — `views/admin/sprout-invoices-support.php:13` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/sprout-invoices-support.php
+++ b/views/admin/sprout-invoices-support.php
@@ -13 +13 @@
+				// FIX: esc_html( $ifactive )   /* or esc_attr / wp_kses_post depending on context */
 				<a class="nav-tab <?php echo esc_attr( $ifactive ); ?>" href="<?php echo esc_attr( admin_url( 'admin.php?page=sprout-invoices' ) ); ?>"><?php esc_html_e( 'Getting Started', 'sprout-invoices' ); ?></a>
```

### ⚫ XSS — `views/admin/sprout-invoices-support.php:18` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/sprout-invoices-support.php
+++ b/views/admin/sprout-invoices-support.php
@@ -18 +18 @@
+					// FIX: esc_html( $ifactive )   /* or esc_attr / wp_kses_post depending on context */
 					<a class="nav-tab <?php echo esc_attr( $ifactive ); ?>" href="<?php echo esc_attr( admin_url( 'admin.php?page=sprout-invoices-' . $slug ) ); ?>"><?php echo esc_html( $subpage['menu_title'] ); ?></a>
```

---

```
======================================
Round Summary

Target:          sprout-invoices
Version:         20.8.17
Finding:         options_write via update_option
Status:          likely_true_positive_dataflow
Candidates:      13  FalsePositives(x-verified): 19
Root Cause:      update_option( self::PROGRESS_TRACKER, $addon_key );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
