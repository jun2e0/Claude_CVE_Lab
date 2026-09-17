# Vulnerability Scan Report — `web-directory-free` v2.3.0

- Generated: 2026-09-17 12:36:11Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2ea3f289c117459de964af4ebeb3ef92907d6b99518a5b227ee7e7ff7c1f2505`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 7 |
| 🔶 axis_review | 19 |
| 🧭 sweep_review | 6 |
| 🟢 likely_true_positive_dataflow | 6 |
| 🔵 inconclusive_authgated | 5 |
| ⚪ needs_review | 5 |
| ⚫ likely_false_positive | 17 |

## Findings (candidates / confirmed)

### 🟠 XSS — `core/src/Listings/Manager.php:465` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/core/src/Listings/Manager.php
+++ b/core/src/Listings/Manager.php
@@ -465 +465 @@
+		// FIX: esc_html( $_GET )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<option ' . selected(\SalePHP\Core\getValue($_GET, 'w2dc_post_status_filter'), 'publish', false ) . 'value="publish">' . esc_html__('Published', 'w2dc') . '</option>';
```

### 🟠 XSS — `core/src/Listings/Manager.php:466` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/core/src/Listings/Manager.php
+++ b/core/src/Listings/Manager.php
@@ -466 +466 @@
+		// FIX: esc_html( $_GET )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<option ' . selected(\SalePHP\Core\getValue($_GET, 'w2dc_post_status_filter'), 'pending', false ) . 'value="pending">' . esc_html__('Pending', 'w2dc') . '</option>';
```

### 🟠 XSS — `core/src/Listings/Manager.php:467` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/core/src/Listings/Manager.php
+++ b/core/src/Listings/Manager.php
@@ -467 +467 @@
+		// FIX: esc_html( $_GET )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<option ' . selected(\SalePHP\Core\getValue($_GET, 'w2dc_post_status_filter'), 'draft', false ) . 'value="draft">' . esc_html__('Draft', 'w2dc') . '</option>';
```

### 🟠 XSS — `core/src/Listings/Manager.php:472` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/core/src/Listings/Manager.php
+++ b/core/src/Listings/Manager.php
@@ -472 +472 @@
+		// FIX: esc_html( $_GET )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<option ' . selected(\SalePHP\Core\getValue($_GET, 'w2dc_listing_status_filter'), 'active', false ) . 'value="active">' . esc_html__('Active', 'w2dc') . '</option>';
```

### 🟠 XSS — `core/src/Listings/Manager.php:473` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/core/src/Listings/Manager.php
+++ b/core/src/Listings/Manager.php
@@ -473 +473 @@
+		// FIX: esc_html( $_GET )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<option ' . selected(\SalePHP\Core\getValue($_GET, 'w2dc_listing_status_filter'), 'expired', false ) . 'value="expired">' . esc_html__('Expired', 'w2dc') . '</option>';
```

### 🟠 XSS — `core/src/Listings/Manager.php:474` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/core/src/Listings/Manager.php
+++ b/core/src/Listings/Manager.php
@@ -474 +474 @@
+		// FIX: esc_html( $_GET )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<option ' . selected(\SalePHP\Core\getValue($_GET, 'w2dc_listing_status_filter'), 'unpaid', false ) . 'value="unpaid">' . esc_html__('Unpaid', 'w2dc') . '</option>';
```

### 🟠 XSS — `core/src/Listings/Manager.php:475` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/core/src/Listings/Manager.php
+++ b/core/src/Listings/Manager.php
@@ -475 +475 @@
+		// FIX: esc_html( $_GET )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<option ' . selected(\SalePHP\Core\getValue($_GET, 'w2dc_listing_status_filter'), 'stopped', false ) . 'value="stopped">' . esc_html__('Paused', 'w2dc') . '</option>';
```

### 🟢 OPTIONS_WRITE — `core/classes/migration/migrate_category_icons_promote.php:79` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches delete_option

**Suggested fix (diff):**

```diff
--- a/core/classes/migration/migrate_category_icons_promote.php
+++ b/core/classes/migration/migrate_category_icons_promote.php
@@ -79 +79 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 if ( $force ) delete_option( W2DC_CATEGORY_ICONS_PROMOTED_FLAG );
```

### 🟢 OPTIONS_WRITE — `core/classes/migration/migrate_global_options_backfill.php:57` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches delete_option

**Suggested fix (diff):**

```diff
--- a/core/classes/migration/migrate_global_options_backfill.php
+++ b/core/classes/migration/migrate_global_options_backfill.php
@@ -57 +57 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 if ( $force ) delete_option( W2DC_GLOBAL_OPTIONS_BACKFILL_FLAG );
```

### 🟢 OPTIONS_WRITE — `core/classes/migration/migrate_seed_default_options.php:76` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches delete_option

**Suggested fix (diff):**

```diff
--- a/core/classes/migration/migrate_seed_default_options.php
+++ b/core/classes/migration/migrate_seed_default_options.php
@@ -76 +76 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 if ( $force ) delete_option( W2DC_DEFAULT_OPTIONS_SEEDED_FLAG );
```

### 🟢 OPTIONS_WRITE — `core/classes/migration/migrate_vafpress_to_redux_promote.php:85` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches delete_option

**Suggested fix (diff):**

```diff
--- a/core/classes/migration/migrate_vafpress_to_redux_promote.php
+++ b/core/classes/migration/migrate_vafpress_to_redux_promote.php
@@ -85 +85 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 if ( $force ) delete_option( W2DC_VAFPRESS_TO_REDUX_FLAG );
```

### 🟢 DESERIALIZE — `core/classes/settings/redux_metaboxes.php:412` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $post_id)]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/core/classes/settings/redux_metaboxes.php
+++ b/core/classes/settings/redux_metaboxes.php
@@ -412 +412 @@
+// FIX: json_decode($args[ $key ]) OR unserialize($args[ $key ], ['allowed_classes' => false])
 $args[ $key ] = maybe_unserialize( $raw );
```

### 🟢 XSS — `core/src/Listings/Manager.php:273` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/core/src/Listings/Manager.php
+++ b/core/src/Listings/Manager.php
@@ -273 +273 @@
+// FIX: esc_html( $override )   /* or esc_attr / wp_kses_post depending on context */
 echo $override; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- gate markup is built + escaped by the filter callback.
```

### 🔵 OPTIONS_WRITE — `core/classes/migration/migrate_default_palette.php:45` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches delete_option, but the code path is guarded (auth, capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/core/classes/migration/migrate_default_palette.php
+++ b/core/classes/migration/migrate_default_palette.php
@@ -45 +45 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	if ( $force ) delete_option( W2DC_PALETTE_SCHEME_RECONCILED_FLAG );
```

### 🔵 OPTIONS_WRITE — `core/classes/migration/migrate_field_icon_cleanup.php:106` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches delete_option, but the code path is guarded (auth, capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/core/classes/migration/migrate_field_icon_cleanup.php
+++ b/core/classes/migration/migrate_field_icon_cleanup.php
@@ -106 +106 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	if ( $force ) delete_option( W2DC_FIELD_ICON_CLEANUP_FLAG );
```

### 🔵 XSS — `core/classes/migration/migrate_global_options_backfill.php:164` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches echo, but the code path is guarded (auth, capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/core/classes/migration/migrate_global_options_backfill.php
+++ b/core/classes/migration/migrate_global_options_backfill.php
@@ -164 +164 @@
+	// FIX: esc_html( $show_secrets )   /* or esc_attr / wp_kses_post depending on context */
 	echo $show_secrets
```

### 🔵 OPTIONS_WRITE — `core/classes/migration/migrate_template_core_slots.php:77` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches delete_option, but the code path is guarded (auth, capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/core/classes/migration/migrate_template_core_slots.php
+++ b/core/classes/migration/migrate_template_core_slots.php
@@ -77 +77 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	if ( $force ) delete_option( W2DC_TEMPLATE_CORE_SLOTS_FLAG );
```

### 🔵 HEADER_INJECTION — `directory/directory_sql_debug.php:45` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches setcookie, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/directory/directory_sql_debug.php
+++ b/directory/directory_sql_debug.php
@@ -45 +45 @@
+		// FIX: strip CR/LF and sanitize before header( $on )
 		setcookie( 'w2dc_sql_debug', $on ? '1' : '', array(
```

### ⚪ LFI — `core/src/Csv/Manager.php:673` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/core/src/Csv/Manager.php
+++ b/core/src/Csv/Manager.php
@@ -673 +673 @@
+		// FIX: use an allowlist; validate_file($fp) and restrict to a known base dir
 		$fp = fopen( $path, $mode );
```

### ⚪ DESERIALIZE — `directory/directory_plans.php:707` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/directory/directory_plans.php
+++ b/directory/directory_plans.php
@@ -707 +707 @@
+			// FIX: json_decode($val) OR unserialize($val, ['allowed_classes' => false])
 			$val = maybe_unserialize( $raw );
```

### ⚪ DESERIALIZE — `directory/directory_plans.php:1988` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/directory/directory_plans.php
+++ b/directory/directory_plans.php
@@ -1988 +1988 @@
+	// FIX: json_decode($val) OR unserialize($val, ['allowed_classes' => false])
 	$val = maybe_unserialize( $raw );
```

### ⚪ DESERIALIZE — `directory/directory_plans.php:2083` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/directory/directory_plans.php
+++ b/directory/directory_plans.php
@@ -2083 +2083 @@
+	// FIX: json_decode($val) OR unserialize($val, ['allowed_classes' => false])
 	$val = maybe_unserialize( (string) $raw );
```

### ⚪ DESERIALIZE — `directory/directory_plans.php:2157` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/directory/directory_plans.php
+++ b/directory/directory_plans.php
@@ -2157 +2157 @@
+	// FIX: json_decode($val) OR unserialize($val, ['allowed_classes' => false])
 	$val = maybe_unserialize( (string) $raw );
```

### 🔶 PHP_OBJECT_INJECTION — `core/classes/migration/migrate_sidebar_rename.php:169` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `core/classes/migration/migrate_sidebar_rename.php:186` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `core/classes/migration/migrate_sidebar_rename.php:213` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `core/classes/migration/migrate_v2.php:1266` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `core/classes/migration/migrate_v2.php:1316` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_url, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `core/classes/migration/migrate_v2.php:1323` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `core/classes/migration/migrate_v2.php:1328` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `core/classes/migration/migrate_v2.php:1475` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=attached_image, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `core/classes/recaptcha.php:62` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `core/classes/recaptcha.php:65` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `core/classes/settings/metaboxes/settings.php:167` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=map_style, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `core/src/Listings/Manager.php:683` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=contact_email, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `directory/directory_edit_rest.php:370` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from RAW-BODY reaches a maybe_unserialize store (key=dir_filter_set, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `migration/migrate-settings-keys.php:83` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `migration/migrate-settings-keys.php:125` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=recaptcha_version, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `migration/migrate-settings-keys.php:142` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=address_autocomplete_code, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `migration/migrate-settings-keys.php:193` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_pre_backfill, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `migration/migrate-settings-keys.php:194` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `migration/repair-list-field-option-keys.php:487` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from RAW-BODY reaches a maybe_unserialize store (key=post_id, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `?:0` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `admin_post_nopriv_w2dc_dir_claim_listing -> w2dc_dir_handle_claim_listing`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** engine8 sweep: entry point admin_post_nopriv_w2dc_dir_claim_listing reaches w2dc_dir_handle_claim_listing() with NO authorization guard, and that path touches w2dc_dir_create_claim() -> password/auth material. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `?:0` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `wp_ajax_nopriv_w2dc_contact_form -> contact_form`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** engine8 sweep: entry point wp_ajax_nopriv_w2dc_contact_form reaches contact_form() with NO authorization guard, and that path touches do_action() -> backup/SQL/config file. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `core\src\Rest\Controller.php:395` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST self::rest_ns() /maps/(?P<id>[\w-]+)/search -> search`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. engine8 sweep: entry point REST self::rest_ns() /maps/(?P<id>[\w-]+)/search reaches search() with NO authorization guard, and that path touches init() -> do_action() -> backup/SQL/config file. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `core\src\Rest\Controller.php:2281` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST self::rest_ns() /maps/(?P<id>[\w-]+)/config -> get_map_config`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. engine8 sweep: entry point REST self::rest_ns() /maps/(?P<id>[\w-]+)/config reaches get_map_config() with NO authorization guard, and that path touches get_map_config_impl() -> init() -> do_action() -> backup/SQL/config file. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `core\src\Rest\Controller.php:3127` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST self::rest_ns() /maps/(?P<id>[\w-]+)/markers/b -> get_map_markers_batch`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. engine8 sweep: entry point REST self::rest_ns() /maps/(?P<id>[\w-]+)/markers/b reaches get_map_markers_batch() with NO authorization guard, and that path touches init() -> do_action() -> backup/SQL/config file. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `core\src\Rest\Controller.php:8190` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST self::rest_ns() /maps/(?P<id>[\w-]+)/listings -> get_map_listings`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. engine8 sweep: entry point REST self::rest_ns() /maps/(?P<id>[\w-]+)/listings reaches get_map_listings() with NO authorization guard, and that path touches init() -> do_action() -> backup/SQL/config file. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `core/src/Rest/Controller.php:6210` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/core/src/Rest/Controller.php
+++ b/core/src/Rest/Controller.php
@@ -6210 +6210 @@
+			// FIX: use an allowlist; validate_file($content) and restrict to a known base dir
 			$content = @file_get_contents( $file['tmp_name'] );
```

### ⚫ SSRF — `core/classes/recaptcha.php:564` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/classes/recaptcha.php
+++ b/core/classes/recaptcha.php
@@ -564 +564 @@
+// FIX: wp_http_validate_url( $api ) + host allowlist before the request
 $api = wp_remote_get( $api_url, array( 'timeout' => 6 ) );
```

### ⚫ SSRF — `core/classes/recaptcha.php:582` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/classes/recaptcha.php
+++ b/core/classes/recaptcha.php
@@ -582 +582 @@
+// FIX: wp_http_validate_url( $sv ) + host allowlist before the request
 $sv = wp_remote_post( 'https://www.google.com/recaptcha/api/siteverify', array(
```

### ⚫ XSS — `core/redux/core/inc/extensions/icon_select/class-redux-extension-icon-select.php:121` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('redux'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/redux/core/inc/extensions/icon_select/class-redux-extension-icon-select.php
+++ b/core/redux/core/inc/extensions/icon_select/class-redux-extension-icon-select.php
@@ -121 +121 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 echo apply_filters( 'redux/extension/icon_select/' . $this->parent->args['opt_name'] . '/output', '<i title="' . esc_attr( $list ) . '" class="' . esc_attr( $class . ' ' . $list ) . '" /></i>', $list, $class, $select_text ); // phpcs:ignore WordPress.NamingConventions.ValidHookName, WordPress.Security.EscapeOutput
```

### ⚫ RCE — `core/redux/core/inc/classes/class-redux-filesystem.php:334` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('redux'), not plugin-authored attack surface. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $params)]: taint reaches extract

**Suggested fix (diff):**

```diff
--- a/core/redux/core/inc/classes/class-redux-filesystem.php
+++ b/core/redux/core/inc/classes/class-redux-filesystem.php
@@ -334 +334 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $params ) + allowlist
 extract( $params );
```

### ⚫ FILE_DELETE — `core/redux/core/inc/classes/class-redux-filesystem.php:361` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `filesystem_delete`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('redux'), not plugin-authored attack surface. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [interprocedural (param $params)]: taint reaches filesystem_delete

**Suggested fix (diff):**

```diff
--- a/core/redux/core/inc/classes/class-redux-filesystem.php
+++ b/core/redux/core/inc/classes/class-redux-filesystem.php
@@ -361 +361 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 $res = $this->rmdir( $file, $recursive );
```

### ⚫ PATH_TRAVERSAL — `core/redux/core/inc/classes/class-redux-filesystem.php:363` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `copy`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('redux'), not plugin-authored attack surface. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $params)]: taint reaches copy

**Suggested fix (diff):**

```diff
--- a/core/redux/core/inc/classes/class-redux-filesystem.php
+++ b/core/redux/core/inc/classes/class-redux-filesystem.php
@@ -363 +363 @@
+// FIX: sanitize_file_name( basename( $res ) ) + base-dir containment check
 $res = $this->copy( $file, $destination, $overwrite, $chmod );
```

### ⚫ FILE_DELETE — `core/redux/core/inc/classes/class-redux-filesystem.php:368` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `filesystem_delete`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('redux'), not plugin-authored attack surface. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [interprocedural (param $params)]: taint reaches filesystem_delete

**Suggested fix (diff):**

```diff
--- a/core/redux/core/inc/classes/class-redux-filesystem.php
+++ b/core/redux/core/inc/classes/class-redux-filesystem.php
@@ -368 +368 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 $res = $this->rmdir( $file, $recursive );
```

### ⚫ PATH_TRAVERSAL — `core/redux/core/inc/classes/class-redux-filesystem.php:370` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('redux'), not plugin-authored attack surface. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $params)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/core/redux/core/inc/classes/class-redux-filesystem.php
+++ b/core/redux/core/inc/classes/class-redux-filesystem.php
@@ -370 +370 @@
+// FIX: sanitize_file_name( basename( $res ) ) + base-dir containment check
 $res = $this->unlink( $file );
```

### ⚫ PATH_TRAVERSAL — `core/redux/core/inc/classes/class-redux-filesystem.php:376` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `scandir`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('redux'), not plugin-authored attack surface. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $params)]: taint reaches scandir

**Suggested fix (diff):**

```diff
--- a/core/redux/core/inc/classes/class-redux-filesystem.php
+++ b/core/redux/core/inc/classes/class-redux-filesystem.php
@@ -376 +376 @@
+// FIX: sanitize_file_name( basename( $res ) ) + base-dir containment check
 $res = $this->scandir( $file, $include_hidden, $recursive );
```

### ⚫ RCE — `core/src/Rest/Controller.php:6216` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `eval`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches eval

**Suggested fix (diff):**

```diff
--- a/core/src/Rest/Controller.php
+++ b/core/src/Rest/Controller.php
@@ -6216 +6216 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $content ) + allowlist
 || stripos( $content, 'eval(' ) !== false ) {
```

### ⚫ XSS — `core/redux/core/inc/extensions/color_scheme/class-redux-extension-color-scheme.php:579` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('redux'), not plugin-authored attack surface. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/core/redux/core/inc/extensions/color_scheme/class-redux-extension-color-scheme.php
+++ b/core/redux/core/inc/extensions/color_scheme/class-redux-extension-color-scheme.php
@@ -579 +579 @@
+			// FIX: esc_html( $content )   /* or esc_attr / wp_kses_post depending on context */
 			echo $content; // phpcs:ignore WordPress.Security.EscapeOutput
```

### ⚫ XSS — `core/classes/settings/ai_settings.php:1571` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/classes/settings/ai_settings.php
+++ b/core/classes/settings/ai_settings.php
@@ -1571 +1571 @@
+			// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 			<button type="button" role="tab" data-w2dc-ai-tab="<?php echo esc_attr( $key ); ?>">
```

### ⚫ XSS — `directory/directory_sql_debug.php:54` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/directory/directory_sql_debug.php
+++ b/directory/directory_sql_debug.php
@@ -54 +54 @@
+		// FIX: esc_html( $on )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<script>document.cookie=' . wp_json_encode( 'w2dc_sql_debug=' . ( $on ? '1' : '' ) . '; path=/; max-age=' . ( $on ? 3600 : 0 ) . '; samesite=lax' ) . ';</script>';
```

### ⚫ PHP_OBJECT_INJECTION — `core/redux/core/inc/classes/class-redux-admin-notices.php:205` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('redux'), not plugin-authored attack surface. axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=ignore_, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### ⚫ PHP_OBJECT_INJECTION — `core/redux/core/inc/extensions/metaboxes/class-redux-extension-metaboxes.php:1511` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('redux'), not plugin-authored attack surface. axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=_visibility, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### ⚫ PHP_OBJECT_INJECTION — `core/redux/core/inc/extensions/metaboxes/class-redux-extension-metaboxes.php:1515` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('redux'), not plugin-authored attack surface. axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=_stock_status, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          web-directory-free
Version:         2.3.0
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      48  FalsePositives(x-verified): 17
Root Cause:      echo '<option ' . selected(\SalePHP\Core\getValue($_GET, 'w2dc_post_status_filte
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
