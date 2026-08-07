# Vulnerability Scan Report — `post-type-x` v1.8.6

- Generated: 2026-08-07 09:56:31Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `558cd686e8946b857781a9a14ab94602168dd66cc17ab480c11b2ce1b3032325`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 6 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 12 |
| 🟣 authz_review | 8 |
| 🟢 likely_true_positive_dataflow | 9 |
| 🔵 inconclusive_authgated | 2 |
| 🟣 authz_review | 8 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 5 |

## Findings (candidates / confirmed)

### 🟠 XSS — `core/functions/functions.php:1152` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/core/functions/functions.php
+++ b/core/functions/functions.php
@@ -1152 +1152 @@
+    // FIX: esc_html( $_GET )   /* or esc_attr / wp_kses_post depending on context */
     echo ic_get_to_hidden_field( $_GET, 'product_order' );
```

### 🟠 OPTIONS_WRITE — `core/includes/extensions.php:839` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/core/includes/extensions.php
+++ b/core/includes/extensions.php
@@ -839 +839 @@
+                // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                 update_option( 'custom_license_code', $_GET['license_key'], false );
```

### 🟠 OPTIONS_WRITE — `core/includes/product-category-columns.php:50` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/core/includes/product-category-columns.php
+++ b/core/includes/product-category-columns.php
@@ -50 +50 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option( 'al_product_cat_image_' . $term_id, intval( $_POST['product_cat_image'] ) );
```

### 🟠 RCE — `core/includes/product-filter.php:374` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/core/includes/product-filter.php
+++ b/core/includes/product-filter.php
@@ -374 +374 @@
+				// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $filter_value ) + allowlist
 				$filter_value = is_array( $_GET[ $this->name ] ) ? array_map( $this->sanitization, $_GET[ $this->name ] ) : call_user_func( $this->sanitization, $_GET[ $this->name ] );
```

### 🟠 FILE_UPLOAD — `core/includes/settings/csv.php:99` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches move_uploaded_file with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/core/includes/settings/csv.php
+++ b/core/includes/settings/csv.php
@@ -99 +99 @@
+            // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
             if ( move_uploaded_file( $_FILES['product_csv']['tmp_name'], $filepath ) ) {
```

### 🟠 XSS — `core/includes/widgets/filter-widgets.php:441` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/core/includes/widgets/filter-widgets.php
+++ b/core/includes/widgets/filter-widgets.php
@@ -441 +441 @@
+                // FIX: esc_html( $_GET )   /* or esc_attr / wp_kses_post depending on context */
                 echo ic_get_to_hidden_field( $_GET, $hidden_fields );
```

### 🟡 SSRF — `core/includes/extensions.php:833` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/includes/extensions.php
+++ b/core/includes/extensions.php
@@ -833 +833 @@
+// FIX: wp_http_validate_url( $connect ) + host allowlist before the request
 $connect = wp_remote_get(
```

### 🟢 OPTIONS_WRITE — `core/functions/activation.php:67` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/core/functions/activation.php
+++ b/core/functions/activation.php
@@ -67 +67 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'archive_multiple_settings', $archive_multiple_settings );
```

### 🟢 OPTIONS_WRITE — `core/includes/activation-config.php:92` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/core/includes/activation-config.php
+++ b/core/includes/activation-config.php
@@ -92 +92 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'archive_multiple_settings', $settings );
```

### 🟢 DESERIALIZE — `core/includes/extensions.php:843` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/core/includes/extensions.php
+++ b/core/includes/extensions.php
@@ -843 +843 @@
+// FIX: json_decode($active_license) OR unserialize($active_license, ['allowed_classes' => false])
 $active_license = maybe_unserialize( get_option( 'license_active_plugins' ) );
```

### 🟢 OPTIONS_WRITE — `core/includes/extensions.php:848` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/core/includes/extensions.php
+++ b/core/includes/extensions.php
@@ -848 +848 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'license_active_plugins', maybe_serialize( $active_license ), false );
```

### 🟢 XSS — `core/includes/extensions.php:1128` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/core/includes/extensions.php
+++ b/core/includes/extensions.php
@@ -1128 +1128 @@
+// FIX: esc_html( $license_key )   /* or esc_attr / wp_kses_post depending on context */
 echo '<a href="https://implecode.com/wordpress/plugins/?license_renewal=' . $license_key . '&license_products=' . array_to_url( $license_products ) . '#cam=dashboard&key=renewal" class="' . $button . ' ic-renewal-button" style="margin-top: 10px;">' . $label . '</a>';
```

### 🟢 OPTIONS_WRITE — `core/includes/settings/settings-functions.php:515` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/core/includes/settings/settings-functions.php
+++ b/core/includes/settings/settings-functions.php
@@ -515 +515 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'ic_hidden_boxes', $hidden, false );
```

### 🟢 OPTIONS_WRITE — `core/includes/settings/tooltips.php:292` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $selector)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/core/includes/settings/tooltips.php
+++ b/core/includes/settings/tooltips.php
@@ -292 +292 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'implecode_wp_hidden_tooltips', $hidden_tooltips, false );
```

### 🟢 OPTIONS_WRITE — `core/templates/theme-integration.php:244` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/core/templates/theme-integration.php
+++ b/core/templates/theme-integration.php
@@ -244 +244 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'archive_multiple_settings', $archive_multiple_settings );
```

### 🟢 OPTIONS_WRITE — `core/templates/theme-integration.php:364` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/core/templates/theme-integration.php
+++ b/core/templates/theme-integration.php
@@ -364 +364 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'archive_multiple_settings', $archive_multiple_settings );
```

### 🔵 PLUGIN_INSTALL — `core/includes/extensions.php:765` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `install_plugin`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/core/includes/extensions.php
+++ b/core/includes/extensions.php
@@ -765 +765 @@
+            // FIX: require current_user_can('install_plugins'|'activate_plugins') and a nonce; never take the plugin/theme slug from an unauthenticated request
             $upgrader->install( $url );
```

### 🔵 OPTIONS_WRITE — `core/includes/system.php:469` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/core/includes/system.php
+++ b/core/includes/system.php
@@ -469 +469 @@
+                // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                 update_option( 'ic_' . $checked[0], $checked[1], false );
```

### ⚪ XSS — `core/includes/util/widget.php:119` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/core/includes/util/widget.php
+++ b/core/includes/util/widget.php
@@ -119 +119 @@
+			// FIX: esc_html( $args['before_title'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo $args['before_title'] . $title . $args['after_title'];
```

### ⚪ XSS — `core/includes/util/widget.php:122` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/core/includes/util/widget.php
+++ b/core/includes/util/widget.php
@@ -122 +122 @@
+		// FIX: esc_html( $args['after_widget'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo $args['after_widget'];
```

### 🟣 BROKEN_ACCESS_CONTROL — `core/theme-product_adder_support.php:27` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:hide_ic_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_hide_ic_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `core/theme-product_adder_support.php:29` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ic_add_catalog_shortcode`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax add_catalog_shortcode() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `core/functions/content-functions.php:201` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:ic_user_hide_content`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler ic_hide_content_for_user() writes option/meta/user/post (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `core/includes/product-ajax.php:20` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:ic_self_submit`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler ajax_self_submit() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['ic_ajax'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `core/includes/product-filters.php:468` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:hide_empty_bar_message`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax hide_empty_bar_message() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `core/includes/settings/settings-functions.php:496` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ic_ajax_hide_message`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax ic_ajax_hide_message() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `core/includes/settings/tooltips.php:233` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:implecode_wp_tooltip_dismiss_all`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax implecode_wp_tooltip_dismiss_all() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `core/templates/shortcode-catalog.php:23` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ic_assign_listing`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax assign_listing() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `core/functions/functions.php:1318` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=ic_product_count_cache, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `core/includes/activation-config.php:457` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=product_currency, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `core/includes/extensions.php:839` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=custom_license_code, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `core/includes/product-category-columns.php:191` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=thumbnail_id, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `core/includes/settings/general.php:721` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=product_archive_page_id, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `core/theme-product_adder_support.php:364` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=implecode_hide_plugin_review_info, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `core/theme-product_adder_support.php:366` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=implecode_hide_plugin_review_info_count, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `core/functions/content-functions.php:210` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ic_hide_content_for_user is [NO-GUARD | HIGH] with guard=wp_ajax_ic_user_hide_content,wp_ajax_nopriv_ic_user_hide_content and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `core/includes/util/widget.php:80` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `file write / delete`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ajax is [NO-GUARD | HIGH] with guard=wp_ajax_ic_is_woo_template_available and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `core/includes/class-ic-activation-wizard.php:261` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ajax_hide_ic_notice is [ANY-LOGGED-IN? | HIGH] with guard=ic-ajax-nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `core/includes/settings/settings-functions.php:499` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ic_ajax_hide_message is [ANY-LOGGED-IN? | HIGH] with guard=ic-ajax-nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `core/theme-product_adder_support.php:371` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ajax_hide_review_notice is [ANY-LOGGED-IN? | HIGH] with guard=ic-ajax-nonce and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `core/includes/settings/search.php:217` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/includes/settings/search.php
+++ b/core/includes/settings/search.php
@@ -217 +217 @@
+// FIX: wp_http_validate_url( $request ) + host allowlist before the request
 $request = wp_remote_get( 'https://implecode.com/?ic_docs_api_search=' . $search_word, $options );
```

### ⚫ SSRF — `core/includes/tracking.php:452` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/includes/tracking.php
+++ b/core/includes/tracking.php
@@ -452 +452 @@
+// FIX: wp_http_validate_url( $input ) + host allowlist before the request
 wp_remote_post( 'https://check.implecode.com/?ic_epc_action=deactivation', array(
```

### ⚫ XSS — `core/includes/util/menu.php:203` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/includes/util/menu.php
+++ b/core/includes/util/menu.php
@@ -203 +203 @@
+                           // FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
                            value="<?php echo esc_attr( $value ) ?>"<?php echo $additional ?>/>
```

### ⚫ OPEN_REDIRECT — `core/templates/templates-functions.php:45` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/templates/templates-functions.php
+++ b/core/templates/templates-functions.php
@@ -45 +45 @@
+    // FIX: wp_safe_redirect( wp_validate_redirect( $url, home_url() ) )
     wp_redirect( esc_url_raw( $url ) );
```

### ⚫ SSRF — `core/includes/settings/search.php:217` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote_* (no validation)`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** sev:HIGH, body:returned
- **Axis:** `axes/ssrf`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). axis ssrf: SLASHED-REQUEST reaches an unvalidated wp_remote_* (no validation) from SLASHED-REQUEST in ajax_search_docs, and the fetched body is returned to the caller (read-SSRF - the only shape Patchstack has accepted, see §H-7b)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          post-type-x
Version:         1.8.6
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      40  FalsePositives(x-verified): 5
Root Cause:      echo ic_get_to_hidden_field( $_GET, 'product_order' );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
