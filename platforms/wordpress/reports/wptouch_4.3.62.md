# Vulnerability Scan Report — `wptouch` v4.3.62

- Generated: 2026-07-31 02:16:13Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `cb54613564c7927046972d369bbbb03e8be6f101cd9d8661845a4ee738e1d347`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 3 |
| ⚫ likely_false_positive | 33 |

> Knowledge base has 37 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `wptouch.php:164` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:disable_newsletter_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax wptouch_disable_free_newsletter_signup_notice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `core/compat.php:173` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:disable_theme_incompatibility_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax wptouch_disable_theme_incompatibility_notice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `core/compat.php:252` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:disable_plugin_incompatibility_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax wptouch_disable_plugin_incompatibility_notice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `core/admin-load.php:166` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/admin-load.php
+++ b/core/admin-load.php
@@ -166 +166 @@
+// FIX: use an allowlist; validate_file($admin_panel_name) and restrict to a known base dir
 require_once( WPTOUCH_ADMIN_DIR . '/pages/' . $admin_panel_name );
```

### ⚫ FILE_UPLOAD — `core/class-wptouch-pro.php:1391` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-file-upload`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. [authz] entry=unauth; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/class-wptouch-pro.php
+++ b/core/class-wptouch-pro.php
@@ -1391 +1391 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 move_uploaded_file( $temp_name, $destination_file );
```

### ⚫ HEADER_INJECTION — `core/class-wptouch-pro.php:2981` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/core/class-wptouch-pro.php
+++ b/core/class-wptouch-pro.php
@@ -2981 +2981 @@
+			// FIX: strip CR/LF and sanitize before header( $url )
 			header( 'Location: ' . esc_url( urldecode( $url ) . $query_string ) );
```

### ⚫ XSS — `core/admin-render.php:22` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin-render.php
+++ b/core/admin-render.php
@@ -22 +22 @@
+// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 <form  id="wptouch-settings-form" method="post" action=""<?php if ( isset($_SERVER['REQUEST_URI']) && strpos( sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])), 'wptouch-admin-license' ) !== false ) echo ' autocomplete="off"'; ?>>
```

### ⚫ XSS — `core/admin-render.php:49` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin-render.php
+++ b/core/admin-render.php
@@ -49 +49 @@
+						// FIX: esc_html( $_COOKIE['wptouch-4-admin-menu'] )   /* or esc_attr / wp_kses_post depending on context */
 						<li><a href="#" class="wptouch-addon-multisite<?php if ( isset( $_COOKIE['wptouch-4-admin-menu'] ) && ( $_COOKIE['wptouch-4-admin-menu'] == 'wptouch-addon-multisite' ) ) { echo ' active'; } ?>" data-page-slug="wptouch-addon-multisite"><?php esc_html_e( 'General Options', 'wptouch-pro' ); ?></a></li>
```

### ⚫ XSS — `core/admin-render.php:54` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin-render.php
+++ b/core/admin-render.php
@@ -54 +54 @@
+						// FIX: esc_html( $_COOKIE['wptouch-4-admin-menu'] )   /* or esc_attr / wp_kses_post depending on context */
 						<li><a href="#" class="wptouch-addon-deployment<?php if ( isset( $_COOKIE['wptouch-4-admin-menu'] ) && ( $_COOKIE['wptouch-4-admin-menu'] == 'wptouch-addon-deployment' ) ) { echo ' active'; } ?>" data-page-slug="wptouch-addon-deployment"><?php esc_html_e( 'Deployment', 'wptouch-pro' ); ?></a></li>
```

### ⚫ XSS — `core/admin-render.php:68` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin-render.php
+++ b/core/admin-render.php
@@ -68 +68 @@
+								// FIX: esc_html( $_COOKIE['wptouch-4-admin-menu'] )   /* or esc_attr / wp_kses_post depending on context */
 								<li><a href="#" class="updates-available<?php if ( isset( $_COOKIE['wptouch-4-admin-menu'] ) && ( $_COOKIE['wptouch-4-admin-menu'] == 'updates-available' ) ) { echo ' active'; } ?>" data-page-slug="updates-available"><?php esc_html_e( 'Updates Available', 'wptouch-pro' ); ?></a></li>
```

### ⚫ XSS — `core/admin-render.php:73` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin-render.php
+++ b/core/admin-render.php
@@ -73 +73 @@
+							// FIX: esc_html( $_COOKIE['wptouch-4-admin-menu'] )   /* or esc_attr / wp_kses_post depending on context */
 							<li><a href="#" class="setup-general-general<?php if ( isset( $_COOKIE['wptouch-4-admin-menu'] ) && ( $_COOKIE['wptouch-4-admin-menu'] == 'setup-general-general' ) ) { echo ' active'; } ?>" data-page-slug="setup-general-general"><?php esc_html_e( 'General', 'wptouch-pro' ); ?></a></li>
```

### ⚫ XSS — `core/admin-render.php:74` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin-render.php
+++ b/core/admin-render.php
@@ -74 +74 @@
+							// FIX: esc_html( $_COOKIE['wptouch-4-admin-menu'] )   /* or esc_attr / wp_kses_post depending on context */
 							<li><a href="#" class="<?php wptouch_multisite_page_classes( 'site-compat' ); ?> setup-compat<?php if ( isset( $_COOKIE['wptouch-4-admin-menu'] ) && ( $_COOKIE['wptouch-4-admin-menu'] == 'setup-compat' ) ) { echo ' active'; } ?>" data-page-slug="setup-compat"><?php esc_html_e( 'Site Compatibility', 'wptouch-pro' ); ?></a></li>
```

### ⚫ XSS — `core/admin-render.php:75` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin-render.php
+++ b/core/admin-render.php
@@ -75 +75 @@
+							// FIX: esc_html( $_COOKIE['wptouch-4-admin-menu'] )   /* or esc_attr / wp_kses_post depending on context */
 							<li><a href="#" class="setup-devices<?php if ( isset( $_COOKIE['wptouch-4-admin-menu'] ) && ( $_COOKIE['wptouch-4-admin-menu'] == 'setup-devices' ) ) { echo ' active'; } ?>" data-page-slug="setup-devices"><?php esc_html_e( 'Devices', 'wptouch-pro' ); ?></a></li>
```

### ⚫ XSS — `core/admin-render.php:76` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin-render.php
+++ b/core/admin-render.php
@@ -76 +76 @@
+							// FIX: esc_html( $_COOKIE['wptouch-4-admin-menu'] )   /* or esc_attr / wp_kses_post depending on context */
 							<li><a href="#" class="menu-icons-manage-icon-sets<?php if ( isset( $_COOKIE['wptouch-4-admin-menu'] ) && ( $_COOKIE['wptouch-4-admin-menu'] == 'menu-icons-manage-icon-sets' ) ) { echo ' active'; } ?>" data-page-slug="menu-icons-manage-icon-sets"><?php esc_html_e( 'Menu Settings', 'wptouch-pro' ); ?></a></li>
```

### ⚫ XSS — `core/admin-render.php:78` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin-render.php
+++ b/core/admin-render.php
@@ -78 +78 @@
+									// FIX: esc_html( $_COOKIE['wptouch-4-admin-menu'] )   /* or esc_attr / wp_kses_post depending on context */
 									<li><a href="#" class="<?php wptouch_multisite_page_classes( 'themes' ); ?> foundation-page-theme-customizer<?php if ( isset( $_COOKIE['wptouch-4-admin-menu'] ) && ( $_COOKIE['wptouch-4-admin-menu'] == 'foundation-page-theme-customizer' ) ) { echo ' active'; } ?>" data-page-slug="foundation-page-theme-customizer"><?php esc_html_e( 'Customize Theme', 'wptouch-pro' ); ?></a></li>
```

### ⚫ XSS — `core/admin-render.php:79` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin-render.php
+++ b/core/admin-render.php
@@ -79 +79 @@
+                                // FIX: esc_html( $_COOKIE['wptouch-4-admin-menu'] )   /* or esc_attr / wp_kses_post depending on context */
                                 <li><a href="#" class="free-newsletter-signup<?php if ( isset( $_COOKIE['wptouch-4-admin-menu'] ) && ( $_COOKIE['wptouch-4-admin-menu'] == 'free-newsletter-signup' ) ) { echo ' active'; } ?>" data-page-slug="free-newsletter-signup"><?php esc_html_e( 'Subscribe to Newsletter', 'wptouch-pro' ); ?></a></li>
```

### ⚫ XSS — `core/admin-render.php:83` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin-render.php
+++ b/core/admin-render.php
@@ -83 +83 @@
+							// FIX: esc_html( $_COOKIE['wptouch-4-admin-menu'] )   /* or esc_attr / wp_kses_post depending on context */
 							<li><a href="#" class="<?php wptouch_multisite_page_classes( 'general' ); ?> setup-general-general<?php if ( isset( $_COOKIE['wptouch-4-admin-menu'] ) && ( $_COOKIE['wptouch-4-admin-menu'] == 'setup-general-general' ) ) { echo ' active'; } ?>" data-page-slug="setup-general-general"><?php esc_html_e( 'General', 'wptouch-pro' ); ?></a></li>
```

### ⚫ XSS — `core/admin-render.php:87` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin-render.php
+++ b/core/admin-render.php
@@ -87 +87 @@
+							// FIX: esc_html( $_COOKIE['wptouch-4-admin-menu'] )   /* or esc_attr / wp_kses_post depending on context */
 							<li><a href="#" class="<?php wptouch_multisite_page_classes( 'site-compat' ); ?> setup-compat<?php if ( isset( $_COOKIE['wptouch-4-admin-menu'] ) && ( $_COOKIE['wptouch-4-admin-menu'] == 'setup-compat' ) ) { echo ' active'; } ?>" data-page-slug="setup-compat"><?php esc_html_e( 'Site Compatibility', 'wptouch-pro' ); ?></a></li>
```

### ⚫ XSS — `core/admin-render.php:91` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin-render.php
+++ b/core/admin-render.php
@@ -91 +91 @@
+							// FIX: esc_html( $_COOKIE['wptouch-4-admin-menu'] )   /* or esc_attr / wp_kses_post depending on context */
 							<li><a href="#" class="<?php wptouch_multisite_page_classes( 'devices' ); ?> setup-devices<?php if ( isset( $_COOKIE['wptouch-4-admin-menu'] ) && ( $_COOKIE['wptouch-4-admin-menu'] == 'setup-devices' ) ) { echo ' active'; } ?>" data-page-slug="setup-devices"><?php esc_html_e( 'Devices', 'wptouch-pro' ); ?></a></li>
```

### ⚫ XSS — `core/admin-render.php:95` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin-render.php
+++ b/core/admin-render.php
@@ -95 +95 @@
+							// FIX: esc_html( $_COOKIE['wptouch-4-admin-menu'] )   /* or esc_attr / wp_kses_post depending on context */
 							<li><a href="#" class="<?php wptouch_multisite_page_classes( 'menu' ); ?> menu-icons-manage-icon-sets<?php if ( isset( $_COOKIE['wptouch-4-admin-menu'] ) && ( $_COOKIE['wptouch-4-admin-menu'] == 'menu-icons-manage-icon-sets' ) ) { echo ' active'; } ?>" data-page-slug="menu-icons-manage-icon-sets"><?php esc_html_e( 'Menu Settings', 'wptouch-pro' ); ?></a></li>
```

### ⚫ XSS — `core/admin-render.php:104` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin-render.php
+++ b/core/admin-render.php
@@ -104 +104 @@
+							// FIX: esc_html( $_COOKIE['wptouch-4-admin-menu'] )   /* or esc_attr / wp_kses_post depending on context */
 							<li><a href="#" class="<?php wptouch_multisite_page_classes( 'themes' ); ?> setup-themes-browser<?php if ( isset( $_COOKIE['wptouch-4-admin-menu'] ) && ( $_COOKIE['wptouch-4-admin-menu'] == 'setup-themes-browser' ) ) { echo ' active'; } ?>" data-page-slug="setup-themes-browser"><?php esc_html_e( 'Themes', 'wptouch-pro' ); ?></a></li>
```

### ⚫ XSS — `core/admin-render.php:107` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin-render.php
+++ b/core/admin-render.php
@@ -107 +107 @@
+									// FIX: esc_html( $_COOKIE['wptouch-4-admin-menu'] )   /* or esc_attr / wp_kses_post depending on context */
 									<li><a href="#" class="<?php wptouch_multisite_page_classes( 'themes' ); ?> foundation-page-theme-settings<?php if ( isset( $_COOKIE['wptouch-4-admin-menu'] ) && ( $_COOKIE['wptouch-4-admin-menu'] == 'foundation-page-theme-settings' ) ) { echo ' active'; } ?>" data-page-slug="foundation-page-theme-settings"><?php esc_html_e( 'Theme Settings', 'wptouch-pro' ); ?></a></li>
```

### ⚫ XSS — `core/admin-render.php:110` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin-render.php
+++ b/core/admin-render.php
@@ -110 +110 @@
+									// FIX: esc_html( $_COOKIE['wptouch-4-admin-menu'] )   /* or esc_attr / wp_kses_post depending on context */
 									<li><a href="#" class="<?php wptouch_multisite_page_classes( 'themes' ); ?> foundation-page-theme-customizer<?php if ( isset( $_COOKIE['wptouch-4-admin-menu'] ) && ( $_COOKIE['wptouch-4-admin-menu'] == 'foundation-page-theme-customizer' ) ) { echo ' active'; } ?>" data-page-slug="foundation-page-theme-customizer"><?php esc_html_e( 'Customize Theme', 'wptouch-pro' ); ?></a></li>
```

### ⚫ XSS — `core/admin-render.php:119` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin-render.php
+++ b/core/admin-render.php
@@ -119 +119 @@
+							// FIX: esc_html( $_COOKIE['wptouch-4-admin-menu'] )   /* or esc_attr / wp_kses_post depending on context */
 							<li><a href="#" class="<?php wptouch_multisite_page_classes( 'extensions' ); ?> setup-addons-browser<?php if ( isset( $_COOKIE['wptouch-4-admin-menu'] ) && ( $_COOKIE['wptouch-4-admin-menu'] == 'setup-addons-browser' ) ) { echo ' active'; } ?>" data-page-slug="setup-addons-browser"><?php esc_html_e( 'Extensions', 'wptouch-pro' ); ?></a></li>
```

### ⚫ XSS — `core/admin-render.php:128` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin-render.php
+++ b/core/admin-render.php
@@ -128 +128 @@
+											// FIX: esc_html( $page_info )   /* or esc_attr / wp_kses_post depending on context */
 											<li><a href="#" class="<?php wptouch_multisite_page_classes( 'extensions' ); ?> <?php echo esc_html($page_info->slug); ?><?php if ( isset( $_COOKIE['wptouch-4-admin-menu'] ) && ( $_COOKIE['wptouch-4-admin-menu'] == $page_info->slug ) ) { echo ' active'; } ?>" data-page-slug="<?php echo esc_html($page_info->slug); ?>"><?php echo esc_html($page_name); ?></a></li>
```

### ⚫ XSS — `core/admin-render.php:132` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin-render.php
+++ b/core/admin-render.php
@@ -132 +132 @@
+											// FIX: esc_html( $page_info )   /* or esc_attr / wp_kses_post depending on context */
 											<li><a href="#" class="<?php wptouch_multisite_page_classes( 'extensions' ); ?> <?php echo esc_html($page_info->slug); ?><?php if ( isset( $_COOKIE['wptouch-4-admin-menu'] ) && ( $_COOKIE['wptouch-4-admin-menu'] == $page_info->slug ) ) { echo ' active'; } ?>" data-page-slug="<?php echo esc_html($page_info->slug); ?>"><?php echo esc_html($page_name); ?></a></li>
```

### ⚫ XSS — `core/admin-render.php:142` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin-render.php
+++ b/core/admin-render.php
@@ -142 +142 @@
+							// FIX: esc_html( $_COOKIE['wptouch-4-admin-menu'] )   /* or esc_attr / wp_kses_post depending on context */
 							<li><a href="#" class="<?php wptouch_multisite_page_classes( 'themes' ); ?> setup-themes-browser<?php if ( isset( $_COOKIE['wptouch-4-admin-menu'] ) && ( $_COOKIE['wptouch-4-admin-menu'] == 'setup-themes-browser' ) ) { echo ' active'; } ?>" data-page-slug="setup-themes-browser"><?php esc_html_e( 'Themes', 'wptouch-pro' ); ?></a></li>
```

### ⚫ XSS — `core/admin-render.php:143` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin-render.php
+++ b/core/admin-render.php
@@ -143 +143 @@
+							// FIX: esc_html( $_COOKIE['wptouch-4-admin-menu'] )   /* or esc_attr / wp_kses_post depending on context */
 							<li><a href="#" class="<?php wptouch_multisite_page_classes( 'extensions' ); ?> setup-addons-browser<?php if ( isset( $_COOKIE['wptouch-4-admin-menu'] ) && ( $_COOKIE['wptouch-4-admin-menu'] == 'setup-addons-browser' ) ) { echo ' active'; } ?>" data-page-slug="setup-addons-browser"><?php esc_html_e( 'Extensions', 'wptouch-pro' ); ?></a></li>
```

### ⚫ XSS — `core/admin-render.php:158` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin-render.php
+++ b/core/admin-render.php
@@ -158 +158 @@
+					// FIX: esc_html( $page_info )   /* or esc_attr / wp_kses_post depending on context */
 					<div class="wptouch-settings-sub-page" class="wptouch-clearfix" id="<?php echo esc_html($page_info->slug); ?>" style="<?php if ( isset( $_COOKIE['wptouch-4-admin-menu'] ) && ( $_COOKIE['wptouch-4-admin-menu'] == $page_info->slug ) ) { echo 'display: block;'; } else { echo 'display: none;'; } ?>">
```

### ⚫ OPEN_REDIRECT — `core/class-wptouch-pro.php:2981` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/class-wptouch-pro.php
+++ b/core/class-wptouch-pro.php
@@ -2981 +2981 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $url, home_url() ) )
 			header( 'Location: ' . esc_url( urldecode( $url ) . $query_string ) );
```

### ⚫ XSS — `core/menu-walkers.php:318` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/menu-walkers.php
+++ b/core/menu-walkers.php
@@ -318 +318 @@
+							// FIX: esc_html( $_GET['edit-menu-item'] )   /* or esc_attr / wp_kses_post depending on context */
 							echo esc_url( isset( $_GET['edit-menu-item'] ) && $item_id == $_GET['edit-menu-item']  ? admin_url( 'nav-menus.php' ) : esc_url( add_query_arg( 'edit-menu-item', $item_id, remove_query_arg( $removed_args, admin_url( 'nav-menus.php#menu-item-settings-' . $item_id ) ) ) ) );
```

### ⚫ XSS — `themes/bauhaus/default/header-bottom.php:9` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/themes/bauhaus/default/header-bottom.php
+++ b/themes/bauhaus/default/header-bottom.php
@@ -9 +9 @@
+					// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 					<a class="login-toggle tappable" href="<?php echo wp_login_url( esc_url_raw( $_SERVER['REQUEST_URI'] ) ); ?>">
```

### ⚫ XSS — `themes/bauhaus/default/header-bottom.php:13` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/themes/bauhaus/default/header-bottom.php
+++ b/themes/bauhaus/default/header-bottom.php
@@ -13 +13 @@
+					// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 					<a href="<?php echo wp_logout_url( esc_url_raw( $_SERVER['REQUEST_URI'] ) ); ?>" class="tappable" title="<?php _e( 'Logout', 'wptouch-pro' ); ?>">
```

### ⚫ XSS — `themes/bauhaus/default/search.php:19` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/themes/bauhaus/default/search.php
+++ b/themes/bauhaus/default/search.php
@@ -19 +19 @@
+		// FIX: esc_html( $_GET['s'] )   /* or esc_attr / wp_kses_post depending on context */
 		<h2 class="post-title heading-font"><?php echo sprintf( __( 'You searched for "%s"', 'wptouch-pro' ), esc_attr( $_GET['s'] ) ); ?>:</h2>
```

### ⚫ XSS — `themes/foundation/default/comments.php:61` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/themes/foundation/default/comments.php
+++ b/themes/foundation/default/comments.php
@@ -61 +61 @@
+				// FIX: esc_html( $user_identity )   /* or esc_attr / wp_kses_post depending on context */
 				<p><?php _e( 'Logged in as', 'wptouch-pro' ); ?> <?php echo $user_identity; ?>. <a href="<?php echo esc_url( wp_logout_url( esc_url_raw( $_SERVER['REQUEST_URI'], array( 'http', 'https' ) ) ) ); ?>" title="Log out"><?php _e( 'Log out', 'wptouch-pro' ); ?> &raquo;</a></p>
```

### ⚫ XSS — `themes/foundation/default/search.php:6` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/themes/foundation/default/search.php
+++ b/themes/foundation/default/search.php
@@ -6 +6 @@
+	// FIX: esc_html( $_GET['s'] )   /* or esc_attr / wp_kses_post depending on context */
 	<h3 class="search-heading page-heading"><?php echo sprintf( __( 'You searched for "%s"', 'wptouch-pro' ), esc_attr( $_GET['s'] ) ); ?>:</h3>
```

---

```
======================================
Round Summary

Target:          wptouch
Version:         4.3.62
Finding:         broken_access_control via authed-ajax:disable_newsletter_notice
Status:          authz_review
Candidates:      3  FalsePositives(x-verified): 33
Root Cause:      wp_ajax_disable_newsletter_notice -> wptouch_disable_free_newsletter_signup_noti
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
