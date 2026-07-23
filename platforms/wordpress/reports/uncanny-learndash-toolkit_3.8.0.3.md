# Vulnerability Scan Report — `uncanny-learndash-toolkit` v3.8.0.3

- Generated: 2026-07-23 08:11:08Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `63cb5ba9e3c7e9e35f87e6a3c3d9783a256635b36e0005aa9b28369b7d6c17d0`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 1 |
| ⚪ needs_review | 28 |
| ⚫ likely_false_positive | 18 |

## Findings (candidates / confirmed)

### 🟠 HEADER_INJECTION — `src/classes/frontend-login-plus.php:1658` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/src/classes/frontend-login-plus.php
+++ b/src/classes/frontend-login-plus.php
@@ -1658 +1658 @@
+							// FIX: strip CR/LF and sanitize before header( $rp_cookie )
 							setcookie( $rp_cookie, $value, time() + 3600, '/' . get_post_field( 'post_name', $login_page_id ), COOKIE_DOMAIN, is_ssl(), true );
```

### 🟠 HEADER_INJECTION — `src/classes/frontend-login-plus.php:1711` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/src/classes/frontend-login-plus.php
+++ b/src/classes/frontend-login-plus.php
@@ -1711 +1711 @@
+							// FIX: strip CR/LF and sanitize before header( $rp_cookie )
 							setcookie( $rp_cookie, $value, 0, '/', COOKIE_DOMAIN, is_ssl(), true );
```

### 🟠 XSS — `src/includes/custom-walker-nav-menu.php:143` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/src/includes/custom-walker-nav-menu.php
+++ b/src/includes/custom-walker-nav-menu.php
@@ -143 +143 @@
+							// FIX: esc_html( $_GET['edit-menu-item'] )   /* or esc_attr / wp_kses_post depending on context */
 							echo ( isset( $_GET['edit-menu-item'] ) && $item_id == $_GET['edit-menu-item'] ) ? admin_url( 'nav-menus.php' ) : add_query_arg( 'edit-menu-item', $item_id, remove_query_arg( $removed_args, admin_url( 'nav-menus.php#menu-item-settings-' . $item_id ) ) );
```

### 🟢 XSS — `src/config.php:652` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/src/config.php
+++ b/src/config.php
@@ -652 +652 @@
+// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 echo $response; //phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### ⚪ XSS — `src/classes/frontend-login-plus.php:4007` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/classes/frontend-login-plus.php
+++ b/src/classes/frontend-login-plus.php
@@ -4007 +4007 @@
+			// FIX: esc_html( $login_page )   /* or esc_attr / wp_kses_post depending on context */
 			<a href="<?php echo $login_page; ?>"
```

### ⚪ XSS — `src/includes/custom-walker-nav-menu.php:109` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/includes/custom-walker-nav-menu.php
+++ b/src/includes/custom-walker-nav-menu.php
@@ -109 +109 @@
+		// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 		<li id="menu-item-<?php echo $item_id; ?>" class="<?php echo implode(' ', $classes ); ?>">
```

### ⚪ XSS — `src/includes/custom-walker-nav-menu.php:142` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/includes/custom-walker-nav-menu.php
+++ b/src/includes/custom-walker-nav-menu.php
@@ -142 +142 @@
+						// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 						<a class="item-edit" id="edit-<?php echo $item_id; ?>" href="<?php
```

### ⚪ XSS — `src/includes/custom-walker-nav-menu.php:149` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/includes/custom-walker-nav-menu.php
+++ b/src/includes/custom-walker-nav-menu.php
@@ -149 +149 @@
+			// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 			<div class="menu-item-settings wp-clearfix" id="menu-item-settings-<?php echo $item_id; ?>">
```

### ⚪ XSS — `src/includes/custom-walker-nav-menu.php:152` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/includes/custom-walker-nav-menu.php
+++ b/src/includes/custom-walker-nav-menu.php
@@ -152 +152 @@
+						// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 						<label for="edit-menu-item-url-<?php echo $item_id; ?>">
```

### ⚪ XSS — `src/includes/custom-walker-nav-menu.php:159` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/includes/custom-walker-nav-menu.php
+++ b/src/includes/custom-walker-nav-menu.php
@@ -159 +159 @@
+					// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 					<label for="edit-menu-item-title-<?php echo $item_id; ?>">
```

### ⚪ XSS — `src/includes/custom-walker-nav-menu.php:165` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/includes/custom-walker-nav-menu.php
+++ b/src/includes/custom-walker-nav-menu.php
@@ -165 +165 @@
+					// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 					<label for="edit-menu-item-attr-title-<?php echo $item_id; ?>">
```

### ⚪ XSS — `src/includes/custom-walker-nav-menu.php:171` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/includes/custom-walker-nav-menu.php
+++ b/src/includes/custom-walker-nav-menu.php
@@ -171 +171 @@
+					// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 					<label for="edit-menu-item-target-<?php echo $item_id; ?>">
```

### ⚪ XSS — `src/includes/custom-walker-nav-menu.php:172` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/includes/custom-walker-nav-menu.php
+++ b/src/includes/custom-walker-nav-menu.php
@@ -172 +172 @@
+						// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="checkbox" id="edit-menu-item-target-<?php echo $item_id; ?>" value="_blank" name="menu-item-target[<?php echo $item_id; ?>]"<?php checked( $item->target, '_blank' ); ?> />
```

### ⚪ XSS — `src/includes/custom-walker-nav-menu.php:177` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/includes/custom-walker-nav-menu.php
+++ b/src/includes/custom-walker-nav-menu.php
@@ -177 +177 @@
+					// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 					<label for="edit-menu-item-classes-<?php echo $item_id; ?>">
```

### ⚪ XSS — `src/includes/custom-walker-nav-menu.php:183` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/includes/custom-walker-nav-menu.php
+++ b/src/includes/custom-walker-nav-menu.php
@@ -183 +183 @@
+					// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 					<label for="edit-menu-item-xfn-<?php echo $item_id; ?>">
```

### ⚪ XSS — `src/includes/custom-walker-nav-menu.php:189` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/includes/custom-walker-nav-menu.php
+++ b/src/includes/custom-walker-nav-menu.php
@@ -189 +189 @@
+					// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 					<label for="edit-menu-item-description-<?php echo $item_id; ?>">
```

### ⚪ XSS — `src/includes/custom-walker-nav-menu.php:218` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/includes/custom-walker-nav-menu.php
+++ b/src/includes/custom-walker-nav-menu.php
@@ -218 +218 @@
+					// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 					<a class="item-delete submitdelete deletion" id="delete-<?php echo $item_id; ?>" href="<?php
```

### ⚪ XSS — `src/includes/custom-walker-nav-menu.php:229` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/includes/custom-walker-nav-menu.php
+++ b/src/includes/custom-walker-nav-menu.php
@@ -229 +229 @@
+						// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 						?>#menu-item-settings-<?php echo $item_id; ?>"><?php _e('Cancel'); ?></a>
```

### ⚪ XSS — `src/includes/custom-walker-nav-menu.php:232` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/includes/custom-walker-nav-menu.php
+++ b/src/includes/custom-walker-nav-menu.php
@@ -232 +232 @@
+				// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 				<input class="menu-item-data-db-id" type="hidden" name="menu-item-db-id[<?php echo $item_id; ?>]" value="<?php echo $item_id; ?>" />
```

### ⚪ XSS — `src/templates/admin-tabs.php:11` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/templates/admin-tabs.php
+++ b/src/templates/admin-tabs.php
@@ -11 +11 @@
+	   // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 	   class="nav-tab <?php echo 'uncanny-toolkit' === $active_tab ? 'nav-tab-active' : ''; ?>">
```

### ⚪ XSS — `src/templates/admin-tabs.php:15` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/templates/admin-tabs.php
+++ b/src/templates/admin-tabs.php
@@ -15 +15 @@
+	   // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 	   class="nav-tab <?php echo 'uncanny-toolkit-kb' === $active_tab ? 'nav-tab-active' : ''; ?>">
```

### ⚪ XSS — `src/templates/admin-tabs.php:19` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/templates/admin-tabs.php
+++ b/src/templates/admin-tabs.php
@@ -19 +19 @@
+	   // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 	   class="nav-tab <?php echo 'uncanny-toolkit-plugins' === $active_tab ? 'nav-tab-active' : ''; ?>">
```

### ⚪ XSS — `src/templates/frontend-login/layout_1-login.php:172` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/templates/frontend-login/layout_1-login.php
+++ b/src/templates/frontend-login/layout_1-login.php
@@ -172 +172 @@
+					// FIX: esc_html( $login )   /* or esc_attr / wp_kses_post depending on context */
 					<?php echo $login->strings->title; ?>
```

### ⚪ XSS — `src/templates/frontend-login/layout_1-login.php:182` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/templates/frontend-login/layout_1-login.php
+++ b/src/templates/frontend-login/layout_1-login.php
@@ -182 +182 @@
+					// FIX: esc_html( $login )   /* or esc_attr / wp_kses_post depending on context */
 					<?php echo $login->strings->description; ?>
```

### ⚪ XSS — `src/templates/frontend-login/layout_1-login.php:211` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/templates/frontend-login/layout_1-login.php
+++ b/src/templates/frontend-login/layout_1-login.php
@@ -211 +211 @@
+				// FIX: esc_html( $login )   /* or esc_attr / wp_kses_post depending on context */
 				<a id="ult-form-footer-forgot-password" href="<?php echo $login->urls->forgot_password; ?>">
```

### ⚪ XSS — `src/templates/frontend-login/layout_1-login.php:212` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/templates/frontend-login/layout_1-login.php
+++ b/src/templates/frontend-login/layout_1-login.php
@@ -212 +212 @@
+					// FIX: esc_html( $login )   /* or esc_attr / wp_kses_post depending on context */
 					<?php echo $login->strings->forgot_password; ?>
```

### ⚪ XSS — `src/templates/frontend-login/layout_1-login.php:221` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/templates/frontend-login/layout_1-login.php
+++ b/src/templates/frontend-login/layout_1-login.php
@@ -221 +221 @@
+					// FIX: esc_html( $login )   /* or esc_attr / wp_kses_post depending on context */
 					<a href="<?php echo $login->urls->register; ?>"><?php echo $login->strings->register; ?></a>
```

### ⚪ XSS — `src/templates/frontend-login/modern_ui-login.php:179` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/templates/frontend-login/modern_ui-login.php
+++ b/src/templates/frontend-login/modern_ui-login.php
@@ -179 +179 @@
+					// FIX: esc_html( $login )   /* or esc_attr / wp_kses_post depending on context */
 					<?php echo $login->strings->title; ?>
```

### ⚪ XSS — `src/templates/frontend-login/modern_ui-login.php:189` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/templates/frontend-login/modern_ui-login.php
+++ b/src/templates/frontend-login/modern_ui-login.php
@@ -189 +189 @@
+					// FIX: esc_html( $login )   /* or esc_attr / wp_kses_post depending on context */
 					<?php echo $login->strings->description; ?>
```

### ⚪ XSS — `src/templates/frontend-login/modern_ui-login.php:218` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/templates/frontend-login/modern_ui-login.php
+++ b/src/templates/frontend-login/modern_ui-login.php
@@ -218 +218 @@
+				// FIX: esc_html( $login )   /* or esc_attr / wp_kses_post depending on context */
 				<a id="ult-form-footer-forgot-password" href="<?php echo $login->urls->forgot_password; ?>">
```

### ⚪ XSS — `src/templates/frontend-login/modern_ui-login.php:219` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/templates/frontend-login/modern_ui-login.php
+++ b/src/templates/frontend-login/modern_ui-login.php
@@ -219 +219 @@
+					// FIX: esc_html( $login )   /* or esc_attr / wp_kses_post depending on context */
 					<?php echo $login->strings->forgot_password; ?>
```

### ⚪ XSS — `src/templates/frontend-login/modern_ui-login.php:228` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/templates/frontend-login/modern_ui-login.php
+++ b/src/templates/frontend-login/modern_ui-login.php
@@ -228 +228 @@
+					// FIX: esc_html( $login )   /* or esc_attr / wp_kses_post depending on context */
 					<a href="<?php echo $login->urls->register; ?>"><?php echo $login->strings->register; ?></a>
```

### 🟣 BROKEN_ACCESS_CONTROL — `src/reports/settings.php:59` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ult_save_reporting_setting`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_reporting_setting() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `src/includes/custom-walker-nav-menu.php:154` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/includes/custom-walker-nav-menu.php
+++ b/src/includes/custom-walker-nav-menu.php
@@ -154 +154 @@
+							// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 							<input type="text" id="edit-menu-item-url-<?php echo $item_id; ?>" class="widefat code edit-menu-item-url" name="menu-item-url[<?php echo $item_id; ?>]" value="<?php echo esc_attr( $item->url ); ?>" />
```

### ⚫ XSS — `src/includes/custom-walker-nav-menu.php:161` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/includes/custom-walker-nav-menu.php
+++ b/src/includes/custom-walker-nav-menu.php
@@ -161 +161 @@
+						// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="text" id="edit-menu-item-title-<?php echo $item_id; ?>" class="widefat edit-menu-item-title" name="menu-item-title[<?php echo $item_id; ?>]" value="<?php echo esc_attr( $item->title ); ?>" />
```

### ⚫ XSS — `src/includes/custom-walker-nav-menu.php:167` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/includes/custom-walker-nav-menu.php
+++ b/src/includes/custom-walker-nav-menu.php
@@ -167 +167 @@
+						// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="text" id="edit-menu-item-attr-title-<?php echo $item_id; ?>" class="widefat edit-menu-item-attr-title" name="menu-item-attr-title[<?php echo $item_id; ?>]" value="<?php echo esc_attr( $item->post_excerpt ); ?>" />
```

### ⚫ XSS — `src/includes/custom-walker-nav-menu.php:179` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/includes/custom-walker-nav-menu.php
+++ b/src/includes/custom-walker-nav-menu.php
@@ -179 +179 @@
+						// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="text" id="edit-menu-item-classes-<?php echo $item_id; ?>" class="widefat code edit-menu-item-classes" name="menu-item-classes[<?php echo $item_id; ?>]" value="<?php echo esc_attr( implode(' ', $item->classes ) ); ?>" />
```

### ⚫ XSS — `src/includes/custom-walker-nav-menu.php:185` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/includes/custom-walker-nav-menu.php
+++ b/src/includes/custom-walker-nav-menu.php
@@ -185 +185 @@
+						// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="text" id="edit-menu-item-xfn-<?php echo $item_id; ?>" class="widefat code edit-menu-item-xfn" name="menu-item-xfn[<?php echo $item_id; ?>]" value="<?php echo esc_attr( $item->xfn ); ?>" />
```

### ⚫ XSS — `src/includes/custom-walker-nav-menu.php:191` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/includes/custom-walker-nav-menu.php
+++ b/src/includes/custom-walker-nav-menu.php
@@ -191 +191 @@
+						// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 						<textarea id="edit-menu-item-description-<?php echo $item_id; ?>" class="widefat edit-menu-item-description" rows="3" cols="20" name="menu-item-description[<?php echo $item_id; ?>]"><?php echo esc_html( $item->description ); // textarea_escaped ?></textarea>
```

### ⚫ XSS — `src/includes/custom-walker-nav-menu.php:228` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/includes/custom-walker-nav-menu.php
+++ b/src/includes/custom-walker-nav-menu.php
@@ -228 +228 @@
+					// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 					); ?>"><?php _e( 'Remove' ); ?></a> <span class="meta-sep hide-if-no-js"> | </span> <a class="item-cancel submitcancel hide-if-no-js" id="cancel-<?php echo $item_id; ?>" href="<?php echo esc_url( add_query_arg( array( 'edit-menu-item' => $item_id, 'cancel' => time() ), admin_url( 'nav-menus.php' ) ) );
```

### ⚫ XSS — `src/includes/custom-walker-nav-menu.php:233` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/includes/custom-walker-nav-menu.php
+++ b/src/includes/custom-walker-nav-menu.php
@@ -233 +233 @@
+				// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 				<input class="menu-item-data-object-id" type="hidden" name="menu-item-object-id[<?php echo $item_id; ?>]" value="<?php echo esc_attr( $item->object_id ); ?>" />
```

### ⚫ XSS — `src/includes/custom-walker-nav-menu.php:234` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/includes/custom-walker-nav-menu.php
+++ b/src/includes/custom-walker-nav-menu.php
@@ -234 +234 @@
+				// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 				<input class="menu-item-data-object" type="hidden" name="menu-item-object[<?php echo $item_id; ?>]" value="<?php echo esc_attr( $item->object ); ?>" />
```

### ⚫ XSS — `src/includes/custom-walker-nav-menu.php:235` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/includes/custom-walker-nav-menu.php
+++ b/src/includes/custom-walker-nav-menu.php
@@ -235 +235 @@
+				// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 				<input class="menu-item-data-parent-id" type="hidden" name="menu-item-parent-id[<?php echo $item_id; ?>]" value="<?php echo esc_attr( $item->menu_item_parent ); ?>" />
```

### ⚫ XSS — `src/includes/custom-walker-nav-menu.php:236` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/includes/custom-walker-nav-menu.php
+++ b/src/includes/custom-walker-nav-menu.php
@@ -236 +236 @@
+				// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 				<input class="menu-item-data-position" type="hidden" name="menu-item-position[<?php echo $item_id; ?>]" value="<?php echo esc_attr( $item->menu_order ); ?>" />
```

### ⚫ XSS — `src/includes/custom-walker-nav-menu.php:237` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/includes/custom-walker-nav-menu.php
+++ b/src/includes/custom-walker-nav-menu.php
@@ -237 +237 @@
+				// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 				<input class="menu-item-data-type" type="hidden" name="menu-item-type[<?php echo $item_id; ?>]" value="<?php echo esc_attr( $item->type ); ?>" />
```

### ⚫ XSS — `src/includes/two-factor/providers/wp-2fa/html/2fa-form.php:14` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/includes/two-factor/providers/wp-2fa/html/2fa-form.php
+++ b/src/includes/two-factor/providers/wp-2fa/html/2fa-form.php
@@ -14 +14 @@
+	// FIX: esc_html( $_GET['2fa_error'] )   /* or esc_attr / wp_kses_post depending on context */
 	echo '<span class="ult-notice-text">' . esc_html( urldecode( sanitize_text_field( wp_unslash( $_GET['2fa_error'] ) ) ) ) . '</span>'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended
```

### ⚫ XSS — `src/includes/two-factor/providers/wp-2fa/legacy/class-frontend-login-plus-2fa-2-3.php:576` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/includes/two-factor/providers/wp-2fa/legacy/class-frontend-login-plus-2fa-2-3.php
+++ b/src/includes/two-factor/providers/wp-2fa/legacy/class-frontend-login-plus-2fa-2-3.php
@@ -576 +576 @@
+				// FIX: esc_html( $redirect_to )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" name="redirect_to" value="<?php echo esc_attr( $redirect_to ); ?>" />
```

### ⚫ XSS — `src/includes/two-factor/providers/wp-2fa/legacy/class-frontend-login-plus-2fa-2-4.php:607` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/includes/two-factor/providers/wp-2fa/legacy/class-frontend-login-plus-2fa-2-4.php
+++ b/src/includes/two-factor/providers/wp-2fa/legacy/class-frontend-login-plus-2fa-2-4.php
@@ -607 +607 @@
+				// FIX: esc_html( $redirect_to )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" name="redirect_to" value="<?php echo esc_attr( $redirect_to ); ?>" />
```

### ⚫ XSS — `src/includes/two-factor/providers/wp-2fa/legacy/class-frontend-login-plus-2fa-2-5.php:606` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/includes/two-factor/providers/wp-2fa/legacy/class-frontend-login-plus-2fa-2-5.php
+++ b/src/includes/two-factor/providers/wp-2fa/legacy/class-frontend-login-plus-2fa-2-5.php
@@ -606 +606 @@
+				// FIX: esc_html( $redirect_to )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" name="redirect_to" value="<?php echo esc_attr( $redirect_to ); ?>" />
```

### ⚫ XSS — `src/includes/two-factor/providers/wp-2fa/legacy/class-frontend-login-plus-2fa-2.6.php:668` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/includes/two-factor/providers/wp-2fa/legacy/class-frontend-login-plus-2fa-2.6.php
+++ b/src/includes/two-factor/providers/wp-2fa/legacy/class-frontend-login-plus-2fa-2.6.php
@@ -668 +668 @@
+				// FIX: esc_html( $redirect_to )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" name="redirect_to" value="<?php echo esc_attr( $redirect_to ); ?>" />
```

### ⚫ XSS — `src/includes/two-factor/providers/wp-2fa/legacy/class-frontend-login-plus-2fa-legacy.php:573` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/includes/two-factor/providers/wp-2fa/legacy/class-frontend-login-plus-2fa-legacy.php
+++ b/src/includes/two-factor/providers/wp-2fa/legacy/class-frontend-login-plus-2fa-legacy.php
@@ -573 +573 @@
+					// FIX: esc_html( $redirect_to )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="hidden" name="redirect_to" value="<?php echo esc_attr( $redirect_to ); ?>" />
```

---

```
======================================
Round Summary

Target:          uncanny-learndash-toolkit
Version:         3.8.0.3
Finding:         header_injection via setcookie
Status:          likely_true_positive
Candidates:      33  FalsePositives(x-verified): 18
Root Cause:      setcookie( $rp_cookie, $value, time() + 3600, '/' . get_post_field( 'post_name',
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
