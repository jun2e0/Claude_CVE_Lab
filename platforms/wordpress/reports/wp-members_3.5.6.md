# Vulnerability Scan Report — `wp-members` v3.5.6

- Generated: 2026-07-24 08:52:44Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2c20db5d420c2b9a68b9f716581df9f6cf3080dd7eeb4297a0757ae7bc59e09f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| ⚪ needs_review | 12 |
| ⚫ likely_false_positive | 16 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/walkers/class-wp-members-walker-nav-menu.php:139` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/walkers/class-wp-members-walker-nav-menu.php
+++ b/includes/walkers/class-wp-members-walker-nav-menu.php
@@ -139 +139 @@
+	                        // FIX: esc_html( $_GET['edit-menu-item'] )   /* or esc_attr / wp_kses_post depending on context */
 	                        echo ( isset( $_GET['edit-menu-item'] ) && $item_id == $_GET['edit-menu-item'] ) ? admin_url( 'nav-menus.php' ) : add_query_arg( 'edit-menu-item', $item_id, remove_query_arg( $removed_args, admin_url( 'nav-menus.php#menu-item-settings-' . $item_id ) ) );
```

### ⚪ SQLI — `includes/admin/class-wp-members-admin-users.php:355` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-wp-members-admin-users.php
+++ b/includes/admin/class-wp-members-admin-users.php
@@ -355 +355 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $users )   /* never interpolate raw */
 			$users = $wpdb->get_var( $sql );
```

### ⚪ XSS — `includes/walkers/class-wp-members-walker-nav-menu.php:102` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/walkers/class-wp-members-walker-nav-menu.php
+++ b/includes/walkers/class-wp-members-walker-nav-menu.php
@@ -102 +102 @@
+	    // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 	    <li id="menu-item-<?php echo $item_id; ?>" class="<?php echo implode(' ', $classes ); ?>">
```

### ⚪ XSS — `includes/walkers/class-wp-members-walker-nav-menu.php:145` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/walkers/class-wp-members-walker-nav-menu.php
+++ b/includes/walkers/class-wp-members-walker-nav-menu.php
@@ -145 +145 @@
+	        // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 	        <div class="menu-item-settings wp-clearfix" id="menu-item-settings-<?php echo $item_id; ?>">
```

### ⚪ XSS — `includes/walkers/class-wp-members-walker-nav-menu.php:148` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/walkers/class-wp-members-walker-nav-menu.php
+++ b/includes/walkers/class-wp-members-walker-nav-menu.php
@@ -148 +148 @@
+	                    // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 	                    <label for="edit-menu-item-url-<?php echo $item_id; ?>">
```

### ⚪ XSS — `includes/walkers/class-wp-members-walker-nav-menu.php:155` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/walkers/class-wp-members-walker-nav-menu.php
+++ b/includes/walkers/class-wp-members-walker-nav-menu.php
@@ -155 +155 @@
+	                // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 	                <label for="edit-menu-item-title-<?php echo $item_id; ?>">
```

### ⚪ XSS — `includes/walkers/class-wp-members-walker-nav-menu.php:161` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/walkers/class-wp-members-walker-nav-menu.php
+++ b/includes/walkers/class-wp-members-walker-nav-menu.php
@@ -161 +161 @@
+	                // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 	                <label for="edit-menu-item-attr-title-<?php echo $item_id; ?>">
```

### ⚪ XSS — `includes/walkers/class-wp-members-walker-nav-menu.php:167` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/walkers/class-wp-members-walker-nav-menu.php
+++ b/includes/walkers/class-wp-members-walker-nav-menu.php
@@ -167 +167 @@
+	                // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 	                <label for="edit-menu-item-target-<?php echo $item_id; ?>">
```

### ⚪ XSS — `includes/walkers/class-wp-members-walker-nav-menu.php:168` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/walkers/class-wp-members-walker-nav-menu.php
+++ b/includes/walkers/class-wp-members-walker-nav-menu.php
@@ -168 +168 @@
+	                    // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 	                    <input type="checkbox" id="edit-menu-item-target-<?php echo $item_id; ?>" value="_blank" name="menu-item-target[<?php echo $item_id; ?>]"<?php checked( $item->target, '_blank' ); ?> />
```

### ⚪ XSS — `includes/walkers/class-wp-members-walker-nav-menu.php:173` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/walkers/class-wp-members-walker-nav-menu.php
+++ b/includes/walkers/class-wp-members-walker-nav-menu.php
@@ -173 +173 @@
+	                // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 	                <label for="edit-menu-item-classes-<?php echo $item_id; ?>">
```

### ⚪ XSS — `includes/walkers/class-wp-members-walker-nav-menu.php:179` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/walkers/class-wp-members-walker-nav-menu.php
+++ b/includes/walkers/class-wp-members-walker-nav-menu.php
@@ -179 +179 @@
+	                // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 	                <label for="edit-menu-item-xfn-<?php echo $item_id; ?>">
```

### ⚪ XSS — `includes/walkers/class-wp-members-walker-nav-menu.php:185` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/walkers/class-wp-members-walker-nav-menu.php
+++ b/includes/walkers/class-wp-members-walker-nav-menu.php
@@ -185 +185 @@
+	                // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 	                <label for="edit-menu-item-description-<?php echo $item_id; ?>">
```

### ⚪ XSS — `includes/walkers/class-wp-members-walker-nav-menu.php:224` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/walkers/class-wp-members-walker-nav-menu.php
+++ b/includes/walkers/class-wp-members-walker-nav-menu.php
@@ -224 +224 @@
+	                    // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 	                    ?>#menu-item-settings-<?php echo $item_id; ?>"><?php _e('Cancel'); ?></a>
```

## Cross-verified false positives

### ⚫ XSS — `includes/admin/class-wp-members-admin-posts.php:126` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-wp-members-admin-posts.php
+++ b/includes/admin/class-wp-members-admin-posts.php
@@ -126 +126 @@
+			// FIX: esc_html( $_REQUEST['n'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<div class="updated"><p>' . esc_html( $_REQUEST['n'] ) . ' ' . esc_html( $msg ) . '</p></div>';
```

### ⚫ XSS — `includes/walkers/class-wp-members-walker-nav-menu.php:138` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/walkers/class-wp-members-walker-nav-menu.php
+++ b/includes/walkers/class-wp-members-walker-nav-menu.php
@@ -138 +138 @@
+	                    // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 	                    <a class="item-edit" id="edit-<?php echo $item_id; ?>" title="<?php esc_attr_e( 'Edit Menu Item', 'wp-members' ); ?>" href="<?php
```

### ⚫ XSS — `includes/walkers/class-wp-members-walker-nav-menu.php:150` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/walkers/class-wp-members-walker-nav-menu.php
+++ b/includes/walkers/class-wp-members-walker-nav-menu.php
@@ -150 +150 @@
+	                        // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 	                        <input type="text" id="edit-menu-item-url-<?php echo $item_id; ?>" class="widefat code edit-menu-item-url" name="menu-item-url[<?php echo $item_id; ?>]" value="<?php echo esc_attr( $item->url ); ?>" />
```

### ⚫ XSS — `includes/walkers/class-wp-members-walker-nav-menu.php:157` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/walkers/class-wp-members-walker-nav-menu.php
+++ b/includes/walkers/class-wp-members-walker-nav-menu.php
@@ -157 +157 @@
+	                    // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 	                    <input type="text" id="edit-menu-item-title-<?php echo $item_id; ?>" class="widefat edit-menu-item-title" name="menu-item-title[<?php echo $item_id; ?>]" value="<?php echo esc_attr( $item->title ); ?>" />
```

### ⚫ XSS — `includes/walkers/class-wp-members-walker-nav-menu.php:163` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/walkers/class-wp-members-walker-nav-menu.php
+++ b/includes/walkers/class-wp-members-walker-nav-menu.php
@@ -163 +163 @@
+	                    // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 	                    <input type="text" id="edit-menu-item-attr-title-<?php echo $item_id; ?>" class="widefat edit-menu-item-attr-title" name="menu-item-attr-title[<?php echo $item_id; ?>]" value="<?php echo esc_attr( $item->post_excerpt ); ?>" />
```

### ⚫ XSS — `includes/walkers/class-wp-members-walker-nav-menu.php:175` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/walkers/class-wp-members-walker-nav-menu.php
+++ b/includes/walkers/class-wp-members-walker-nav-menu.php
@@ -175 +175 @@
+	                    // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 	                    <input type="text" id="edit-menu-item-classes-<?php echo $item_id; ?>" class="widefat code edit-menu-item-classes" name="menu-item-classes[<?php echo $item_id; ?>]" value="<?php echo esc_attr( implode(' ', $item->classes ) ); ?>" />
```

### ⚫ XSS — `includes/walkers/class-wp-members-walker-nav-menu.php:181` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/walkers/class-wp-members-walker-nav-menu.php
+++ b/includes/walkers/class-wp-members-walker-nav-menu.php
@@ -181 +181 @@
+	                    // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 	                    <input type="text" id="edit-menu-item-xfn-<?php echo $item_id; ?>" class="widefat code edit-menu-item-xfn" name="menu-item-xfn[<?php echo $item_id; ?>]" value="<?php echo esc_attr( $item->xfn ); ?>" />
```

### ⚫ XSS — `includes/walkers/class-wp-members-walker-nav-menu.php:187` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/walkers/class-wp-members-walker-nav-menu.php
+++ b/includes/walkers/class-wp-members-walker-nav-menu.php
@@ -187 +187 @@
+	                    // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 	                    <textarea id="edit-menu-item-description-<?php echo $item_id; ?>" class="widefat edit-menu-item-description" rows="3" cols="20" name="menu-item-description[<?php echo $item_id; ?>]"><?php echo esc_html( $item->description ); // textarea_escaped ?></textarea>
```

### ⚫ XSS — `includes/walkers/class-wp-members-walker-nav-menu.php:213` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/walkers/class-wp-members-walker-nav-menu.php
+++ b/includes/walkers/class-wp-members-walker-nav-menu.php
@@ -213 +213 @@
+	                // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 	                <a class="item-delete submitdelete deletion" id="delete-<?php echo esc_attr( $item_id ); ?>" href="<?php
```

### ⚫ XSS — `includes/walkers/class-wp-members-walker-nav-menu.php:223` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/walkers/class-wp-members-walker-nav-menu.php
+++ b/includes/walkers/class-wp-members-walker-nav-menu.php
@@ -223 +223 @@
+	                // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 	                ); ?>"><?php _e('Remove'); ?></a> <span class="meta-sep"> | </span> <a class="item-cancel submitcancel" id="cancel-<?php echo $item_id; ?>" href="<?php echo esc_url( add_query_arg( array('edit-menu-item' => $item_id, 'cancel' => time()), remove_query_arg( $removed_args, admin_url( 'nav-menus.php' ) ) ) );
```

### ⚫ XSS — `includes/walkers/class-wp-members-walker-nav-menu.php:227` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/walkers/class-wp-members-walker-nav-menu.php
+++ b/includes/walkers/class-wp-members-walker-nav-menu.php
@@ -227 +227 @@
+	            // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 	            <input class="menu-item-data-db-id" type="hidden" name="menu-item-db-id[<?php echo esc_attr( $item_id ); ?>]" value="<?php echo $item_id; ?>" />
```

### ⚫ XSS — `includes/walkers/class-wp-members-walker-nav-menu.php:228` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/walkers/class-wp-members-walker-nav-menu.php
+++ b/includes/walkers/class-wp-members-walker-nav-menu.php
@@ -228 +228 @@
+	            // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 	            <input class="menu-item-data-object-id" type="hidden" name="menu-item-object-id[<?php echo esc_attr( $item_id ); ?>]" value="<?php echo esc_attr( $item->object_id ); ?>" />
```

### ⚫ XSS — `includes/walkers/class-wp-members-walker-nav-menu.php:229` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/walkers/class-wp-members-walker-nav-menu.php
+++ b/includes/walkers/class-wp-members-walker-nav-menu.php
@@ -229 +229 @@
+	            // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 	            <input class="menu-item-data-object" type="hidden" name="menu-item-object[<?php echo esc_attr( $item_id ); ?>]" value="<?php echo esc_attr( $item->object ); ?>" />
```

### ⚫ XSS — `includes/walkers/class-wp-members-walker-nav-menu.php:230` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/walkers/class-wp-members-walker-nav-menu.php
+++ b/includes/walkers/class-wp-members-walker-nav-menu.php
@@ -230 +230 @@
+	            // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 	            <input class="menu-item-data-parent-id" type="hidden" name="menu-item-parent-id[<?php echo esc_attr( $item_id ); ?>]" value="<?php echo esc_attr( $item->menu_item_parent ); ?>" />
```

### ⚫ XSS — `includes/walkers/class-wp-members-walker-nav-menu.php:231` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/walkers/class-wp-members-walker-nav-menu.php
+++ b/includes/walkers/class-wp-members-walker-nav-menu.php
@@ -231 +231 @@
+	            // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 	            <input class="menu-item-data-position" type="hidden" name="menu-item-position[<?php echo esc_attr( $item_id ); ?>]" value="<?php echo esc_attr( $item->menu_order ); ?>" />
```

### ⚫ XSS — `includes/walkers/class-wp-members-walker-nav-menu.php:232` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/walkers/class-wp-members-walker-nav-menu.php
+++ b/includes/walkers/class-wp-members-walker-nav-menu.php
@@ -232 +232 @@
+	            // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 	            <input class="menu-item-data-type" type="hidden" name="menu-item-type[<?php echo esc_attr( $item_id ); ?>]" value="<?php echo esc_attr( $item->type ); ?>" />
```

---

```
======================================
Round Summary

Target:          wp-members
Version:         3.5.6
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      13  FalsePositives(x-verified): 16
Root Cause:      echo ( isset( $_GET['edit-menu-item'] ) && $item_id == $_GET['edit-menu-item'] )
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
