# Vulnerability Scan Report — `nav-menu-roles` v2.1.3

- Generated: 2026-07-24 11:08:05Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5c47a38b63c880f84a77bc2a04f9c57927685d4726ba3d337b566b2d136d9eae`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| ⚪ needs_review | 28 |
| ⚫ likely_false_positive | 23 |

## Findings (candidates / confirmed)

### 🟠 XSS — `inc/class-walker-nav-menu-edit-roles-4.5.php:155` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/class-walker-nav-menu-edit-roles-4.5.php
+++ b/inc/class-walker-nav-menu-edit-roles-4.5.php
@@ -155 +155 @@
+																	// FIX: esc_html( $_GET['edit-menu-item'] )   /* or esc_attr / wp_kses_post depending on context */
 																	echo ( isset( $_GET['edit-menu-item'] ) && $item_id == $_GET['edit-menu-item'] ) ? admin_url( 'nav-menus.php' ) : add_query_arg( 'edit-menu-item', $item_id, remove_query_arg( $removed_args, admin_url( 'nav-menus.php#menu-item-settings-' . $item_id ) ) );
```

### 🟠 XSS — `inc/class-walker-nav-menu-edit-roles.php:159` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/class-walker-nav-menu-edit-roles.php
+++ b/inc/class-walker-nav-menu-edit-roles.php
@@ -159 +159 @@
+							// FIX: esc_html( $_GET['edit-menu-item'] )   /* or esc_attr / wp_kses_post depending on context */
 							echo ( isset( $_GET['edit-menu-item'] ) && $item_id == $_GET['edit-menu-item'] ) ? admin_url( 'nav-menus.php' ) : add_query_arg( 'edit-menu-item', $item_id, remove_query_arg( $removed_args, admin_url( 'nav-menus.php#menu-item-settings-' . $item_id ) ) );
```

### ⚪ XSS — `inc/class-walker-nav-menu-edit-roles-4.5.php:116` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/class-walker-nav-menu-edit-roles-4.5.php
+++ b/inc/class-walker-nav-menu-edit-roles-4.5.php
@@ -116 +116 @@
+		// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 		<li id="menu-item-<?php echo $item_id; ?>" class="<?php echo implode( ' ', $classes ); ?>">
```

### ⚪ XSS — `inc/class-walker-nav-menu-edit-roles-4.5.php:153` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/class-walker-nav-menu-edit-roles-4.5.php
+++ b/inc/class-walker-nav-menu-edit-roles-4.5.php
@@ -153 +153 @@
+						// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 						<a class="item-edit" id="edit-<?php echo $item_id; ?>" href="
```

### ⚪ XSS — `inc/class-walker-nav-menu-edit-roles-4.5.php:162` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/class-walker-nav-menu-edit-roles-4.5.php
+++ b/inc/class-walker-nav-menu-edit-roles-4.5.php
@@ -162 +162 @@
+			// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 			<div class="menu-item-settings wp-clearfix" id="menu-item-settings-<?php echo $item_id; ?>">
```

### ⚪ XSS — `inc/class-walker-nav-menu-edit-roles-4.5.php:165` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/class-walker-nav-menu-edit-roles-4.5.php
+++ b/inc/class-walker-nav-menu-edit-roles-4.5.php
@@ -165 +165 @@
+						// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 						<label for="edit-menu-item-url-<?php echo $item_id; ?>">
```

### ⚪ XSS — `inc/class-walker-nav-menu-edit-roles-4.5.php:172` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/class-walker-nav-menu-edit-roles-4.5.php
+++ b/inc/class-walker-nav-menu-edit-roles-4.5.php
@@ -172 +172 @@
+					// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 					<label for="edit-menu-item-title-<?php echo $item_id; ?>">
```

### ⚪ XSS — `inc/class-walker-nav-menu-edit-roles-4.5.php:178` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/class-walker-nav-menu-edit-roles-4.5.php
+++ b/inc/class-walker-nav-menu-edit-roles-4.5.php
@@ -178 +178 @@
+					// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 					<label for="edit-menu-item-attr-title-<?php echo $item_id; ?>">
```

### ⚪ XSS — `inc/class-walker-nav-menu-edit-roles-4.5.php:184` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/class-walker-nav-menu-edit-roles-4.5.php
+++ b/inc/class-walker-nav-menu-edit-roles-4.5.php
@@ -184 +184 @@
+					// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 					<label for="edit-menu-item-target-<?php echo $item_id; ?>">
```

### ⚪ XSS — `inc/class-walker-nav-menu-edit-roles-4.5.php:185` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/class-walker-nav-menu-edit-roles-4.5.php
+++ b/inc/class-walker-nav-menu-edit-roles-4.5.php
@@ -185 +185 @@
+						// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="checkbox" id="edit-menu-item-target-<?php echo $item_id; ?>" value="_blank" name="menu-item-target[<?php echo $item_id; ?>]"<?php checked( $item->target, '_blank' ); ?> />
```

### ⚪ XSS — `inc/class-walker-nav-menu-edit-roles-4.5.php:190` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/class-walker-nav-menu-edit-roles-4.5.php
+++ b/inc/class-walker-nav-menu-edit-roles-4.5.php
@@ -190 +190 @@
+					// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 					<label for="edit-menu-item-classes-<?php echo $item_id; ?>">
```

### ⚪ XSS — `inc/class-walker-nav-menu-edit-roles-4.5.php:196` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/class-walker-nav-menu-edit-roles-4.5.php
+++ b/inc/class-walker-nav-menu-edit-roles-4.5.php
@@ -196 +196 @@
+					// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 					<label for="edit-menu-item-xfn-<?php echo $item_id; ?>">
```

### ⚪ XSS — `inc/class-walker-nav-menu-edit-roles-4.5.php:202` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/class-walker-nav-menu-edit-roles-4.5.php
+++ b/inc/class-walker-nav-menu-edit-roles-4.5.php
@@ -202 +202 @@
+					// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 					<label for="edit-menu-item-description-<?php echo $item_id; ?>">
```

### ⚪ XSS — `inc/class-walker-nav-menu-edit-roles-4.5.php:232` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/class-walker-nav-menu-edit-roles-4.5.php
+++ b/inc/class-walker-nav-menu-edit-roles-4.5.php
@@ -232 +232 @@
+					// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 					<a class="item-delete submitdelete deletion" id="delete-<?php echo $item_id; ?>" href="
```

### ⚪ XSS — `inc/class-walker-nav-menu-edit-roles-4.5.php:245` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/class-walker-nav-menu-edit-roles-4.5.php
+++ b/inc/class-walker-nav-menu-edit-roles-4.5.php
@@ -245 +245 @@
+					// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 					"><?php _e( 'Remove', 'nav-menu-roles' ); ?></a> <span class="meta-sep hide-if-no-js"> | </span> <a class="item-cancel submitcancel hide-if-no-js" id="cancel-<?php echo $item_id; ?>" href="
```

### ⚪ XSS — `inc/class-walker-nav-menu-edit-roles-4.5.php:255` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/class-walker-nav-menu-edit-roles-4.5.php
+++ b/inc/class-walker-nav-menu-edit-roles-4.5.php
@@ -255 +255 @@
+				// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 				<input class="menu-item-data-db-id" type="hidden" name="menu-item-db-id[<?php echo $item_id; ?>]" value="<?php echo $item_id; ?>" />
```

### ⚪ XSS — `inc/class-walker-nav-menu-edit-roles.php:125` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/class-walker-nav-menu-edit-roles.php
+++ b/inc/class-walker-nav-menu-edit-roles.php
@@ -125 +125 @@
+		// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 		<li id="menu-item-<?php echo $item_id; ?>" class="<?php echo implode( ' ', $classes ); ?>">
```

### ⚪ XSS — `inc/class-walker-nav-menu-edit-roles.php:165` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/class-walker-nav-menu-edit-roles.php
+++ b/inc/class-walker-nav-menu-edit-roles.php
@@ -165 +165 @@
+			// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 			<div class="menu-item-settings" id="menu-item-settings-<?php echo $item_id; ?>">
```

### ⚪ XSS — `inc/class-walker-nav-menu-edit-roles.php:168` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/class-walker-nav-menu-edit-roles.php
+++ b/inc/class-walker-nav-menu-edit-roles.php
@@ -168 +168 @@
+						// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 						<label for="edit-menu-item-url-<?php echo $item_id; ?>">
```

### ⚪ XSS — `inc/class-walker-nav-menu-edit-roles.php:175` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/class-walker-nav-menu-edit-roles.php
+++ b/inc/class-walker-nav-menu-edit-roles.php
@@ -175 +175 @@
+					// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 					<label for="edit-menu-item-title-<?php echo $item_id; ?>">
```

### ⚪ XSS — `inc/class-walker-nav-menu-edit-roles.php:181` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/class-walker-nav-menu-edit-roles.php
+++ b/inc/class-walker-nav-menu-edit-roles.php
@@ -181 +181 @@
+					// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 					<label for="edit-menu-item-attr-title-<?php echo $item_id; ?>">
```

### ⚪ XSS — `inc/class-walker-nav-menu-edit-roles.php:187` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/class-walker-nav-menu-edit-roles.php
+++ b/inc/class-walker-nav-menu-edit-roles.php
@@ -187 +187 @@
+					// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 					<label for="edit-menu-item-target-<?php echo $item_id; ?>">
```

### ⚪ XSS — `inc/class-walker-nav-menu-edit-roles.php:188` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/class-walker-nav-menu-edit-roles.php
+++ b/inc/class-walker-nav-menu-edit-roles.php
@@ -188 +188 @@
+						// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="checkbox" id="edit-menu-item-target-<?php echo $item_id; ?>" value="_blank" name="menu-item-target[<?php echo $item_id; ?>]"<?php checked( $item->target, '_blank' ); ?> />
```

### ⚪ XSS — `inc/class-walker-nav-menu-edit-roles.php:193` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/class-walker-nav-menu-edit-roles.php
+++ b/inc/class-walker-nav-menu-edit-roles.php
@@ -193 +193 @@
+					// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 					<label for="edit-menu-item-classes-<?php echo $item_id; ?>">
```

### ⚪ XSS — `inc/class-walker-nav-menu-edit-roles.php:199` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/class-walker-nav-menu-edit-roles.php
+++ b/inc/class-walker-nav-menu-edit-roles.php
@@ -199 +199 @@
+					// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 					<label for="edit-menu-item-xfn-<?php echo $item_id; ?>">
```

### ⚪ XSS — `inc/class-walker-nav-menu-edit-roles.php:205` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/class-walker-nav-menu-edit-roles.php
+++ b/inc/class-walker-nav-menu-edit-roles.php
@@ -205 +205 @@
+					// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 					<label for="edit-menu-item-description-<?php echo $item_id; ?>">
```

### ⚪ XSS — `inc/class-walker-nav-menu-edit-roles.php:238` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/class-walker-nav-menu-edit-roles.php
+++ b/inc/class-walker-nav-menu-edit-roles.php
@@ -238 +238 @@
+					// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 					<a class="item-delete submitdelete deletion" id="delete-<?php echo $item_id; ?>"
```

### ⚪ XSS — `inc/class-walker-nav-menu-edit-roles.php:251` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/class-walker-nav-menu-edit-roles.php
+++ b/inc/class-walker-nav-menu-edit-roles.php
@@ -251 +251 @@
+					// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 					<a class="item-cancel submitcancel hide-if-no-js" id="cancel-<?php echo $item_id; ?>"
```

### ⚪ XSS — `inc/class-walker-nav-menu-edit-roles.php:261` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/class-walker-nav-menu-edit-roles.php
+++ b/inc/class-walker-nav-menu-edit-roles.php
@@ -261 +261 @@
+							// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 							); ?>#menu-item-settings-<?php echo $item_id; ?>"><?php _e( 'Cancel', 'nav-menu-roles' ); ?></a>
```

### ⚪ XSS — `inc/class-walker-nav-menu-edit-roles.php:264` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/class-walker-nav-menu-edit-roles.php
+++ b/inc/class-walker-nav-menu-edit-roles.php
@@ -264 +264 @@
+				// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 				<input class="menu-item-data-db-id" type="hidden" name="menu-item-db-id[<?php echo $item_id; ?>]" value="<?php echo $item_id; ?>" />
```

## Cross-verified false positives

### ⚫ XSS — `inc/class-walker-nav-menu-edit-roles-4.5.php:167` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-walker-nav-menu-edit-roles-4.5.php
+++ b/inc/class-walker-nav-menu-edit-roles-4.5.php
@@ -167 +167 @@
+							// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 							<input type="text" id="edit-menu-item-url-<?php echo $item_id; ?>" class="widefat code edit-menu-item-url" name="menu-item-url[<?php echo $item_id; ?>]" value="<?php echo esc_attr( $item->url ); ?>" />
```

### ⚫ XSS — `inc/class-walker-nav-menu-edit-roles-4.5.php:174` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-walker-nav-menu-edit-roles-4.5.php
+++ b/inc/class-walker-nav-menu-edit-roles-4.5.php
@@ -174 +174 @@
+						// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="text" id="edit-menu-item-title-<?php echo $item_id; ?>" class="widefat edit-menu-item-title" name="menu-item-title[<?php echo $item_id; ?>]" value="<?php echo esc_attr( $item->title ); ?>" />
```

### ⚫ XSS — `inc/class-walker-nav-menu-edit-roles-4.5.php:180` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-walker-nav-menu-edit-roles-4.5.php
+++ b/inc/class-walker-nav-menu-edit-roles-4.5.php
@@ -180 +180 @@
+						// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="text" id="edit-menu-item-attr-title-<?php echo $item_id; ?>" class="widefat edit-menu-item-attr-title" name="menu-item-attr-title[<?php echo $item_id; ?>]" value="<?php echo esc_attr( $item->post_excerpt ); ?>" />
```

### ⚫ XSS — `inc/class-walker-nav-menu-edit-roles-4.5.php:192` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-walker-nav-menu-edit-roles-4.5.php
+++ b/inc/class-walker-nav-menu-edit-roles-4.5.php
@@ -192 +192 @@
+						// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="text" id="edit-menu-item-classes-<?php echo $item_id; ?>" class="widefat code edit-menu-item-classes" name="menu-item-classes[<?php echo $item_id; ?>]" value="<?php echo esc_attr( implode( ' ', $item->classes ) ); ?>" />
```

### ⚫ XSS — `inc/class-walker-nav-menu-edit-roles-4.5.php:198` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-walker-nav-menu-edit-roles-4.5.php
+++ b/inc/class-walker-nav-menu-edit-roles-4.5.php
@@ -198 +198 @@
+						// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="text" id="edit-menu-item-xfn-<?php echo $item_id; ?>" class="widefat code edit-menu-item-xfn" name="menu-item-xfn[<?php echo $item_id; ?>]" value="<?php echo esc_attr( $item->xfn ); ?>" />
```

### ⚫ XSS — `inc/class-walker-nav-menu-edit-roles-4.5.php:204` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-walker-nav-menu-edit-roles-4.5.php
+++ b/inc/class-walker-nav-menu-edit-roles-4.5.php
@@ -204 +204 @@
+						// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 						<textarea id="edit-menu-item-description-<?php echo $item_id; ?>" class="widefat edit-menu-item-description" rows="3" cols="20" name="menu-item-description[<?php echo $item_id; ?>]"><?php echo esc_html( $item->description ); // textarea_escaped ?></textarea>
```

### ⚫ XSS — `inc/class-walker-nav-menu-edit-roles-4.5.php:256` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-walker-nav-menu-edit-roles-4.5.php
+++ b/inc/class-walker-nav-menu-edit-roles-4.5.php
@@ -256 +256 @@
+				// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 				<input class="menu-item-data-object-id" type="hidden" name="menu-item-object-id[<?php echo $item_id; ?>]" value="<?php echo esc_attr( $item->object_id ); ?>" />
```

### ⚫ XSS — `inc/class-walker-nav-menu-edit-roles-4.5.php:257` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-walker-nav-menu-edit-roles-4.5.php
+++ b/inc/class-walker-nav-menu-edit-roles-4.5.php
@@ -257 +257 @@
+				// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 				<input class="menu-item-data-object" type="hidden" name="menu-item-object[<?php echo $item_id; ?>]" value="<?php echo esc_attr( $item->object ); ?>" />
```

### ⚫ XSS — `inc/class-walker-nav-menu-edit-roles-4.5.php:258` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-walker-nav-menu-edit-roles-4.5.php
+++ b/inc/class-walker-nav-menu-edit-roles-4.5.php
@@ -258 +258 @@
+				// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 				<input class="menu-item-data-parent-id" type="hidden" name="menu-item-parent-id[<?php echo $item_id; ?>]" value="<?php echo esc_attr( $item->menu_item_parent ); ?>" />
```

### ⚫ XSS — `inc/class-walker-nav-menu-edit-roles-4.5.php:259` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-walker-nav-menu-edit-roles-4.5.php
+++ b/inc/class-walker-nav-menu-edit-roles-4.5.php
@@ -259 +259 @@
+				// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 				<input class="menu-item-data-position" type="hidden" name="menu-item-position[<?php echo $item_id; ?>]" value="<?php echo esc_attr( $item->menu_order ); ?>" />
```

### ⚫ XSS — `inc/class-walker-nav-menu-edit-roles-4.5.php:260` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-walker-nav-menu-edit-roles-4.5.php
+++ b/inc/class-walker-nav-menu-edit-roles-4.5.php
@@ -260 +260 @@
+				// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 				<input class="menu-item-data-type" type="hidden" name="menu-item-type[<?php echo $item_id; ?>]" value="<?php echo esc_attr( $item->type ); ?>" />
```

### ⚫ XSS — `inc/class-walker-nav-menu-edit-roles.php:158` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-walker-nav-menu-edit-roles.php
+++ b/inc/class-walker-nav-menu-edit-roles.php
@@ -158 +158 @@
+						// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 						<a class="item-edit" id="edit-<?php echo $item_id; ?>" title="<?php esc_attr_e( 'Edit Menu Item', 'nav-menu-roles' ); ?>" href="<?php
```

### ⚫ XSS — `inc/class-walker-nav-menu-edit-roles.php:170` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-walker-nav-menu-edit-roles.php
+++ b/inc/class-walker-nav-menu-edit-roles.php
@@ -170 +170 @@
+							// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 							<input type="text" id="edit-menu-item-url-<?php echo $item_id; ?>" class="widefat code edit-menu-item-url" name="menu-item-url[<?php echo $item_id; ?>]" value="<?php echo esc_attr( $item->url ); ?>" />
```

### ⚫ XSS — `inc/class-walker-nav-menu-edit-roles.php:177` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-walker-nav-menu-edit-roles.php
+++ b/inc/class-walker-nav-menu-edit-roles.php
@@ -177 +177 @@
+						// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="text" id="edit-menu-item-title-<?php echo $item_id; ?>" class="widefat edit-menu-item-title" name="menu-item-title[<?php echo $item_id; ?>]" value="<?php echo esc_attr( $item->title ); ?>" />
```

### ⚫ XSS — `inc/class-walker-nav-menu-edit-roles.php:183` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-walker-nav-menu-edit-roles.php
+++ b/inc/class-walker-nav-menu-edit-roles.php
@@ -183 +183 @@
+						// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="text" id="edit-menu-item-attr-title-<?php echo $item_id; ?>" class="widefat edit-menu-item-attr-title" name="menu-item-attr-title[<?php echo $item_id; ?>]" value="<?php echo esc_attr( $item->post_excerpt ); ?>" />
```

### ⚫ XSS — `inc/class-walker-nav-menu-edit-roles.php:195` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-walker-nav-menu-edit-roles.php
+++ b/inc/class-walker-nav-menu-edit-roles.php
@@ -195 +195 @@
+						// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="text" id="edit-menu-item-classes-<?php echo $item_id; ?>" class="widefat code edit-menu-item-classes" name="menu-item-classes[<?php echo $item_id; ?>]" value="<?php echo esc_attr( implode( ' ', $item->classes ) ); ?>" />
```

### ⚫ XSS — `inc/class-walker-nav-menu-edit-roles.php:201` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-walker-nav-menu-edit-roles.php
+++ b/inc/class-walker-nav-menu-edit-roles.php
@@ -201 +201 @@
+						// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="text" id="edit-menu-item-xfn-<?php echo $item_id; ?>" class="widefat code edit-menu-item-xfn" name="menu-item-xfn[<?php echo $item_id; ?>]" value="<?php echo esc_attr( $item->xfn ); ?>" />
```

### ⚫ XSS — `inc/class-walker-nav-menu-edit-roles.php:207` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-walker-nav-menu-edit-roles.php
+++ b/inc/class-walker-nav-menu-edit-roles.php
@@ -207 +207 @@
+						// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 						<textarea id="edit-menu-item-description-<?php echo $item_id; ?>" class="widefat edit-menu-item-description" rows="3" cols="20" name="menu-item-description[<?php echo $item_id; ?>]"><?php echo esc_html( $item->description ); // textarea_escaped ?></textarea>
```

### ⚫ XSS — `inc/class-walker-nav-menu-edit-roles.php:265` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-walker-nav-menu-edit-roles.php
+++ b/inc/class-walker-nav-menu-edit-roles.php
@@ -265 +265 @@
+				// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 				<input class="menu-item-data-object-id" type="hidden" name="menu-item-object-id[<?php echo $item_id; ?>]" value="<?php echo esc_attr( $item->object_id ); ?>" />
```

### ⚫ XSS — `inc/class-walker-nav-menu-edit-roles.php:266` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-walker-nav-menu-edit-roles.php
+++ b/inc/class-walker-nav-menu-edit-roles.php
@@ -266 +266 @@
+				// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 				<input class="menu-item-data-object" type="hidden" name="menu-item-object[<?php echo $item_id; ?>]" value="<?php echo esc_attr( $item->object ); ?>" />
```

### ⚫ XSS — `inc/class-walker-nav-menu-edit-roles.php:267` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-walker-nav-menu-edit-roles.php
+++ b/inc/class-walker-nav-menu-edit-roles.php
@@ -267 +267 @@
+				// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 				<input class="menu-item-data-parent-id" type="hidden" name="menu-item-parent-id[<?php echo $item_id; ?>]" value="<?php echo esc_attr( $item->menu_item_parent ); ?>" />
```

### ⚫ XSS — `inc/class-walker-nav-menu-edit-roles.php:268` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-walker-nav-menu-edit-roles.php
+++ b/inc/class-walker-nav-menu-edit-roles.php
@@ -268 +268 @@
+				// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 				<input class="menu-item-data-position" type="hidden" name="menu-item-position[<?php echo $item_id; ?>]" value="<?php echo esc_attr( $item->menu_order ); ?>" />
```

### ⚫ XSS — `inc/class-walker-nav-menu-edit-roles.php:269` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-walker-nav-menu-edit-roles.php
+++ b/inc/class-walker-nav-menu-edit-roles.php
@@ -269 +269 @@
+				// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 				<input class="menu-item-data-type" type="hidden" name="menu-item-type[<?php echo $item_id; ?>]" value="<?php echo esc_attr( $item->type ); ?>" />
```

---

```
======================================
Round Summary

Target:          nav-menu-roles
Version:         2.1.3
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      30  FalsePositives(x-verified): 23
Root Cause:      echo ( isset( $_GET['edit-menu-item'] ) && $item_id == $_GET['edit-menu-item'] )
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
