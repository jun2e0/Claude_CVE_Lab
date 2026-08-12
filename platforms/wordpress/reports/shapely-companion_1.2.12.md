# Vulnerability Scan Report — `shapely-companion` v1.2.12

- Generated: 2026-08-12 04:09:37Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `af43b887795605f788fdf70594feb713dc6f78a0309271fd0136682f322c7a7d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 25 |

## Cross-verified false positives

### ⚫ XSS — `inc/class-shapely-walker-nav-menu-edit.php:93` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-shapely-walker-nav-menu-edit.php
+++ b/inc/class-shapely-walker-nav-menu-edit.php
@@ -93 +93 @@
+	// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 	<li id="menu-item-<?php echo esc_attr( $item_id ); ?>" class="<?php echo esc_attr( implode( ' ', $classes ) ); ?>">
```

### ⚫ XSS — `inc/class-shapely-walker-nav-menu-edit.php:108` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-shapely-walker-nav-menu-edit.php
+++ b/inc/class-shapely-walker-nav-menu-edit.php
@@ -108 +108 @@
+						// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 						<a class="item-edit" id="edit-<?php echo esc_attr( $item_id ); ?>" href="<?php echo esc_url( ( isset( $_GET['edit-menu-item'] ) && $item_id == $_GET['edit-menu-item'] ) ? admin_url( 'nav-menus.php' ) : add_query_arg( 'edit-menu-item', $item_id, remove_query_arg( $removed_args, admin_url( 'nav-menus.php#menu-item-settings-' . $item_id ) ) ) ); ?>" aria-label="<?php esc_attr_e( 'Edit menu item', 'shapely-companion' ); ?>"><span class="screen-reader-text"><?php esc_html_e( 'Edit', 'shapely-companion' ); ?></span></a>
```

### ⚫ XSS — `inc/class-shapely-walker-nav-menu-edit.php:113` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-shapely-walker-nav-menu-edit.php
+++ b/inc/class-shapely-walker-nav-menu-edit.php
@@ -113 +113 @@
+		// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 		<div class="menu-item-settings wp-clearfix" id="menu-item-settings-<?php echo esc_attr( $item_id ); ?>">
```

### ⚫ XSS — `inc/class-shapely-walker-nav-menu-edit.php:116` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-shapely-walker-nav-menu-edit.php
+++ b/inc/class-shapely-walker-nav-menu-edit.php
@@ -116 +116 @@
+					// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 					<label for="edit-menu-item-url-<?php echo esc_attr( $item_id ); ?>">
```

### ⚫ XSS — `inc/class-shapely-walker-nav-menu-edit.php:118` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-shapely-walker-nav-menu-edit.php
+++ b/inc/class-shapely-walker-nav-menu-edit.php
@@ -118 +118 @@
+						// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="text" id="edit-menu-item-url-<?php echo esc_attr( $item_id ); ?>" class="widefat code edit-menu-item-url" name="menu-item-url[<?php echo esc_attr( $item_id ); ?>]" value="<?php echo esc_attr( $item->url ); ?>"/>
```

### ⚫ XSS — `inc/class-shapely-walker-nav-menu-edit.php:123` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-shapely-walker-nav-menu-edit.php
+++ b/inc/class-shapely-walker-nav-menu-edit.php
@@ -123 +123 @@
+				// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 				<label for="edit-menu-item-title-<?php echo esc_attr( $item_id ); ?>">
```

### ⚫ XSS — `inc/class-shapely-walker-nav-menu-edit.php:125` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-shapely-walker-nav-menu-edit.php
+++ b/inc/class-shapely-walker-nav-menu-edit.php
@@ -125 +125 @@
+					// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="text" id="edit-menu-item-title-<?php echo esc_attr( $item_id ); ?>" class="widefat edit-menu-item-title" name="menu-item-title[<?php echo esc_attr( $item_id ); ?>]" value="<?php echo esc_attr( $item->title ); ?>"/>
```

### ⚫ XSS — `inc/class-shapely-walker-nav-menu-edit.php:129` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-shapely-walker-nav-menu-edit.php
+++ b/inc/class-shapely-walker-nav-menu-edit.php
@@ -129 +129 @@
+				// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 				<label for="edit-menu-item-attr-title-<?php echo esc_attr( $item_id ); ?>">
```

### ⚫ XSS — `inc/class-shapely-walker-nav-menu-edit.php:131` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-shapely-walker-nav-menu-edit.php
+++ b/inc/class-shapely-walker-nav-menu-edit.php
@@ -131 +131 @@
+					// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="text" id="edit-menu-item-attr-title-<?php echo esc_attr( $item_id ); ?>" class="widefat edit-menu-item-attr-title" name="menu-item-attr-title[<?php echo esc_attr( $item_id ); ?>]" value="<?php echo esc_attr( $item->post_excerpt ); ?>"/>
```

### ⚫ XSS — `inc/class-shapely-walker-nav-menu-edit.php:135` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-shapely-walker-nav-menu-edit.php
+++ b/inc/class-shapely-walker-nav-menu-edit.php
@@ -135 +135 @@
+				// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 				<label for="edit-menu-item-target-<?php echo esc_attr( $item_id ); ?>">
```

### ⚫ XSS — `inc/class-shapely-walker-nav-menu-edit.php:136` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-shapely-walker-nav-menu-edit.php
+++ b/inc/class-shapely-walker-nav-menu-edit.php
@@ -136 +136 @@
+					// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="checkbox" id="edit-menu-item-target-<?php echo esc_attr( $item_id ); ?>" value="_blank" name="menu-item-target[<?php echo esc_attr( $item_id ); ?>]"<?php checked( $item->target, '_blank' ); ?> />
```

### ⚫ XSS — `inc/class-shapely-walker-nav-menu-edit.php:141` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-shapely-walker-nav-menu-edit.php
+++ b/inc/class-shapely-walker-nav-menu-edit.php
@@ -141 +141 @@
+				// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 				<label for="edit-menu-item-classes-<?php echo esc_attr( $item_id ); ?>">
```

### ⚫ XSS — `inc/class-shapely-walker-nav-menu-edit.php:143` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-shapely-walker-nav-menu-edit.php
+++ b/inc/class-shapely-walker-nav-menu-edit.php
@@ -143 +143 @@
+					// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="text" id="edit-menu-item-classes-<?php echo esc_attr( $item_id ); ?>" class="widefat code edit-menu-item-classes" name="menu-item-classes[<?php echo esc_attr( $item_id ); ?>]" value="<?php echo esc_attr( implode( ' ', $item->classes ) ); ?>"/>
```

### ⚫ XSS — `inc/class-shapely-walker-nav-menu-edit.php:147` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-shapely-walker-nav-menu-edit.php
+++ b/inc/class-shapely-walker-nav-menu-edit.php
@@ -147 +147 @@
+				// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 				<label for="edit-menu-item-xfn-<?php echo esc_attr( $item_id ); ?>">
```

### ⚫ XSS — `inc/class-shapely-walker-nav-menu-edit.php:149` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-shapely-walker-nav-menu-edit.php
+++ b/inc/class-shapely-walker-nav-menu-edit.php
@@ -149 +149 @@
+					// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="text" id="edit-menu-item-xfn-<?php echo esc_attr( $item_id ); ?>" class="widefat code edit-menu-item-xfn" name="menu-item-xfn[<?php echo esc_attr( $item_id ); ?>]" value="<?php echo esc_attr( $item->xfn ); ?>"/>
```

### ⚫ XSS — `inc/class-shapely-walker-nav-menu-edit.php:153` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-shapely-walker-nav-menu-edit.php
+++ b/inc/class-shapely-walker-nav-menu-edit.php
@@ -153 +153 @@
+				// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 				<label for="edit-menu-item-description-<?php echo esc_attr( $item_id ); ?>">
```

### ⚫ XSS — `inc/class-shapely-walker-nav-menu-edit.php:155` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-shapely-walker-nav-menu-edit.php
+++ b/inc/class-shapely-walker-nav-menu-edit.php
@@ -155 +155 @@
+					// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 					<textarea id="edit-menu-item-description-<?php echo esc_attr( $item_id ); ?>" class="widefat edit-menu-item-description" rows="3" cols="20" name="menu-item-description[<?php echo esc_attr( $item_id ); ?>]"><?php echo esc_html( $item->description ); ?></textarea>
```

### ⚫ XSS — `inc/class-shapely-walker-nav-menu-edit.php:175` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-shapely-walker-nav-menu-edit.php
+++ b/inc/class-shapely-walker-nav-menu-edit.php
@@ -175 +175 @@
+				// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 				<a class="item-delete submitdelete deletion" id="delete-<?php echo esc_attr( $item_id ); ?>" href="
```

### ⚫ XSS — `inc/class-shapely-walker-nav-menu-edit.php:186` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-shapely-walker-nav-menu-edit.php
+++ b/inc/class-shapely-walker-nav-menu-edit.php
@@ -186 +186 @@
+				// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 				<a class="item-cancel submitcancel hide-if-no-js" id="cancel-<?php echo esc_attr( $item_id ); ?>" href="
```

### ⚫ XSS — `inc/class-shapely-walker-nav-menu-edit.php:196` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-shapely-walker-nav-menu-edit.php
+++ b/inc/class-shapely-walker-nav-menu-edit.php
@@ -196 +196 @@
+			// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 			<input class="menu-item-data-db-id" type="hidden" name="menu-item-db-id[<?php echo esc_attr( $item_id ); ?>]" value="<?php echo esc_attr( $item_id ); ?>"/>
```

### ⚫ XSS — `inc/class-shapely-walker-nav-menu-edit.php:197` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-shapely-walker-nav-menu-edit.php
+++ b/inc/class-shapely-walker-nav-menu-edit.php
@@ -197 +197 @@
+			// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 			<input class="menu-item-data-object-id" type="hidden" name="menu-item-object-id[<?php echo esc_attr( $item_id ); ?>]" value="<?php echo esc_attr( $item->object_id ); ?>"/>
```

### ⚫ XSS — `inc/class-shapely-walker-nav-menu-edit.php:198` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-shapely-walker-nav-menu-edit.php
+++ b/inc/class-shapely-walker-nav-menu-edit.php
@@ -198 +198 @@
+			// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 			<input class="menu-item-data-object" type="hidden" name="menu-item-object[<?php echo esc_attr( $item_id ); ?>]" value="<?php echo esc_attr( $item->object ); ?>"/>
```

### ⚫ XSS — `inc/class-shapely-walker-nav-menu-edit.php:199` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-shapely-walker-nav-menu-edit.php
+++ b/inc/class-shapely-walker-nav-menu-edit.php
@@ -199 +199 @@
+			// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 			<input class="menu-item-data-parent-id" type="hidden" name="menu-item-parent-id[<?php echo esc_attr( $item_id ); ?>]" value="<?php echo esc_attr( $item->menu_item_parent ); ?>"/>
```

### ⚫ XSS — `inc/class-shapely-walker-nav-menu-edit.php:200` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-shapely-walker-nav-menu-edit.php
+++ b/inc/class-shapely-walker-nav-menu-edit.php
@@ -200 +200 @@
+			// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 			<input class="menu-item-data-position" type="hidden" name="menu-item-position[<?php echo esc_attr( $item_id ); ?>]" value="<?php echo esc_attr( $item->menu_order ); ?>"/>
```

### ⚫ XSS — `inc/class-shapely-walker-nav-menu-edit.php:201` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-shapely-walker-nav-menu-edit.php
+++ b/inc/class-shapely-walker-nav-menu-edit.php
@@ -201 +201 @@
+			// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 			<input class="menu-item-data-type" type="hidden" name="menu-item-type[<?php echo esc_attr( $item_id ); ?>]" value="<?php echo esc_attr( $item->type ); ?>"/>
```

---

```
======================================
Round Summary

Target:          shapely-companion
Version:         1.2.12
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 25
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
