# Vulnerability Scan Report — `shopkeeper-extender` v7.7

- Generated: 2026-08-06 05:40:12Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0d2fe1781f3cdc1579827f23db818938159963c4685440c96732cd0686e73487`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔶 axis_review | 2 |
| ⚫ likely_false_positive | 28 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/custom-menu/class/class-sk-ext-navwalker-image.php:229` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/custom-menu/class/class-sk-ext-navwalker-image.php
+++ b/includes/custom-menu/class/class-sk-ext-navwalker-image.php
@@ -229 +229 @@
+								// FIX: esc_html( $_GET['edit-menu-item'] )   /* or esc_attr / wp_kses_post depending on context */
 								echo ( isset( $_GET['edit-menu-item'] ) && $item_id == $_GET['edit-menu-item'] ) ? admin_url( 'nav-menus.php' ) : add_query_arg( 'edit-menu-item', $item_id, remove_query_arg( $removed_args, admin_url( 'nav-menus.php#menu-item-settings-' . $item_id ) ) );
```

### 🔶 PHP_OBJECT_INJECTION — `includes/custom-menu/class/class-sk-ext-navwalker-image.php:51` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REST-PARAM reaches a maybe_unserialize store (key=_menu_item_megamenu, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/custom-menu/class/class-sk-ext-navwalker-image.php:57` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REST-PARAM reaches a maybe_unserialize store (key=_menu_item_background_url, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/custom-menu/class/class-sk-ext-navwalker-image.php:195` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/custom-menu/class/class-sk-ext-navwalker-image.php
+++ b/includes/custom-menu/class/class-sk-ext-navwalker-image.php
@@ -195 +195 @@
+			// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 			<li id="menu-item-<?php echo esc_attr($item_id); ?>" class="<?php echo implode( ' ', $classes ); ?>">
```

### ⚫ XSS — `includes/custom-menu/class/class-sk-ext-navwalker-image.php:228` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/custom-menu/class/class-sk-ext-navwalker-image.php
+++ b/includes/custom-menu/class/class-sk-ext-navwalker-image.php
@@ -228 +228 @@
+							// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 							<a class="item-edit" id="edit-<?php echo esc_attr($item_id); ?>" href="<?php
```

### ⚫ XSS — `includes/custom-menu/class/class-sk-ext-navwalker-image.php:235` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/custom-menu/class/class-sk-ext-navwalker-image.php
+++ b/includes/custom-menu/class/class-sk-ext-navwalker-image.php
@@ -235 +235 @@
+				// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 				<div class="menu-item-settings wp-clearfix" id="menu-item-settings-<?php echo esc_attr($item_id); ?>">
```

### ⚫ XSS — `includes/custom-menu/class/class-sk-ext-navwalker-image.php:238` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/custom-menu/class/class-sk-ext-navwalker-image.php
+++ b/includes/custom-menu/class/class-sk-ext-navwalker-image.php
@@ -238 +238 @@
+							// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 							<label for="edit-menu-item-url-<?php echo esc_attr($item_id); ?>">
```

### ⚫ XSS — `includes/custom-menu/class/class-sk-ext-navwalker-image.php:240` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/custom-menu/class/class-sk-ext-navwalker-image.php
+++ b/includes/custom-menu/class/class-sk-ext-navwalker-image.php
@@ -240 +240 @@
+								// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 								<input type="text" id="edit-menu-item-url-<?php echo esc_attr($item_id); ?>" class="widefat code edit-menu-item-url" name="menu-item-url[<?php echo esc_attr($item_id); ?>]" value="<?php echo esc_attr( $item->url ); ?>" />
```

### ⚫ XSS — `includes/custom-menu/class/class-sk-ext-navwalker-image.php:245` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/custom-menu/class/class-sk-ext-navwalker-image.php
+++ b/includes/custom-menu/class/class-sk-ext-navwalker-image.php
@@ -245 +245 @@
+						// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 						<label for="edit-menu-item-title-<?php echo esc_attr($item_id); ?>">
```

### ⚫ XSS — `includes/custom-menu/class/class-sk-ext-navwalker-image.php:247` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/custom-menu/class/class-sk-ext-navwalker-image.php
+++ b/includes/custom-menu/class/class-sk-ext-navwalker-image.php
@@ -247 +247 @@
+							// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 							<input type="text" id="edit-menu-item-title-<?php echo esc_attr($item_id); ?>" class="widefat edit-menu-item-title" name="menu-item-title[<?php echo esc_attr($item_id); ?>]" value="<?php echo esc_attr( $item->title ); ?>" />
```

### ⚫ XSS — `includes/custom-menu/class/class-sk-ext-navwalker-image.php:251` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/custom-menu/class/class-sk-ext-navwalker-image.php
+++ b/includes/custom-menu/class/class-sk-ext-navwalker-image.php
@@ -251 +251 @@
+						// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 						<label for="edit-menu-item-attr-title-<?php echo esc_attr($item_id); ?>">
```

### ⚫ XSS — `includes/custom-menu/class/class-sk-ext-navwalker-image.php:253` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/custom-menu/class/class-sk-ext-navwalker-image.php
+++ b/includes/custom-menu/class/class-sk-ext-navwalker-image.php
@@ -253 +253 @@
+							// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 							<input type="text" id="edit-menu-item-attr-title-<?php echo esc_attr($item_id); ?>" class="widefat edit-menu-item-attr-title" name="menu-item-attr-title[<?php echo esc_attr($item_id); ?>]" value="<?php echo esc_attr( $item->post_excerpt ); ?>" />
```

### ⚫ XSS — `includes/custom-menu/class/class-sk-ext-navwalker-image.php:257` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/custom-menu/class/class-sk-ext-navwalker-image.php
+++ b/includes/custom-menu/class/class-sk-ext-navwalker-image.php
@@ -257 +257 @@
+						// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 						<label for="edit-menu-item-target-<?php echo esc_attr($item_id); ?>">
```

### ⚫ XSS — `includes/custom-menu/class/class-sk-ext-navwalker-image.php:258` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/custom-menu/class/class-sk-ext-navwalker-image.php
+++ b/includes/custom-menu/class/class-sk-ext-navwalker-image.php
@@ -258 +258 @@
+							// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 							<input type="checkbox" id="edit-menu-item-target-<?php echo esc_attr($item_id); ?>" value="_blank" name="menu-item-target[<?php echo esc_attr($item_id); ?>]"<?php checked( $item->target, '_blank' ); ?> />
```

### ⚫ XSS — `includes/custom-menu/class/class-sk-ext-navwalker-image.php:264` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/custom-menu/class/class-sk-ext-navwalker-image.php
+++ b/includes/custom-menu/class/class-sk-ext-navwalker-image.php
@@ -264 +264 @@
+			                // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 			                <label for="edit-menu-item-megamenu-<?php echo esc_attr( $item_id ); ?>">
```

### ⚫ XSS — `includes/custom-menu/class/class-sk-ext-navwalker-image.php:265` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/custom-menu/class/class-sk-ext-navwalker-image.php
+++ b/includes/custom-menu/class/class-sk-ext-navwalker-image.php
@@ -265 +265 @@
+			                    // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 			                    <input type="checkbox" id="edit-menu-item-megamenu-<?php echo esc_attr( $item_id ); ?>" value="megamenu" name="menu-item-megamenu[<?php echo esc_attr( $item_id ); ?>]" <?php checked( $item->megamenu, 'megamenu' ); ?> />
```

### ⚫ XSS — `includes/custom-menu/class/class-sk-ext-navwalker-image.php:271` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/custom-menu/class/class-sk-ext-navwalker-image.php
+++ b/includes/custom-menu/class/class-sk-ext-navwalker-image.php
@@ -271 +271 @@
+						// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 						<label for="edit-menu-item-classes-<?php echo esc_attr($item_id); ?>">
```

### ⚫ XSS — `includes/custom-menu/class/class-sk-ext-navwalker-image.php:273` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/custom-menu/class/class-sk-ext-navwalker-image.php
+++ b/includes/custom-menu/class/class-sk-ext-navwalker-image.php
@@ -273 +273 @@
+							// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 							<input type="text" id="edit-menu-item-classes-<?php echo esc_attr($item_id); ?>" class="widefat code edit-menu-item-classes" name="menu-item-classes[<?php echo esc_attr($item_id); ?>]" value="<?php echo esc_attr( implode(' ', $item->classes ) ); ?>" />
```

### ⚫ XSS — `includes/custom-menu/class/class-sk-ext-navwalker-image.php:277` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/custom-menu/class/class-sk-ext-navwalker-image.php
+++ b/includes/custom-menu/class/class-sk-ext-navwalker-image.php
@@ -277 +277 @@
+						// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 						<label for="edit-menu-item-xfn-<?php echo esc_attr($item_id); ?>">
```

### ⚫ XSS — `includes/custom-menu/class/class-sk-ext-navwalker-image.php:279` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/custom-menu/class/class-sk-ext-navwalker-image.php
+++ b/includes/custom-menu/class/class-sk-ext-navwalker-image.php
@@ -279 +279 @@
+							// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 							<input type="text" id="edit-menu-item-xfn-<?php echo esc_attr($item_id); ?>" class="widefat code edit-menu-item-xfn" name="menu-item-xfn[<?php echo esc_attr($item_id); ?>]" value="<?php echo esc_attr( $item->xfn ); ?>" />
```

### ⚫ XSS — `includes/custom-menu/class/class-sk-ext-navwalker-image.php:290` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/custom-menu/class/class-sk-ext-navwalker-image.php
+++ b/includes/custom-menu/class/class-sk-ext-navwalker-image.php
@@ -290 +290 @@
+						// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 						<label for="edit-menu-item-description-<?php echo esc_attr($item_id); ?>">
```

### ⚫ XSS — `includes/custom-menu/class/class-sk-ext-navwalker-image.php:292` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/custom-menu/class/class-sk-ext-navwalker-image.php
+++ b/includes/custom-menu/class/class-sk-ext-navwalker-image.php
@@ -292 +292 @@
+							// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 							<textarea id="edit-menu-item-description-<?php echo esc_attr($item_id); ?>" class="widefat edit-menu-item-description" rows="3" cols="20" name="menu-item-description[<?php echo esc_attr($item_id); ?>]"><?php echo esc_html( $item->description ); // textarea_escaped ?></textarea>
```

### ⚫ XSS — `includes/custom-menu/class/class-sk-ext-navwalker-image.php:313` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/custom-menu/class/class-sk-ext-navwalker-image.php
+++ b/includes/custom-menu/class/class-sk-ext-navwalker-image.php
@@ -313 +313 @@
+						// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 						<a class="item-delete submitdelete deletion" id="delete-<?php echo esc_attr($item_id); ?>" href="<?php
```

### ⚫ XSS — `includes/custom-menu/class/class-sk-ext-navwalker-image.php:323` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/custom-menu/class/class-sk-ext-navwalker-image.php
+++ b/includes/custom-menu/class/class-sk-ext-navwalker-image.php
@@ -323 +323 @@
+						// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 						); ?>"><?php esc_html_e( 'Remove', 'shopkeeper-extender' ); ?></a> <span class="meta-sep hide-if-no-js"> | </span> <a class="item-cancel submitcancel hide-if-no-js" id="cancel-<?php echo esc_attr($item_id); ?>" href="<?php echo esc_url( add_query_arg( array( 'edit-menu-item' => $item_id, 'cancel' => time() ), admin_url( 'nav-menus.php' ) ) );
```

### ⚫ XSS — `includes/custom-menu/class/class-sk-ext-navwalker-image.php:324` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/custom-menu/class/class-sk-ext-navwalker-image.php
+++ b/includes/custom-menu/class/class-sk-ext-navwalker-image.php
@@ -324 +324 @@
+							// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 							?>#menu-item-settings-<?php echo esc_attr($item_id); ?>"><?php esc_html_e( 'Cancel', 'shopkeeper-extender' ); ?></a>
```

### ⚫ XSS — `includes/custom-menu/class/class-sk-ext-navwalker-image.php:327` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/custom-menu/class/class-sk-ext-navwalker-image.php
+++ b/includes/custom-menu/class/class-sk-ext-navwalker-image.php
@@ -327 +327 @@
+					// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 					<input class="menu-item-data-db-id" type="hidden" name="menu-item-db-id[<?php echo esc_attr($item_id); ?>]" value="<?php echo esc_attr($item_id); ?>" />
```

### ⚫ XSS — `includes/custom-menu/class/class-sk-ext-navwalker-image.php:328` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/custom-menu/class/class-sk-ext-navwalker-image.php
+++ b/includes/custom-menu/class/class-sk-ext-navwalker-image.php
@@ -328 +328 @@
+					// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 					<input class="menu-item-data-object-id" type="hidden" name="menu-item-object-id[<?php echo esc_attr($item_id); ?>]" value="<?php echo esc_attr( $item->object_id ); ?>" />
```

### ⚫ XSS — `includes/custom-menu/class/class-sk-ext-navwalker-image.php:329` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/custom-menu/class/class-sk-ext-navwalker-image.php
+++ b/includes/custom-menu/class/class-sk-ext-navwalker-image.php
@@ -329 +329 @@
+					// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 					<input class="menu-item-data-object" type="hidden" name="menu-item-object[<?php echo esc_attr($item_id); ?>]" value="<?php echo esc_attr( $item->object ); ?>" />
```

### ⚫ XSS — `includes/custom-menu/class/class-sk-ext-navwalker-image.php:330` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/custom-menu/class/class-sk-ext-navwalker-image.php
+++ b/includes/custom-menu/class/class-sk-ext-navwalker-image.php
@@ -330 +330 @@
+					// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 					<input class="menu-item-data-parent-id" type="hidden" name="menu-item-parent-id[<?php echo esc_attr($item_id); ?>]" value="<?php echo esc_attr( $item->menu_item_parent ); ?>" />
```

### ⚫ XSS — `includes/custom-menu/class/class-sk-ext-navwalker-image.php:331` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/custom-menu/class/class-sk-ext-navwalker-image.php
+++ b/includes/custom-menu/class/class-sk-ext-navwalker-image.php
@@ -331 +331 @@
+					// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 					<input class="menu-item-data-position" type="hidden" name="menu-item-position[<?php echo esc_attr($item_id); ?>]" value="<?php echo esc_attr( $item->menu_order ); ?>" />
```

### ⚫ XSS — `includes/custom-menu/class/class-sk-ext-navwalker-image.php:332` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/custom-menu/class/class-sk-ext-navwalker-image.php
+++ b/includes/custom-menu/class/class-sk-ext-navwalker-image.php
@@ -332 +332 @@
+					// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 					<input class="menu-item-data-type" type="hidden" name="menu-item-type[<?php echo esc_attr($item_id); ?>]" value="<?php echo esc_attr( $item->type ); ?>" />
```

---

```
======================================
Round Summary

Target:          shopkeeper-extender
Version:         7.7
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 28
Root Cause:      echo ( isset( $_GET['edit-menu-item'] ) && $item_id == $_GET['edit-menu-item'] )
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
