# Vulnerability Scan Report — `apollo13-framework-extensions` v1.9.9

- Generated: 2026-07-31 14:10:46Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5cc0cb53cf85b0d68733c690af2c30e185d76806e3c8a67536aa07fdbdf3117f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 39 |

## Cross-verified false positives

### ⚫ XSS — `features/mega-menu.php:99` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/features/mega-menu.php
+++ b/features/mega-menu.php
@@ -99 +99 @@
+    // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
     <li id="menu-item-<?php echo esc_attr($item_id); ?>" class="<?php echo esc_attr(implode(' ', $classes )); ?>">
```

### ⚫ XSS — `features/mega-menu.php:132` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/features/mega-menu.php
+++ b/features/mega-menu.php
@@ -132 +132 @@
+						// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 						<a class="item-edit" id="edit-<?php echo esc_attr($item_id); ?>" title="<?php echo esc_attr__( 'Edit Menu Item', 'apollo13-framework-extensions' ); ?>" href="<?php
```

### ⚫ XSS — `features/mega-menu.php:133` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/features/mega-menu.php
+++ b/features/mega-menu.php
@@ -133 +133 @@
+                            // FIX: esc_html( $_GET['edit-menu-item'] )   /* or esc_attr / wp_kses_post depending on context */
                             echo esc_url( ( isset( $_GET['edit-menu-item'] ) && $item_id == $_GET['edit-menu-item'] ) ? admin_url( 'nav-menus.php' ) : add_query_arg( 'edit-menu-item', $item_id, remove_query_arg( $removed_args, admin_url( 'nav-menus.php#menu-item-settings-' . $item_id ) ) ) );
```

### ⚫ XSS — `features/mega-menu.php:139` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/features/mega-menu.php
+++ b/features/mega-menu.php
@@ -139 +139 @@
+    // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
     <div class="menu-item-settings wp-clearfix" id="menu-item-settings-<?php echo esc_attr($item_id); ?>">
```

### ⚫ XSS — `features/mega-menu.php:142` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/features/mega-menu.php
+++ b/features/mega-menu.php
@@ -142 +142 @@
+            // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
             <label for="edit-menu-item-url-<?php echo esc_attr( $item_id); ?>">
```

### ⚫ XSS — `features/mega-menu.php:144` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/features/mega-menu.php
+++ b/features/mega-menu.php
@@ -144 +144 @@
+                // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="text" id="edit-menu-item-url-<?php echo esc_attr($item_id); ?>" class="widefat code edit-menu-item-url" name="menu-item-url[<?php echo esc_attr($item_id); ?>]" value="<?php echo esc_attr( $item->url ); ?>" />
```

### ⚫ XSS — `features/mega-menu.php:149` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/features/mega-menu.php
+++ b/features/mega-menu.php
@@ -149 +149 @@
+            // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
             <label for="edit-menu-item-title-<?php echo esc_attr($item_id); ?>">
```

### ⚫ XSS — `features/mega-menu.php:151` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/features/mega-menu.php
+++ b/features/mega-menu.php
@@ -151 +151 @@
+                // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="text" id="edit-menu-item-title-<?php echo esc_attr($item_id); ?>" class="widefat edit-menu-item-title" name="menu-item-title[<?php echo esc_attr($item_id); ?>]" value="<?php echo esc_attr( $item->title ); ?>" />
```

### ⚫ XSS — `features/mega-menu.php:155` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/features/mega-menu.php
+++ b/features/mega-menu.php
@@ -155 +155 @@
+            // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
             <label for="edit-menu-item-attr-title-<?php echo esc_attr($item_id); ?>">
```

### ⚫ XSS — `features/mega-menu.php:157` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/features/mega-menu.php
+++ b/features/mega-menu.php
@@ -157 +157 @@
+                // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="text" id="edit-menu-item-attr-title-<?php echo esc_attr($item_id); ?>" class="widefat edit-menu-item-attr-title" name="menu-item-attr-title[<?php echo esc_attr($item_id); ?>]" value="<?php echo esc_attr( $item->post_excerpt ); ?>" />
```

### ⚫ XSS — `features/mega-menu.php:161` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/features/mega-menu.php
+++ b/features/mega-menu.php
@@ -161 +161 @@
+            // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
             <label for="edit-menu-item-target-<?php echo esc_attr($item_id); ?>">
```

### ⚫ XSS — `features/mega-menu.php:162` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/features/mega-menu.php
+++ b/features/mega-menu.php
@@ -162 +162 @@
+                // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="checkbox" id="edit-menu-item-target-<?php echo esc_attr($item_id); ?>" value="_blank" name="menu-item-target[<?php echo esc_attr($item_id); ?>]"<?php checked( $item->target, '_blank' ); ?> />
```

### ⚫ XSS — `features/mega-menu.php:167` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/features/mega-menu.php
+++ b/features/mega-menu.php
@@ -167 +167 @@
+            // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
             <label for="edit-menu-item-classes-<?php echo esc_attr($item_id); ?>">
```

### ⚫ XSS — `features/mega-menu.php:169` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/features/mega-menu.php
+++ b/features/mega-menu.php
@@ -169 +169 @@
+                // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="text" id="edit-menu-item-classes-<?php echo esc_attr($item_id); ?>" class="widefat code edit-menu-item-classes" name="menu-item-classes[<?php echo esc_attr($item_id); ?>]" value="<?php echo esc_attr( implode(' ', $item->classes ) ); ?>" />
```

### ⚫ XSS — `features/mega-menu.php:173` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/features/mega-menu.php
+++ b/features/mega-menu.php
@@ -173 +173 @@
+            // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
             <label for="edit-menu-item-xfn-<?php echo esc_attr($item_id); ?>">
```

### ⚫ XSS — `features/mega-menu.php:175` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/features/mega-menu.php
+++ b/features/mega-menu.php
@@ -175 +175 @@
+                // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="text" id="edit-menu-item-xfn-<?php echo esc_attr($item_id); ?>" class="widefat code edit-menu-item-xfn" name="menu-item-xfn[<?php echo esc_attr($item_id); ?>]" value="<?php echo esc_attr( $item->xfn ); ?>" />
```

### ⚫ XSS — `features/mega-menu.php:179` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/features/mega-menu.php
+++ b/features/mega-menu.php
@@ -179 +179 @@
+            // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
             <label for="edit-menu-item-description-<?php echo esc_attr($item_id); ?>">
```

### ⚫ XSS — `features/mega-menu.php:181` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/features/mega-menu.php
+++ b/features/mega-menu.php
@@ -181 +181 @@
+                // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                 <textarea id="edit-menu-item-description-<?php echo esc_attr($item_id); ?>" class="widefat edit-menu-item-description" rows="3" cols="20" name="menu-item-description[<?php echo esc_attr($item_id); ?>]"><?php echo esc_html( $item->description ); // textarea_escaped ?></textarea>
```

### ⚫ XSS — `features/mega-menu.php:213` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/features/mega-menu.php
+++ b/features/mega-menu.php
@@ -213 +213 @@
+            // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
             <a class="item-delete submitdelete deletion" id="delete-<?php echo esc_attr($item_id); ?>" href="<?php
```

### ⚫ XSS — `features/mega-menu.php:223` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/features/mega-menu.php
+++ b/features/mega-menu.php
@@ -223 +223 @@
+                // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                 ) ); ?>"><?php esc_html_e( 'Remove', 'apollo13-framework-extensions' ); ?></a> <span class="meta-sep hide-if-no-js"> | </span> <a class="item-cancel submitcancel hide-if-no-js" id="cancel-<?php echo esc_attr($item_id); ?>" href="<?php echo esc_url( add_query_arg( array( 'edit-menu-item' => $item_id, 'cancel' => time() ), admin_url( 'nav-menus.php' ) ) );
```

### ⚫ XSS — `features/mega-menu.php:224` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/features/mega-menu.php
+++ b/features/mega-menu.php
@@ -224 +224 @@
+            // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
             ?>#menu-item-settings-<?php echo esc_attr($item_id); ?>"><?php esc_html_e( 'Cancel', 'apollo13-framework-extensions' ); ?></a>
```

### ⚫ XSS — `features/mega-menu.php:227` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/features/mega-menu.php
+++ b/features/mega-menu.php
@@ -227 +227 @@
+        // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
         <input class="menu-item-data-db-id" type="hidden" name="menu-item-db-id[<?php echo esc_attr($item_id); ?>]" value="<?php echo esc_attr($item_id); ?>" />
```

### ⚫ XSS — `features/mega-menu.php:228` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/features/mega-menu.php
+++ b/features/mega-menu.php
@@ -228 +228 @@
+        // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
         <input class="menu-item-data-object-id" type="hidden" name="menu-item-object-id[<?php echo esc_attr($item_id); ?>]" value="<?php echo esc_attr( $item->object_id ); ?>" />
```

### ⚫ XSS — `features/mega-menu.php:229` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/features/mega-menu.php
+++ b/features/mega-menu.php
@@ -229 +229 @@
+        // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
         <input class="menu-item-data-object" type="hidden" name="menu-item-object[<?php echo esc_attr($item_id); ?>]" value="<?php echo esc_attr( $item->object ); ?>" />
```

### ⚫ XSS — `features/mega-menu.php:230` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/features/mega-menu.php
+++ b/features/mega-menu.php
@@ -230 +230 @@
+        // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
         <input class="menu-item-data-parent-id" type="hidden" name="menu-item-parent-id[<?php echo esc_attr($item_id); ?>]" value="<?php echo esc_attr( $item->menu_item_parent ); ?>" />
```

### ⚫ XSS — `features/mega-menu.php:231` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/features/mega-menu.php
+++ b/features/mega-menu.php
@@ -231 +231 @@
+        // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
         <input class="menu-item-data-position" type="hidden" name="menu-item-position[<?php echo esc_attr($item_id); ?>]" value="<?php echo esc_attr( $item->menu_order ); ?>" />
```

### ⚫ XSS — `features/mega-menu.php:232` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/features/mega-menu.php
+++ b/features/mega-menu.php
@@ -232 +232 @@
+        // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
         <input class="menu-item-data-type" type="hidden" name="menu-item-type[<?php echo esc_attr($item_id); ?>]" value="<?php echo esc_attr( $item->type ); ?>" />
```

### ⚫ XSS — `features/mega-menu.php:292` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/features/mega-menu.php
+++ b/features/mega-menu.php
@@ -292 +292 @@
+            // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
             <label for="edit-menu-item-a13_item_icon-<?php echo esc_attr($item_id); ?>">
```

### ⚫ XSS — `features/mega-menu.php:294` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/features/mega-menu.php
+++ b/features/mega-menu.php
@@ -294 +294 @@
+                // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="text" id="edit-menu-item-a13_item_icon-<?php echo esc_attr($item_id); ?>" class="widefat code edit-menu-item-a13_item_icon a13-fa-icon" name="menu-item-a13_item_icon[<?php echo esc_attr($item_id); ?>]" value="<?php echo esc_attr( $item->a13_item_icon ); ?>" />
```

### ⚫ XSS — `features/mega-menu.php:298` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/features/mega-menu.php
+++ b/features/mega-menu.php
@@ -298 +298 @@
+            // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
             <label for="edit-menu-item-a13_unlinkable-<?php echo esc_attr($item_id); ?>">
```

### ⚫ XSS — `features/mega-menu.php:299` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/features/mega-menu.php
+++ b/features/mega-menu.php
@@ -299 +299 @@
+                // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                 <input id="edit-menu-item-a13_unlinkable-<?php echo esc_attr($item_id); ?>" type="checkbox" name="menu-item-a13_unlinkable[<?php echo esc_attr($item_id); ?>]" <?php checked( $item->a13_unlinkable ); ?>/>
```

### ⚫ XSS — `features/mega-menu.php:309` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/features/mega-menu.php
+++ b/features/mega-menu.php
@@ -309 +309 @@
+                    // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                     <label for="edit-menu-item-a13_mega_menu-<?php echo esc_attr($item_id); ?>">
```

### ⚫ XSS — `features/mega-menu.php:310` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/features/mega-menu.php
+++ b/features/mega-menu.php
@@ -310 +310 @@
+                        // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="checkbox" class="enable-mega-menu" id="edit-menu-item-a13_mega_menu-<?php echo esc_attr($item_id); ?>" name="menu-item-a13_mega_menu[<?php echo esc_attr($item_id); ?>]"<?php checked( $item->a13_mega_menu ); ?> />
```

### ⚫ XSS — `features/mega-menu.php:316` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/features/mega-menu.php
+++ b/features/mega-menu.php
@@ -316 +316 @@
+                    // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                     <label for="edit-menu-item-a13_mm_columns-<?php echo esc_attr($item_id); ?>">
```

### ⚫ XSS — `features/mega-menu.php:318` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/features/mega-menu.php
+++ b/features/mega-menu.php
@@ -318 +318 @@
+                        // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                         <select name="menu-item-a13_mm_columns[<?php echo esc_attr($item_id); ?>]" id="edit-menu-item-a13_mm_columns-<?php echo esc_attr($item_id); ?>">
```

### ⚫ XSS — `features/mega-menu.php:330` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/features/mega-menu.php
+++ b/features/mega-menu.php
@@ -330 +330 @@
+                    // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                     <label for="edit-menu-item-a13_mm_remove_item-<?php echo esc_attr($item_id); ?>">
```

### ⚫ XSS — `features/mega-menu.php:331` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/features/mega-menu.php
+++ b/features/mega-menu.php
@@ -331 +331 @@
+                        // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                         <input id="edit-menu-item-a13_mm_remove_item-<?php echo esc_attr($item_id); ?>" type="checkbox" name="menu-item-a13_mm_remove_item[<?php echo esc_attr($item_id); ?>]" <?php checked( $item->a13_mm_remove_item ); ?>/>
```

### ⚫ XSS — `features/mega-menu.php:337` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/features/mega-menu.php
+++ b/features/mega-menu.php
@@ -337 +337 @@
+                    // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                     <label for="edit-menu-item-a13_mm_html-<?php echo esc_attr($item_id); ?>">
```

### ⚫ XSS — `features/mega-menu.php:339` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/features/mega-menu.php
+++ b/features/mega-menu.php
@@ -339 +339 @@
+                        // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                         <textarea id="edit-menu-item-a13_mm_html-<?php echo esc_attr($item_id); ?>" class="widefat edit-menu-item-a13_mm_html" rows="3" cols="20" name="menu-item-a13_mm_html[<?php echo esc_attr($item_id); ?>]"><?php echo esc_html( $item->a13_mm_html ); // textarea_escaped ?></textarea>
```

---

```
======================================
Round Summary

Target:          apollo13-framework-extensions
Version:         1.9.9
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 39
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
