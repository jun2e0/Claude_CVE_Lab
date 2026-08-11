# Vulnerability Scan Report — `gecka-submenu` v0.7.3

- Generated: 2026-08-11 01:28:29Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `49f78026dee57cbb917eb7d1abb115901eaf2a706d2f32b3ecaaed66b7f5e07b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| 🔶 axis_review | 1 |
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |
| ⚪ needs_review | 100 |
| ⚫ likely_false_positive | 5 |

## Findings (candidates / confirmed)

### 🟠 XSS — `models/Nav-Menu-Edit-Walker.php:109` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -109 +109 @@
+                            // FIX: esc_html( $_GET['edit-menu-item'] )   /* or esc_attr / wp_kses_post depending on context */
                             echo (isset($_GET['edit-menu-item']) && $item_id == $_GET['edit-menu-item']) ? admin_url('nav-menus.php') : add_query_arg('edit-menu-item', $item_id, remove_query_arg($removed_args, admin_url('nav-menus.php#menu-item-settings-' . $item_id)));
```

### 🟠 XSS — `models/Nav-Menu-Edit-Walker.php:334` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -334 +334 @@
+                            // FIX: esc_html( $_GET['edit-menu-item'] )   /* or esc_attr / wp_kses_post depending on context */
                             echo (isset($_GET['edit-menu-item']) && $item_id == $_GET['edit-menu-item']) ? admin_url('nav-menus.php') : add_query_arg('edit-menu-item', $item_id, remove_query_arg($removed_args, admin_url('nav-menus.php#menu-item-settings-' . $item_id)));
```

### 🟠 XSS — `models/Nav-Menu-Edit-Walker.php:556` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -556 +556 @@
+                        // FIX: esc_html( $_GET['edit-menu-item'] )   /* or esc_attr / wp_kses_post depending on context */
                         echo (isset($_GET['edit-menu-item']) && $item_id == $_GET['edit-menu-item']) ? admin_url('nav-menus.php') : add_query_arg('edit-menu-item', $item_id, remove_query_arg($removed_args, admin_url('nav-menus.php#menu-item-settings-' . $item_id)));
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:72` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -72 +72 @@
+            // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
             <li id="menu-item-<?php echo $item_id; ?>" class="<?php echo implode(' ', $classes); ?>">
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:107` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -107 +107 @@
+							// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 							<a class="item-edit" id="edit-<?php echo $item_id; ?>"
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:115` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -115 +115 @@
+            // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
             <div class="menu-item-settings" id="menu-item-settings-<?php echo $item_id; ?>">
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:118` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -118 +118 @@
+                        // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                         <label for="edit-menu-item-url-<?php echo $item_id; ?>">
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:120` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -120 +120 @@
+                            // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                             <input type="text" id="edit-menu-item-url-<?php echo $item_id; ?>"
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:121` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -121 +121 @@
+                                   // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                                    class="widefat code edit-menu-item-url" name="menu-item-url[<?php echo $item_id; ?>]"
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:127` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -127 +127 @@
+                    // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                     <label for="edit-menu-item-title-<?php echo $item_id; ?>">
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:129` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -129 +129 @@
+                        // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="text" id="edit-menu-item-title-<?php echo $item_id; ?>"
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:130` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -130 +130 @@
+                               // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                                class="widefat edit-menu-item-title" name="menu-item-title[<?php echo $item_id; ?>]"
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:136` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -136 +136 @@
+                    // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                     <label for="edit-menu-item-attr-title-<?php echo $item_id; ?>">
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:138` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -138 +138 @@
+                        // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="text" id="edit-menu-item-attr-title-<?php echo $item_id; ?>"
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:140` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -140 +140 @@
+                               // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                                name="menu-item-attr-title[<?php echo $item_id; ?>]"
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:146` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -146 +146 @@
+                    // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                     <label for="edit-menu-item-target-<?php echo $item_id; ?>">
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:148` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -148 +148 @@
+                        // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                         <select id="edit-menu-item-target-<?php echo $item_id; ?>" class="widefat edit-menu-item-target"
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:149` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -149 +149 @@
+                                // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                                 name="menu-item-target[<?php echo $item_id; ?>]">
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:158` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -158 +158 @@
+                    // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                     <label for="edit-menu-item-classes-<?php echo $item_id; ?>">
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:160` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -160 +160 @@
+                        // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="text" id="edit-menu-item-classes-<?php echo $item_id; ?>"
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:162` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -162 +162 @@
+                               // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                                name="menu-item-classes[<?php echo $item_id; ?>]"
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:168` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -168 +168 @@
+                    // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                     <label for="edit-menu-item-xfn-<?php echo $item_id; ?>">
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:170` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -170 +170 @@
+                        // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="text" id="edit-menu-item-xfn-<?php echo $item_id; ?>"
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:171` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -171 +171 @@
+                               // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                                class="widefat code edit-menu-item-xfn" name="menu-item-xfn[<?php echo $item_id; ?>]"
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:177` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -177 +177 @@
+                    // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                     <label for="edit-menu-item-description-<?php echo $item_id; ?>">
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:179` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -179 +179 @@
+                        // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                         <textarea id="edit-menu-item-description-<?php echo $item_id; ?>"
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:195` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -195 +195 @@
+                    // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                     <a class="item-delete submitdelete deletion" id="delete-<?php echo $item_id; ?>" href="<?php
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:206` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -206 +206 @@
+                        // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                         class="item-cancel submitcancel" id="cancel-<?php echo $item_id; ?>"
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:207` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -207 +207 @@
+                        // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                         href="<?php echo add_query_arg(array('edit-menu-item' => $item_id, 'cancel' => time()), remove_query_arg($removed_args, admin_url('nav-menus.php')));
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:208` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -208 +208 @@
+                        // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                         ?>#menu-item-settings-<?php echo $item_id; ?>"><?php _e('Cancel'); ?></a>
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:211` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -211 +211 @@
+                // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                 <input class="menu-item-data-db-id" type="hidden" name="menu-item-db-id[<?php echo $item_id; ?>]"
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:212` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -212 +212 @@
+                       // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                        value="<?php echo $item_id; ?>"/>
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:214` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -214 +214 @@
+                       // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                        name="menu-item-object-id[<?php echo $item_id; ?>]"
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:216` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -216 +216 @@
+                // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                 <input class="menu-item-data-object" type="hidden" name="menu-item-object[<?php echo $item_id; ?>]"
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:219` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -219 +219 @@
+                       // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                        name="menu-item-parent-id[<?php echo $item_id; ?>]"
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:221` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -221 +221 @@
+                // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                 <input class="menu-item-data-position" type="hidden" name="menu-item-position[<?php echo $item_id; ?>]"
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:223` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -223 +223 @@
+                // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                 <input class="menu-item-data-type" type="hidden" name="menu-item-type[<?php echo $item_id; ?>]"
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:297` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -297 +297 @@
+            // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
             <li id="menu-item-<?php echo $item_id; ?>" class="<?php echo implode(' ', $classes); ?>">
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:332` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -332 +332 @@
+							// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 							<a class="item-edit" id="edit-<?php echo $item_id; ?>"
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:340` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -340 +340 @@
+            // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
             <div class="menu-item-settings" id="menu-item-settings-<?php echo $item_id; ?>">
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:343` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -343 +343 @@
+                        // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                         <label for="edit-menu-item-url-<?php echo $item_id; ?>">
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:345` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -345 +345 @@
+                            // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                             <input type="text" id="edit-menu-item-url-<?php echo $item_id; ?>"
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:346` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -346 +346 @@
+                                   // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                                    class="widefat code edit-menu-item-url" name="menu-item-url[<?php echo $item_id; ?>]"
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:352` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -352 +352 @@
+                    // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                     <label for="edit-menu-item-title-<?php echo $item_id; ?>">
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:354` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -354 +354 @@
+                        // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="text" id="edit-menu-item-title-<?php echo $item_id; ?>"
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:355` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -355 +355 @@
+                               // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                                class="widefat edit-menu-item-title" name="menu-item-title[<?php echo $item_id; ?>]"
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:361` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -361 +361 @@
+                    // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                     <label for="edit-menu-item-attr-title-<?php echo $item_id; ?>">
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:363` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -363 +363 @@
+                        // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="text" id="edit-menu-item-attr-title-<?php echo $item_id; ?>"
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:365` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -365 +365 @@
+                               // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                                name="menu-item-attr-title[<?php echo $item_id; ?>]"
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:371` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -371 +371 @@
+                    // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                     <label for="edit-menu-item-target-<?php echo $item_id; ?>">
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:372` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -372 +372 @@
+                        // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="checkbox" id="edit-menu-item-target-<?php echo $item_id; ?>" value="_blank"
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:373` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -373 +373 @@
+                               // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                                name="menu-item-target[<?php echo $item_id; ?>]"<?php checked($item->target, '_blank'); ?> />
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:379` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -379 +379 @@
+                    // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                     <label for="edit-menu-item-classes-<?php echo $item_id; ?>">
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:381` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -381 +381 @@
+                        // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="text" id="edit-menu-item-classes-<?php echo $item_id; ?>"
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:383` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -383 +383 @@
+                               // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                                name="menu-item-classes[<?php echo $item_id; ?>]"
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:389` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -389 +389 @@
+                    // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                     <label for="edit-menu-item-xfn-<?php echo $item_id; ?>">
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:391` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -391 +391 @@
+                        // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="text" id="edit-menu-item-xfn-<?php echo $item_id; ?>"
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:392` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -392 +392 @@
+                               // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                                class="widefat code edit-menu-item-xfn" name="menu-item-xfn[<?php echo $item_id; ?>]"
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:398` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -398 +398 @@
+                    // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                     <label for="edit-menu-item-description-<?php echo $item_id; ?>">
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:400` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -400 +400 @@
+                        // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                         <textarea id="edit-menu-item-description-<?php echo $item_id; ?>"
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:416` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -416 +416 @@
+                    // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                     <a class="item-delete submitdelete deletion" id="delete-<?php echo $item_id; ?>" href="<?php
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:427` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -427 +427 @@
+                        // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                         class="item-cancel submitcancel" id="cancel-<?php echo $item_id; ?>"
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:429` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -429 +429 @@
+                        // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                         ?>#menu-item-settings-<?php echo $item_id; ?>"><?php _e('Cancel'); ?></a>
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:432` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -432 +432 @@
+                // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                 <input class="menu-item-data-db-id" type="hidden" name="menu-item-db-id[<?php echo $item_id; ?>]"
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:433` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -433 +433 @@
+                       // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                        value="<?php echo $item_id; ?>"/>
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:435` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -435 +435 @@
+                       // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                        name="menu-item-object-id[<?php echo $item_id; ?>]"
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:437` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -437 +437 @@
+                // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                 <input class="menu-item-data-object" type="hidden" name="menu-item-object[<?php echo $item_id; ?>]"
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:440` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -440 +440 @@
+                       // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                        name="menu-item-parent-id[<?php echo $item_id; ?>]"
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:442` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -442 +442 @@
+                // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                 <input class="menu-item-data-position" type="hidden" name="menu-item-position[<?php echo $item_id; ?>]"
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:444` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -444 +444 @@
+                // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                 <input class="menu-item-data-type" type="hidden" name="menu-item-type[<?php echo $item_id; ?>]"
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:519` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -519 +519 @@
+        // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
         <li id="menu-item-<?php echo $item_id; ?>" class="<?php echo implode(' ', $classes); ?>">
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:554` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -554 +554 @@
+						// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 						<a class="item-edit" id="edit-<?php echo $item_id; ?>"
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:562` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -562 +562 @@
+            // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
             <div class="menu-item-settings" id="menu-item-settings-<?php echo $item_id; ?>">
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:565` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -565 +565 @@
+                        // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                         <label for="edit-menu-item-url-<?php echo $item_id; ?>">
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:567` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -567 +567 @@
+                            // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                             <input type="text" id="edit-menu-item-url-<?php echo $item_id; ?>"
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:568` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -568 +568 @@
+                                   // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                                    class="widefat code edit-menu-item-url" name="menu-item-url[<?php echo $item_id; ?>]"
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:574` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -574 +574 @@
+                    // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                     <label for="edit-menu-item-title-<?php echo $item_id; ?>">
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:576` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -576 +576 @@
+                        // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="text" id="edit-menu-item-title-<?php echo $item_id; ?>"
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:577` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -577 +577 @@
+                               // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                                class="widefat edit-menu-item-title" name="menu-item-title[<?php echo $item_id; ?>]"
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:583` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -583 +583 @@
+                    // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                     <label for="edit-menu-item-attr-title-<?php echo $item_id; ?>">
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:585` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -585 +585 @@
+                        // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="text" id="edit-menu-item-attr-title-<?php echo $item_id; ?>"
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:587` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -587 +587 @@
+                               // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                                name="menu-item-attr-title[<?php echo $item_id; ?>]"
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:593` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -593 +593 @@
+                    // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                     <label for="edit-menu-item-target-<?php echo $item_id; ?>">
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:594` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -594 +594 @@
+                        // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="checkbox" id="edit-menu-item-target-<?php echo $item_id; ?>" value="_blank"
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:595` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -595 +595 @@
+                               // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                                name="menu-item-target[<?php echo $item_id; ?>]"<?php checked($item->target, '_blank'); ?> />
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:601` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -601 +601 @@
+                    // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                     <label for="edit-menu-item-classes-<?php echo $item_id; ?>">
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:603` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -603 +603 @@
+                        // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="text" id="edit-menu-item-classes-<?php echo $item_id; ?>"
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:605` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -605 +605 @@
+                               // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                                name="menu-item-classes[<?php echo $item_id; ?>]"
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:611` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -611 +611 @@
+                    // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                     <label for="edit-menu-item-xfn-<?php echo $item_id; ?>">
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:613` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -613 +613 @@
+                        // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="text" id="edit-menu-item-xfn-<?php echo $item_id; ?>"
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:614` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -614 +614 @@
+                               // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                                class="widefat code edit-menu-item-xfn" name="menu-item-xfn[<?php echo $item_id; ?>]"
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:620` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -620 +620 @@
+                    // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                     <label for="edit-menu-item-description-<?php echo $item_id; ?>">
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:622` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -622 +622 @@
+                        // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                         <textarea id="edit-menu-item-description-<?php echo $item_id; ?>"
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:651` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -651 +651 @@
+                    // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                     <a class="item-delete submitdelete deletion" id="delete-<?php echo $item_id; ?>" href="<?php
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:662` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -662 +662 @@
+                        // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                         class="item-cancel submitcancel hide-if-no-js" id="cancel-<?php echo $item_id; ?>"
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:664` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -664 +664 @@
+                        // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                         ?>#menu-item-settings-<?php echo $item_id; ?>"><?php _e('Cancel'); ?></a>
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:667` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -667 +667 @@
+                // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                 <input class="menu-item-data-db-id" type="hidden" name="menu-item-db-id[<?php echo $item_id; ?>]"
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:668` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -668 +668 @@
+                       // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                        value="<?php echo $item_id; ?>"/>
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:670` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -670 +670 @@
+                       // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                        name="menu-item-object-id[<?php echo $item_id; ?>]"
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:672` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -672 +672 @@
+                // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                 <input class="menu-item-data-object" type="hidden" name="menu-item-object[<?php echo $item_id; ?>]"
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:675` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -675 +675 @@
+                       // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                        name="menu-item-parent-id[<?php echo $item_id; ?>]"
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:677` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -677 +677 @@
+                // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                 <input class="menu-item-data-position" type="hidden" name="menu-item-position[<?php echo $item_id; ?>]"
```

### ⚪ XSS — `models/Nav-Menu-Edit-Walker.php:679` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -679 +679 @@
+                // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                 <input class="menu-item-data-type" type="hidden" name="menu-item-type[<?php echo $item_id; ?>]"
```

### 🟣 BROKEN_ACCESS_CONTROL — `gecka-submenu.class.php:25` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gecka_submenu_dismiss_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax dismiss_notice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `widgets/Custom-menu.php:204` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=AJAX-AUTH,FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `models/Nav-Menu-Edit-Walker.php:181` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -181 +181 @@
+                                  // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                                   name="menu-item-description[<?php echo $item_id; ?>]"><?php echo esc_html($item->description); ?></textarea>
```

### ⚫ XSS — `models/Nav-Menu-Edit-Walker.php:402` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -402 +402 @@
+                                  // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                                   name="menu-item-description[<?php echo $item_id; ?>]"><?php echo esc_html($item->description); // textarea_escaped ?></textarea>
```

### ⚫ XSS — `models/Nav-Menu-Edit-Walker.php:428` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -428 +428 @@
+                        // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                         href="<?php echo esc_url(add_query_arg(array('edit-menu-item' => $item_id, 'cancel' => time()), remove_query_arg($removed_args, admin_url('nav-menus.php'))));
```

### ⚫ XSS — `models/Nav-Menu-Edit-Walker.php:624` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -624 +624 @@
+                                  // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                                   name="menu-item-description[<?php echo $item_id; ?>]"><?php echo esc_html($item->description); // textarea_escaped ?></textarea>
```

### ⚫ XSS — `models/Nav-Menu-Edit-Walker.php:663` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/models/Nav-Menu-Edit-Walker.php
+++ b/models/Nav-Menu-Edit-Walker.php
@@ -663 +663 @@
+                        // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                         href="<?php echo esc_url(add_query_arg(array('edit-menu-item' => $item_id, 'cancel' => time()), admin_url('nav-menus.php')));
```

---

```
======================================
Round Summary

Target:          gecka-submenu
Version:         0.7.3
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      105  FalsePositives(x-verified): 5
Root Cause:      echo (isset($_GET['edit-menu-item']) && $item_id == $_GET['edit-menu-item']) ? a
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
