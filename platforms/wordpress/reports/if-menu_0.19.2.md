# Vulnerability Scan Report — `if-menu` v0.19.2

- Generated: 2026-07-23 03:25:54Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `716c29704c3d891cdc3f41eb238302abafb17939eaf650ab7c4f0c8160412439`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| 🟢 likely_true_positive_dataflow | 2 |
| ⚪ needs_review | 28 |
| ⚫ likely_false_positive | 50 |

## Findings (candidates / confirmed)

### 🟠 XSS — `src/if-menu-nav-menu-4.5.php:123` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu-4.5.php
+++ b/src/if-menu-nav-menu-4.5.php
@@ -123 +123 @@
+              // FIX: esc_html( $_GET['edit-menu-item'] )   /* or esc_attr / wp_kses_post depending on context */
               echo ( isset( $_GET['edit-menu-item'] ) && $item_id == $_GET['edit-menu-item'] ) ? admin_url( 'nav-menus.php' ) : add_query_arg( 'edit-menu-item', $item_id, remove_query_arg( $removed_args, admin_url( 'nav-menus.php#menu-item-settings-' . $item_id ) ) );
```

### 🟠 XSS — `src/if-menu-nav-menu-4.7.php:115` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu-4.7.php
+++ b/src/if-menu-nav-menu-4.7.php
@@ -115 +115 @@
+              // FIX: esc_html( $_GET['edit-menu-item'] )   /* or esc_attr / wp_kses_post depending on context */
               echo ( isset( $_GET['edit-menu-item'] ) && $item_id == $_GET['edit-menu-item'] ) ? admin_url( 'nav-menus.php' ) : add_query_arg( 'edit-menu-item', $item_id, remove_query_arg( $removed_args, admin_url( 'nav-menus.php#menu-item-settings-' . $item_id ) ) );
```

### 🟠 XSS — `src/if-menu-nav-menu.php:119` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu.php
+++ b/src/if-menu-nav-menu.php
@@ -119 +119 @@
+                            // FIX: esc_html( $_GET['edit-menu-item'] )   /* or esc_attr / wp_kses_post depending on context */
                             echo ( isset( $_GET['edit-menu-item'] ) && $item_id == $_GET['edit-menu-item'] ) ? admin_url( 'nav-menus.php' ) : add_query_arg( 'edit-menu-item', $item_id, remove_query_arg( $removed_args, admin_url( 'nav-menus.php#menu-item-settings-' . $item_id ) ) );
```

### 🟢 RCE — `if-menu.php:112` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [second-order stored->read]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/if-menu.php
+++ b/if-menu.php
@@ -112 +112 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $conditionResult ) + allowlist
 $conditionResult = call_user_func_array($condition['condition'], $params);
```

### 🟢 XSS — `if-menu.php:276` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches printf

**Suggested fix (diff):**

```diff
--- a/if-menu.php
+++ b/if-menu.php
@@ -276 +276 @@
+// FIX: esc_html( $conditionTypes[0] )   /* or esc_attr / wp_kses_post depending on context */
 printf( __( '%s if %s', 'if-menu' ), $conditionTypes[0], $rules[$conditions[0]]['name'] );
```

### ⚪ XSS — `src/if-menu-nav-menu-4.5.php:81` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu-4.5.php
+++ b/src/if-menu-nav-menu-4.5.php
@@ -81 +81 @@
+    // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
     <li id="menu-item-<?php echo $item_id; ?>" class="<?php echo implode(' ', $classes ); ?>">
```

### ⚪ XSS — `src/if-menu-nav-menu-4.5.php:122` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu-4.5.php
+++ b/src/if-menu-nav-menu-4.5.php
@@ -122 +122 @@
+            // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
             <a class="item-edit" id="edit-<?php echo $item_id; ?>" href="<?php
```

### ⚪ XSS — `src/if-menu-nav-menu-4.5.php:129` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu-4.5.php
+++ b/src/if-menu-nav-menu-4.5.php
@@ -129 +129 @@
+      // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
       <div class="menu-item-settings wp-clearfix" id="menu-item-settings-<?php echo $item_id; ?>">
```

### ⚪ XSS — `src/if-menu-nav-menu-4.5.php:132` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu-4.5.php
+++ b/src/if-menu-nav-menu-4.5.php
@@ -132 +132 @@
+            // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
             <label for="edit-menu-item-url-<?php echo $item_id; ?>">
```

### ⚪ XSS — `src/if-menu-nav-menu-4.5.php:139` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu-4.5.php
+++ b/src/if-menu-nav-menu-4.5.php
@@ -139 +139 @@
+          // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
           <label for="edit-menu-item-title-<?php echo $item_id; ?>">
```

### ⚪ XSS — `src/if-menu-nav-menu-4.5.php:145` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu-4.5.php
+++ b/src/if-menu-nav-menu-4.5.php
@@ -145 +145 @@
+          // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
           <label for="edit-menu-item-attr-title-<?php echo $item_id; ?>">
```

### ⚪ XSS — `src/if-menu-nav-menu-4.5.php:151` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu-4.5.php
+++ b/src/if-menu-nav-menu-4.5.php
@@ -151 +151 @@
+          // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
           <label for="edit-menu-item-target-<?php echo $item_id; ?>">
```

### ⚪ XSS — `src/if-menu-nav-menu-4.5.php:152` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu-4.5.php
+++ b/src/if-menu-nav-menu-4.5.php
@@ -152 +152 @@
+            // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
             <input type="checkbox" id="edit-menu-item-target-<?php echo $item_id; ?>" value="_blank" name="menu-item-target[<?php echo $item_id; ?>]"<?php checked( $item->target, '_blank' ); ?> />
```

### ⚪ XSS — `src/if-menu-nav-menu-4.5.php:157` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu-4.5.php
+++ b/src/if-menu-nav-menu-4.5.php
@@ -157 +157 @@
+          // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
           <label for="edit-menu-item-classes-<?php echo $item_id; ?>">
```

### ⚪ XSS — `src/if-menu-nav-menu-4.5.php:163` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu-4.5.php
+++ b/src/if-menu-nav-menu-4.5.php
@@ -163 +163 @@
+          // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
           <label for="edit-menu-item-xfn-<?php echo $item_id; ?>">
```

### ⚪ XSS — `src/if-menu-nav-menu-4.5.php:169` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu-4.5.php
+++ b/src/if-menu-nav-menu-4.5.php
@@ -169 +169 @@
+          // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
           <label for="edit-menu-item-description-<?php echo $item_id; ?>">
```

### ⚪ XSS — `src/if-menu-nav-menu-4.5.php:199` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu-4.5.php
+++ b/src/if-menu-nav-menu-4.5.php
@@ -199 +199 @@
+          // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
           <a class="item-delete submitdelete deletion" id="delete-<?php echo $item_id; ?>" href="<?php
```

### ⚪ XSS — `src/if-menu-nav-menu-4.5.php:210` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu-4.5.php
+++ b/src/if-menu-nav-menu-4.5.php
@@ -210 +210 @@
+            // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
             ?>#menu-item-settings-<?php echo $item_id; ?>"><?php _e('Cancel'); ?></a>
```

### ⚪ XSS — `src/if-menu-nav-menu-4.5.php:213` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu-4.5.php
+++ b/src/if-menu-nav-menu-4.5.php
@@ -213 +213 @@
+        // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
         <input class="menu-item-data-db-id" type="hidden" name="menu-item-db-id[<?php echo $item_id; ?>]" value="<?php echo $item_id; ?>" />
```

### ⚪ XSS — `src/if-menu-nav-menu-4.7.php:73` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu-4.7.php
+++ b/src/if-menu-nav-menu-4.7.php
@@ -73 +73 @@
+    // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
     <li id="menu-item-<?php echo $item_id; ?>" class="<?php echo implode(' ', $classes ); ?>">
```

### ⚪ XSS — `src/if-menu-nav-menu-4.7.php:114` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu-4.7.php
+++ b/src/if-menu-nav-menu-4.7.php
@@ -114 +114 @@
+            // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
             <a class="item-edit" id="edit-<?php echo $item_id; ?>" href="<?php
```

### ⚪ XSS — `src/if-menu-nav-menu-4.7.php:121` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu-4.7.php
+++ b/src/if-menu-nav-menu-4.7.php
@@ -121 +121 @@
+      // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
       <div class="menu-item-settings wp-clearfix" id="menu-item-settings-<?php echo $item_id; ?>">
```

### ⚪ XSS — `src/if-menu-nav-menu-4.7.php:124` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu-4.7.php
+++ b/src/if-menu-nav-menu-4.7.php
@@ -124 +124 @@
+            // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
             <label for="edit-menu-item-url-<?php echo $item_id; ?>">
```

### ⚪ XSS — `src/if-menu-nav-menu-4.7.php:131` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu-4.7.php
+++ b/src/if-menu-nav-menu-4.7.php
@@ -131 +131 @@
+          // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
           <label for="edit-menu-item-title-<?php echo $item_id; ?>">
```

### ⚪ XSS — `src/if-menu-nav-menu-4.7.php:137` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu-4.7.php
+++ b/src/if-menu-nav-menu-4.7.php
@@ -137 +137 @@
+          // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
           <label for="edit-menu-item-attr-title-<?php echo $item_id; ?>">
```

### ⚪ XSS — `src/if-menu-nav-menu-4.7.php:143` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu-4.7.php
+++ b/src/if-menu-nav-menu-4.7.php
@@ -143 +143 @@
+          // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
           <label for="edit-menu-item-target-<?php echo $item_id; ?>">
```

### ⚪ XSS — `src/if-menu-nav-menu-4.7.php:144` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu-4.7.php
+++ b/src/if-menu-nav-menu-4.7.php
@@ -144 +144 @@
+            // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
             <input type="checkbox" id="edit-menu-item-target-<?php echo $item_id; ?>" value="_blank" name="menu-item-target[<?php echo $item_id; ?>]"<?php checked( $item->target, '_blank' ); ?> />
```

### ⚪ XSS — `src/if-menu-nav-menu-4.7.php:149` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu-4.7.php
+++ b/src/if-menu-nav-menu-4.7.php
@@ -149 +149 @@
+          // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
           <label for="edit-menu-item-classes-<?php echo $item_id; ?>">
```

### ⚪ XSS — `src/if-menu-nav-menu-4.7.php:155` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu-4.7.php
+++ b/src/if-menu-nav-menu-4.7.php
@@ -155 +155 @@
+          // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
           <label for="edit-menu-item-xfn-<?php echo $item_id; ?>">
```

### ⚪ XSS — `src/if-menu-nav-menu-4.7.php:161` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu-4.7.php
+++ b/src/if-menu-nav-menu-4.7.php
@@ -161 +161 @@
+          // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
           <label for="edit-menu-item-description-<?php echo $item_id; ?>">
```

### ⚪ XSS — `src/if-menu-nav-menu-4.7.php:189` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu-4.7.php
+++ b/src/if-menu-nav-menu-4.7.php
@@ -189 +189 @@
+          // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
           <a class="item-delete submitdelete deletion" id="delete-<?php echo $item_id; ?>" href="<?php
```

### ⚪ XSS — `src/if-menu-nav-menu-4.7.php:200` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu-4.7.php
+++ b/src/if-menu-nav-menu-4.7.php
@@ -200 +200 @@
+            // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
             ?>#menu-item-settings-<?php echo $item_id; ?>"><?php _e('Cancel'); ?></a>
```

### ⚪ XSS — `src/if-menu-nav-menu-4.7.php:203` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu-4.7.php
+++ b/src/if-menu-nav-menu-4.7.php
@@ -203 +203 @@
+        // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
         <input class="menu-item-data-db-id" type="hidden" name="menu-item-db-id[<?php echo $item_id; ?>]" value="<?php echo $item_id; ?>" />
```

## Cross-verified false positives

### ⚫ XSS — `src/if-menu-nav-menu-4.5.php:134` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu-4.5.php
+++ b/src/if-menu-nav-menu-4.5.php
@@ -134 +134 @@
+              // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
               <input type="text" id="edit-menu-item-url-<?php echo $item_id; ?>" class="widefat code edit-menu-item-url" name="menu-item-url[<?php echo $item_id; ?>]" value="<?php echo esc_attr( $item->url ); ?>" />
```

### ⚫ XSS — `src/if-menu-nav-menu-4.5.php:141` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu-4.5.php
+++ b/src/if-menu-nav-menu-4.5.php
@@ -141 +141 @@
+            // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
             <input type="text" id="edit-menu-item-title-<?php echo $item_id; ?>" class="widefat edit-menu-item-title" name="menu-item-title[<?php echo $item_id; ?>]" value="<?php echo esc_attr( $item->title ); ?>" />
```

### ⚫ XSS — `src/if-menu-nav-menu-4.5.php:147` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu-4.5.php
+++ b/src/if-menu-nav-menu-4.5.php
@@ -147 +147 @@
+            // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
             <input type="text" id="edit-menu-item-attr-title-<?php echo $item_id; ?>" class="widefat edit-menu-item-attr-title" name="menu-item-attr-title[<?php echo $item_id; ?>]" value="<?php echo esc_attr( $item->post_excerpt ); ?>" />
```

### ⚫ XSS — `src/if-menu-nav-menu-4.5.php:159` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu-4.5.php
+++ b/src/if-menu-nav-menu-4.5.php
@@ -159 +159 @@
+            // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
             <input type="text" id="edit-menu-item-classes-<?php echo $item_id; ?>" class="widefat code edit-menu-item-classes" name="menu-item-classes[<?php echo $item_id; ?>]" value="<?php echo esc_attr( implode(' ', $item->classes ) ); ?>" />
```

### ⚫ XSS — `src/if-menu-nav-menu-4.5.php:165` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu-4.5.php
+++ b/src/if-menu-nav-menu-4.5.php
@@ -165 +165 @@
+            // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
             <input type="text" id="edit-menu-item-xfn-<?php echo $item_id; ?>" class="widefat code edit-menu-item-xfn" name="menu-item-xfn[<?php echo $item_id; ?>]" value="<?php echo esc_attr( $item->xfn ); ?>" />
```

### ⚫ XSS — `src/if-menu-nav-menu-4.5.php:171` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu-4.5.php
+++ b/src/if-menu-nav-menu-4.5.php
@@ -171 +171 @@
+            // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
             <textarea id="edit-menu-item-description-<?php echo $item_id; ?>" class="widefat edit-menu-item-description" rows="3" cols="20" name="menu-item-description[<?php echo $item_id; ?>]"><?php echo esc_html( $item->description ); // textarea_escaped ?></textarea>
```

### ⚫ XSS — `src/if-menu-nav-menu-4.5.php:209` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu-4.5.php
+++ b/src/if-menu-nav-menu-4.5.php
@@ -209 +209 @@
+          // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
           ); ?>"><?php _e( 'Remove' ); ?></a> <span class="meta-sep hide-if-no-js"> | </span> <a class="item-cancel submitcancel hide-if-no-js" id="cancel-<?php echo $item_id; ?>" href="<?php echo esc_url( add_query_arg( array( 'edit-menu-item' => $item_id, 'cancel' => time() ), admin_url( 'nav-menus.php' ) ) );
```

### ⚫ XSS — `src/if-menu-nav-menu-4.5.php:214` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu-4.5.php
+++ b/src/if-menu-nav-menu-4.5.php
@@ -214 +214 @@
+        // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
         <input class="menu-item-data-object-id" type="hidden" name="menu-item-object-id[<?php echo $item_id; ?>]" value="<?php echo esc_attr( $item->object_id ); ?>" />
```

### ⚫ XSS — `src/if-menu-nav-menu-4.5.php:215` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu-4.5.php
+++ b/src/if-menu-nav-menu-4.5.php
@@ -215 +215 @@
+        // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
         <input class="menu-item-data-object" type="hidden" name="menu-item-object[<?php echo $item_id; ?>]" value="<?php echo esc_attr( $item->object ); ?>" />
```

### ⚫ XSS — `src/if-menu-nav-menu-4.5.php:216` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu-4.5.php
+++ b/src/if-menu-nav-menu-4.5.php
@@ -216 +216 @@
+        // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
         <input class="menu-item-data-parent-id" type="hidden" name="menu-item-parent-id[<?php echo $item_id; ?>]" value="<?php echo esc_attr( $item->menu_item_parent ); ?>" />
```

### ⚫ XSS — `src/if-menu-nav-menu-4.5.php:217` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu-4.5.php
+++ b/src/if-menu-nav-menu-4.5.php
@@ -217 +217 @@
+        // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
         <input class="menu-item-data-position" type="hidden" name="menu-item-position[<?php echo $item_id; ?>]" value="<?php echo esc_attr( $item->menu_order ); ?>" />
```

### ⚫ XSS — `src/if-menu-nav-menu-4.5.php:218` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu-4.5.php
+++ b/src/if-menu-nav-menu-4.5.php
@@ -218 +218 @@
+        // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
         <input class="menu-item-data-type" type="hidden" name="menu-item-type[<?php echo $item_id; ?>]" value="<?php echo esc_attr( $item->type ); ?>" />
```

### ⚫ XSS — `src/if-menu-nav-menu-4.7.php:126` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu-4.7.php
+++ b/src/if-menu-nav-menu-4.7.php
@@ -126 +126 @@
+              // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
               <input type="text" id="edit-menu-item-url-<?php echo $item_id; ?>" class="widefat code edit-menu-item-url" name="menu-item-url[<?php echo $item_id; ?>]" value="<?php echo esc_attr( $item->url ); ?>" />
```

### ⚫ XSS — `src/if-menu-nav-menu-4.7.php:133` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu-4.7.php
+++ b/src/if-menu-nav-menu-4.7.php
@@ -133 +133 @@
+            // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
             <input type="text" id="edit-menu-item-title-<?php echo $item_id; ?>" class="widefat edit-menu-item-title" name="menu-item-title[<?php echo $item_id; ?>]" value="<?php echo esc_attr( $item->title ); ?>" />
```

### ⚫ XSS — `src/if-menu-nav-menu-4.7.php:139` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu-4.7.php
+++ b/src/if-menu-nav-menu-4.7.php
@@ -139 +139 @@
+            // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
             <input type="text" id="edit-menu-item-attr-title-<?php echo $item_id; ?>" class="widefat edit-menu-item-attr-title" name="menu-item-attr-title[<?php echo $item_id; ?>]" value="<?php echo esc_attr( $item->post_excerpt ); ?>" />
```

### ⚫ XSS — `src/if-menu-nav-menu-4.7.php:151` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu-4.7.php
+++ b/src/if-menu-nav-menu-4.7.php
@@ -151 +151 @@
+            // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
             <input type="text" id="edit-menu-item-classes-<?php echo $item_id; ?>" class="widefat code edit-menu-item-classes" name="menu-item-classes[<?php echo $item_id; ?>]" value="<?php echo esc_attr( implode(' ', $item->classes ) ); ?>" />
```

### ⚫ XSS — `src/if-menu-nav-menu-4.7.php:157` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu-4.7.php
+++ b/src/if-menu-nav-menu-4.7.php
@@ -157 +157 @@
+            // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
             <input type="text" id="edit-menu-item-xfn-<?php echo $item_id; ?>" class="widefat code edit-menu-item-xfn" name="menu-item-xfn[<?php echo $item_id; ?>]" value="<?php echo esc_attr( $item->xfn ); ?>" />
```

### ⚫ XSS — `src/if-menu-nav-menu-4.7.php:163` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu-4.7.php
+++ b/src/if-menu-nav-menu-4.7.php
@@ -163 +163 @@
+            // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
             <textarea id="edit-menu-item-description-<?php echo $item_id; ?>" class="widefat edit-menu-item-description" rows="3" cols="20" name="menu-item-description[<?php echo $item_id; ?>]"><?php echo esc_html( $item->description ); // textarea_escaped ?></textarea>
```

### ⚫ XSS — `src/if-menu-nav-menu-4.7.php:199` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu-4.7.php
+++ b/src/if-menu-nav-menu-4.7.php
@@ -199 +199 @@
+          // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
           ); ?>"><?php _e( 'Remove' ); ?></a> <span class="meta-sep hide-if-no-js"> | </span> <a class="item-cancel submitcancel hide-if-no-js" id="cancel-<?php echo $item_id; ?>" href="<?php echo esc_url( add_query_arg( array( 'edit-menu-item' => $item_id, 'cancel' => time() ), admin_url( 'nav-menus.php' ) ) );
```

### ⚫ XSS — `src/if-menu-nav-menu-4.7.php:204` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu-4.7.php
+++ b/src/if-menu-nav-menu-4.7.php
@@ -204 +204 @@
+        // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
         <input class="menu-item-data-object-id" type="hidden" name="menu-item-object-id[<?php echo $item_id; ?>]" value="<?php echo esc_attr( $item->object_id ); ?>" />
```

### ⚫ XSS — `src/if-menu-nav-menu-4.7.php:205` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu-4.7.php
+++ b/src/if-menu-nav-menu-4.7.php
@@ -205 +205 @@
+        // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
         <input class="menu-item-data-object" type="hidden" name="menu-item-object[<?php echo $item_id; ?>]" value="<?php echo esc_attr( $item->object ); ?>" />
```

### ⚫ XSS — `src/if-menu-nav-menu-4.7.php:206` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu-4.7.php
+++ b/src/if-menu-nav-menu-4.7.php
@@ -206 +206 @@
+        // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
         <input class="menu-item-data-parent-id" type="hidden" name="menu-item-parent-id[<?php echo $item_id; ?>]" value="<?php echo esc_attr( $item->menu_item_parent ); ?>" />
```

### ⚫ XSS — `src/if-menu-nav-menu-4.7.php:207` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu-4.7.php
+++ b/src/if-menu-nav-menu-4.7.php
@@ -207 +207 @@
+        // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
         <input class="menu-item-data-position" type="hidden" name="menu-item-position[<?php echo $item_id; ?>]" value="<?php echo esc_attr( $item->menu_order ); ?>" />
```

### ⚫ XSS — `src/if-menu-nav-menu-4.7.php:208` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu-4.7.php
+++ b/src/if-menu-nav-menu-4.7.php
@@ -208 +208 @@
+        // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
         <input class="menu-item-data-type" type="hidden" name="menu-item-type[<?php echo $item_id; ?>]" value="<?php echo esc_attr( $item->type ); ?>" />
```

### ⚫ XSS — `src/if-menu-nav-menu.php:76` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu.php
+++ b/src/if-menu-nav-menu.php
@@ -76 +76 @@
+        // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
         <li id="menu-item-<?php echo esc_attr( $item_id ); ?>" class="<?php echo esc_attr( implode(' ', $classes ) ); ?>">
```

### ⚫ XSS — `src/if-menu-nav-menu.php:118` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu.php
+++ b/src/if-menu-nav-menu.php
@@ -118 +118 @@
+                        // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                         <a class="item-edit" id="edit-<?php echo esc_attr( $item_id ); ?>" title="<?php esc_attr_e('Edit Menu Item'); ?>" href="<?php
```

### ⚫ XSS — `src/if-menu-nav-menu.php:125` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu.php
+++ b/src/if-menu-nav-menu.php
@@ -125 +125 @@
+            // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
             <div class="menu-item-settings" id="menu-item-settings-<?php echo esc_attr( $item_id ); ?>">
```

### ⚫ XSS — `src/if-menu-nav-menu.php:128` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu.php
+++ b/src/if-menu-nav-menu.php
@@ -128 +128 @@
+                        // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                         <label for="edit-menu-item-url-<?php echo esc_attr( $item_id ); ?>">
```

### ⚫ XSS — `src/if-menu-nav-menu.php:130` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu.php
+++ b/src/if-menu-nav-menu.php
@@ -130 +130 @@
+                            // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                             <input type="text" id="edit-menu-item-url-<?php echo esc_attr( $item_id ); ?>" class="widefat code edit-menu-item-url" name="menu-item-url[<?php echo esc_attr( $item_id ); ?>]" value="<?php echo esc_attr( $item->url ); ?>" />
```

### ⚫ XSS — `src/if-menu-nav-menu.php:135` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu.php
+++ b/src/if-menu-nav-menu.php
@@ -135 +135 @@
+                    // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                     <label for="edit-menu-item-title-<?php echo esc_attr( $item_id ); ?>">
```

### ⚫ XSS — `src/if-menu-nav-menu.php:137` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu.php
+++ b/src/if-menu-nav-menu.php
@@ -137 +137 @@
+                        // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="text" id="edit-menu-item-title-<?php echo esc( $item_id ); ?>" class="widefat edit-menu-item-title" name="menu-item-title[<?php echo esc_attr( $item_id ); ?>]" value="<?php echo esc_attr( $item->title ); ?>" />
```

### ⚫ XSS — `src/if-menu-nav-menu.php:141` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu.php
+++ b/src/if-menu-nav-menu.php
@@ -141 +141 @@
+                    // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                     <label for="edit-menu-item-attr-title-<?php echo esc_attr($item_id); ?>">
```

### ⚫ XSS — `src/if-menu-nav-menu.php:143` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu.php
+++ b/src/if-menu-nav-menu.php
@@ -143 +143 @@
+                        // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="text" id="edit-menu-item-attr-title-<?php echo esc_attr($item_id); ?>" class="widefat edit-menu-item-attr-title" name="menu-item-attr-title[<?php echo esc_attr( $item_id ); ?>]" value="<?php echo esc_attr( $item->post_excerpt ); ?>" />
```

### ⚫ XSS — `src/if-menu-nav-menu.php:147` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu.php
+++ b/src/if-menu-nav-menu.php
@@ -147 +147 @@
+                    // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                     <label for="edit-menu-item-target-<?php echo esc_attr($item_id); ?>">
```

### ⚫ XSS — `src/if-menu-nav-menu.php:148` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu.php
+++ b/src/if-menu-nav-menu.php
@@ -148 +148 @@
+                        // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="checkbox" id="edit-menu-item-target-<?php echo esc_attr( $item_id ); ?>" value="_blank" name="menu-item-target[<?php echo esc_attr( $item_id ); ?>]"<?php checked( $item->target, '_blank' ); ?> />
```

### ⚫ XSS — `src/if-menu-nav-menu.php:153` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu.php
+++ b/src/if-menu-nav-menu.php
@@ -153 +153 @@
+                    // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                     <label for="edit-menu-item-classes-<?php echo esc_attr( $item_id ); ?>">
```

### ⚫ XSS — `src/if-menu-nav-menu.php:155` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu.php
+++ b/src/if-menu-nav-menu.php
@@ -155 +155 @@
+                        // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="text" id="edit-menu-item-classes-<?php echo esc_attr( $item_id ); ?>" class="widefat code edit-menu-item-classes" name="menu-item-classes[<?php echo esc_attr( $item_id ); ?>]" value="<?php echo esc_attr( implode(' ', $item->classes ) ); ?>" />
```

### ⚫ XSS — `src/if-menu-nav-menu.php:159` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu.php
+++ b/src/if-menu-nav-menu.php
@@ -159 +159 @@
+                    // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                     <label for="edit-menu-item-xfn-<?php echo esc_attr( $item_id ); ?>">
```

### ⚫ XSS — `src/if-menu-nav-menu.php:161` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu.php
+++ b/src/if-menu-nav-menu.php
@@ -161 +161 @@
+                        // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="text" id="edit-menu-item-xfn-<?php echo esc_attr( $item_id ); ?>" class="widefat code edit-menu-item-xfn" name="menu-item-xfn[<?php echo esc_attr( $item_id ); ?>]" value="<?php echo esc_attr( $item->xfn ); ?>" />
```

### ⚫ XSS — `src/if-menu-nav-menu.php:165` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu.php
+++ b/src/if-menu-nav-menu.php
@@ -165 +165 @@
+                    // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                     <label for="edit-menu-item-description-<?php echo esc_attr( $item_id ); ?>">
```

### ⚫ XSS — `src/if-menu-nav-menu.php:167` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu.php
+++ b/src/if-menu-nav-menu.php
@@ -167 +167 @@
+                        // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                         <textarea id="edit-menu-item-description-<?php echo esc_attr( $item_id ); ?>" class="widefat edit-menu-item-description" rows="3" cols="20" name="menu-item-description[<?php echo esc_attr( $item_id ); ?>]"><?php echo esc_html( $item->description ); // textarea_escaped ?></textarea>
```

### ⚫ XSS — `src/if-menu-nav-menu.php:195` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu.php
+++ b/src/if-menu-nav-menu.php
@@ -195 +195 @@
+                    // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                     <a class="item-delete submitdelete deletion" id="delete-<?php echo esc_attr( $item_id ); ?>" href="<?php
```

### ⚫ XSS — `src/if-menu-nav-menu.php:205` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu.php
+++ b/src/if-menu-nav-menu.php
@@ -205 +205 @@
+                    // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                     ) ); ?>"><?php esc_html_e( 'Remove' ); ?></a> <span class="meta-sep hide-if-no-js"> | </span> <a class="item-cancel submitcancel hide-if-no-js" id="cancel-<?php echo esc_attr( $item_id ); ?>" href="<?php echo esc_url( add_query_arg( array( 'edit-menu-item' => $item_id, 'cancel' => time() ), admin_url( 'nav-menus.php' ) ) );
```

### ⚫ XSS — `src/if-menu-nav-menu.php:206` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu.php
+++ b/src/if-menu-nav-menu.php
@@ -206 +206 @@
+                        // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                         ?>#menu-item-settings-<?php echo esc_attr( $item_id ); ?>"><?php esc_html_e('Cancel'); ?></a>
```

### ⚫ XSS — `src/if-menu-nav-menu.php:209` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu.php
+++ b/src/if-menu-nav-menu.php
@@ -209 +209 @@
+                // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                 <input class="menu-item-data-db-id" type="hidden" name="menu-item-db-id[<?php echo esc_attr( $item_id ); ?>]" value="<?php echo esc_attr( $item_id ); ?>" />
```

### ⚫ XSS — `src/if-menu-nav-menu.php:210` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu.php
+++ b/src/if-menu-nav-menu.php
@@ -210 +210 @@
+                // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                 <input class="menu-item-data-object-id" type="hidden" name="menu-item-object-id[<?php echo esc_attr( $item_id ); ?>]" value="<?php echo esc_attr( $item->object_id ); ?>" />
```

### ⚫ XSS — `src/if-menu-nav-menu.php:211` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu.php
+++ b/src/if-menu-nav-menu.php
@@ -211 +211 @@
+                // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                 <input class="menu-item-data-object" type="hidden" name="menu-item-object[<?php echo esc_attr( $item_id ); ?>]" value="<?php echo esc_attr( $item->object ); ?>" />
```

### ⚫ XSS — `src/if-menu-nav-menu.php:212` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu.php
+++ b/src/if-menu-nav-menu.php
@@ -212 +212 @@
+                // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                 <input class="menu-item-data-parent-id" type="hidden" name="menu-item-parent-id[<?php echo esc_attr( $item_id ); ?>]" value="<?php echo esc_attr( $item->menu_item_parent ); ?>" />
```

### ⚫ XSS — `src/if-menu-nav-menu.php:213` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu.php
+++ b/src/if-menu-nav-menu.php
@@ -213 +213 @@
+                // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                 <input class="menu-item-data-position" type="hidden" name="menu-item-position[<?php echo esc_attr( $item_id ); ?>]" value="<?php echo esc_attr( $item->menu_order ); ?>" />
```

### ⚫ XSS — `src/if-menu-nav-menu.php:214` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/if-menu-nav-menu.php
+++ b/src/if-menu-nav-menu.php
@@ -214 +214 @@
+                // FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
                 <input class="menu-item-data-type" type="hidden" name="menu-item-type[<?php echo esc_attr( $item_id ); ?>]" value="<?php echo esc_attr( $item->type ); ?>" />
```

---

```
======================================
Round Summary

Target:          if-menu
Version:         0.19.2
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      33  FalsePositives(x-verified): 50
Root Cause:      echo ( isset( $_GET['edit-menu-item'] ) && $item_id == $_GET['edit-menu-item'] )
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
