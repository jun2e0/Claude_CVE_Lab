# Vulnerability Scan Report — `molongui-authorship` v5.2.9

- Generated: 2026-08-02 04:41:46Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `a366cd9196ffa6639a61dcb0e949fc6699b0a268e96a4e4fade6fa2d16cf8cdf`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 4 |
| 🟣 authz_review | 1 |
| ⚪ needs_review | 18 |
| ⚫ likely_false_positive | 6 |

## Findings (candidates / confirmed)

### 🟢 XSS — `includes/admin/admin-post.php:425` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/admin-post.php
+++ b/includes/admin/admin-post.php
@@ -425 +425 @@
+// FIX: esc_html( $output )   /* or esc_attr / wp_kses_post depending on context */
 echo $output;
```

### 🟢 XSS — `includes/admin/author-box-editor.php:202` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/author-box-editor.php
+++ b/includes/admin/author-box-editor.php
@@ -202 +202 @@
+// FIX: esc_html( $markup )   /* or esc_attr / wp_kses_post depending on context */
 echo $markup;
```

### 🔵 OPTIONS_WRITE — `common/modules/settings.php:118` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/common/modules/settings.php
+++ b/common/modules/settings.php
@@ -118 +118 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option( MOLONGUI_AUTHORSHIP_PREFIX.'_options', $options, true );
```

### 🔵 OPTIONS_WRITE — `includes/admin/admin-author.php:200` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/admin-author.php
+++ b/includes/admin/admin-author.php
@@ -200 +200 @@
+                // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                 update_option( 'molongui_authorship_add_author_input_'.get_current_user_id(), $_REQUEST, true );
```

### 🔵 OPTIONS_WRITE — `includes/admin/admin-author.php:234` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/admin-author.php
+++ b/includes/admin/admin-author.php
@@ -234 +234 @@
+                // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                 update_option( 'molongui_authorship_add_author_input_'.get_current_user_id(), $_REQUEST, true );
```

### 🔵 OPTIONS_WRITE — `includes/admin/author-box-editor.php:415` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/author-box-editor.php
+++ b/includes/admin/author-box-editor.php
@@ -415 +415 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option( MOLONGUI_AUTHORSHIP_PREFIX.'_options', $options, true );
```

### ⚪ OPTIONS_WRITE — `common/modules/settings.php:76` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/common/modules/settings.php
+++ b/common/modules/settings.php
@@ -76 +76 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( MOLONGUI_AUTHORSHIP_PREFIX.'_options', array_merge( $defaults, $options ), true );
```

### ⚪ DESERIALIZE — `common/modules/settings.php:90` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/common/modules/settings.php
+++ b/common/modules/settings.php
@@ -90 +90 @@
+            // FIX: json_decode($entries) OR unserialize($entries, ['allowed_classes' => false])
             foreach ( $entries as $entry ) $options[$entry['option_name']] = maybe_unserialize( $entry['option_value'] );
```

### ⚪ XSS — `includes/admin/author-box-editor.php:250` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin/author-box-editor.php
+++ b/includes/admin/author-box-editor.php
@@ -250 +250 @@
+                            // FIX: esc_html( $options['author_box_related_layout'] )   /* or esc_attr / wp_kses_post depending on context */
                             <div class="m-a-box-related" data-related-layout="<?php echo $options['author_box_related_layout']; ?>">
```

### ⚪ XSS — `includes/admin/author-box-editor.php:251` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin/author-box-editor.php
+++ b/includes/admin/author-box-editor.php
@@ -251 +251 @@
+                                // FIX: esc_html( $options['author_box_layout'] )   /* or esc_attr / wp_kses_post depending on context */
                                 <div class="m-a-box-item m-a-box-related-entries" <?php echo ( $options['author_box_layout'] == 'slim' ? 'style="display: none;"' : '' ); ?>>
```

### ⚪ XSS — `includes/admin/author-box-editor.php:285` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin/author-box-editor.php
+++ b/includes/admin/author-box-editor.php
@@ -285 +285 @@
+                                            // FIX: esc_html( $options['author_box_related_none'] )   /* or esc_attr / wp_kses_post depending on context */
                                             echo ' <span class="m-a-box-string-no-related-posts">'. ( $options['author_box_related_none'] ? $options['author_box_related_none'] : __( "This author does not have any more posts.", 'molongui-authorship' ) ).'</span>';
```

### ⚪ LFI — `includes/admin/author-box-editor.php:321` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin/author-box-editor.php
+++ b/includes/admin/author-box-editor.php
@@ -321 +321 @@
+                // FIX: use an allowlist; validate_file($options['author_box_related_layout']) and restrict to a known base dir
                 include MOLONGUI_AUTHORSHIP_DIR . 'views/author-box/related/html-'.$options['author_box_related_layout'].'.php';
```

### ⚪ XSS — `includes/admin/author-box-editor.php:759` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin/author-box-editor.php
+++ b/includes/admin/author-box-editor.php
@@ -759 +759 @@
+                // FIX: esc_html( $options[$prefix.'margin_top'] )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="text" placeholder="-" class="m-editor-spacing-input m-editor-margin-top"    value="<?php echo !empty( $options[$prefix.'margin_top'] ) ? $options[$prefix.'margin_top'] : ''; ?>"       id="<?php echo $prefix; ?>margin_top"    name="<?php echo $prefix; ?>margin_top"    title="margin-top">
```

### ⚪ XSS — `includes/admin/author-box-editor.php:760` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin/author-box-editor.php
+++ b/includes/admin/author-box-editor.php
@@ -760 +760 @@
+                // FIX: esc_html( $options[$prefix.'margin_right'] )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="text" placeholder="-" class="m-editor-spacing-input m-editor-margin-right"  value="<?php echo !empty( $options[$prefix.'margin_right'] ) ? $options[$prefix.'margin_right'] : ''; ?>"   id="<?php echo $prefix; ?>margin_right"  name="<?php echo $prefix; ?>margin_right"  title="margin-right">
```

### ⚪ XSS — `includes/admin/author-box-editor.php:761` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin/author-box-editor.php
+++ b/includes/admin/author-box-editor.php
@@ -761 +761 @@
+                // FIX: esc_html( $options[$prefix.'margin_bottom'] )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="text" placeholder="-" class="m-editor-spacing-input m-editor-margin-bottom" value="<?php echo !empty( $options[$prefix.'margin_bottom'] ) ? $options[$prefix.'margin_bottom'] : ''; ?>" id="<?php echo $prefix; ?>margin_bottom" name="<?php echo $prefix; ?>margin_bottom" title="margin-bottom">
```

### ⚪ XSS — `includes/admin/author-box-editor.php:762` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin/author-box-editor.php
+++ b/includes/admin/author-box-editor.php
@@ -762 +762 @@
+                // FIX: esc_html( $options[$prefix.'margin_left'] )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="text" placeholder="-" class="m-editor-spacing-input m-editor-margin-left"   value="<?php echo !empty( $options[$prefix.'margin_left'] ) ? $options[$prefix.'margin_left'] : ''; ?>"     id="<?php echo $prefix; ?>margin_left"   name="<?php echo $prefix; ?>margin_left"   title="margin-left">
```

### ⚪ XSS — `includes/admin/author-box-editor.php:766` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin/author-box-editor.php
+++ b/includes/admin/author-box-editor.php
@@ -766 +766 @@
+                    // FIX: esc_html( $options[$prefix.'border_top'] )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="text" placeholder="-" class="m-editor-spacing-input m-editor-border-top-width"    value="<?php echo !empty( $options[$prefix.'border_top'] ) ? $options[$prefix.'border_top'] : ''; ?>"       id="<?php echo $prefix; ?>border_top"    name="<?php echo $prefix; ?>border_top"    title="border-top-width">
```

### ⚪ XSS — `includes/admin/author-box-editor.php:767` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin/author-box-editor.php
+++ b/includes/admin/author-box-editor.php
@@ -767 +767 @@
+                    // FIX: esc_html( $options[$prefix.'border_right'] )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="text" placeholder="-" class="m-editor-spacing-input m-editor-border-right-width"  value="<?php echo !empty( $options[$prefix.'border_right'] ) ? $options[$prefix.'border_right'] : ''; ?>"   id="<?php echo $prefix; ?>border_right"  name="<?php echo $prefix; ?>border_right"  title="border-right-width">
```

### ⚪ XSS — `includes/admin/author-box-editor.php:768` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin/author-box-editor.php
+++ b/includes/admin/author-box-editor.php
@@ -768 +768 @@
+                    // FIX: esc_html( $options[$prefix.'border_bottom'] )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="text" placeholder="-" class="m-editor-spacing-input m-editor-border-bottom-width" value="<?php echo !empty( $options[$prefix.'border_bottom'] ) ? $options[$prefix.'border_bottom'] : ''; ?>" id="<?php echo $prefix; ?>border_bottom" name="<?php echo $prefix; ?>border_bottom" title="border-bottom-width">
```

### ⚪ XSS — `includes/admin/author-box-editor.php:769` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin/author-box-editor.php
+++ b/includes/admin/author-box-editor.php
@@ -769 +769 @@
+                    // FIX: esc_html( $options[$prefix.'border_left'] )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="text" placeholder="-" class="m-editor-spacing-input m-editor-border-left-width"   value="<?php echo !empty( $options[$prefix.'border_left'] ) ? $options[$prefix.'border_left'] : ''; ?>"     id="<?php echo $prefix; ?>border_left"   name="<?php echo $prefix; ?>border_left"   title="border-left-width">
```

### ⚪ XSS — `includes/admin/author-box-editor.php:773` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin/author-box-editor.php
+++ b/includes/admin/author-box-editor.php
@@ -773 +773 @@
+                        // FIX: esc_html( $options[$prefix.'padding_top'] )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="text" placeholder="-" class="m-editor-spacing-input m-editor-padding-top"    value="<?php echo !empty( $options[$prefix.'padding_top'] ) ? $options[$prefix.'padding_top'] : ''; ?>"       id="<?php echo $prefix; ?>padding_top"    name="<?php echo $prefix; ?>padding_top"    title="padding-top">
```

### ⚪ XSS — `includes/admin/author-box-editor.php:774` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin/author-box-editor.php
+++ b/includes/admin/author-box-editor.php
@@ -774 +774 @@
+                        // FIX: esc_html( $options[$prefix.'padding_right'] )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="text" placeholder="-" class="m-editor-spacing-input m-editor-padding-right"  value="<?php echo !empty( $options[$prefix.'padding_right'] ) ? $options[$prefix.'padding_right'] : ''; ?>"   id="<?php echo $prefix; ?>padding_right"  name="<?php echo $prefix; ?>padding_right"  title="padding-right">
```

### ⚪ XSS — `includes/admin/author-box-editor.php:775` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin/author-box-editor.php
+++ b/includes/admin/author-box-editor.php
@@ -775 +775 @@
+                        // FIX: esc_html( $options[$prefix.'padding_bottom'] )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="text" placeholder="-" class="m-editor-spacing-input m-editor-padding-bottom" value="<?php echo !empty( $options[$prefix.'padding_bottom'] ) ? $options[$prefix.'padding_bottom'] : ''; ?>" id="<?php echo $prefix; ?>padding_bottom" name="<?php echo $prefix; ?>padding_bottom" title="padding-bottom">
```

### ⚪ XSS — `includes/admin/author-box-editor.php:776` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin/author-box-editor.php
+++ b/includes/admin/author-box-editor.php
@@ -776 +776 @@
+                        // FIX: esc_html( $options[$prefix.'padding_left'] )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="text" placeholder="-" class="m-editor-spacing-input m-editor-padding-left"   value="<?php echo !empty( $options[$prefix.'padding_left'] ) ? $options[$prefix.'padding_left'] : ''; ?>"     id="<?php echo $prefix; ?>padding_left"   name="<?php echo $prefix; ?>padding_left"   title="padding-left">
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/author-box-editor.php:49` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:authorship_save_editor_options`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `common/libraries/wp-list-table.php:149` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/common/libraries/wp-list-table.php
+++ b/common/libraries/wp-list-table.php
@@ -149 +149 @@
+			// FIX: esc_html( $_REQUEST['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="orderby" value="' . esc_attr( $_REQUEST['orderby'] ) . '" />';
```

### ⚫ XSS — `common/libraries/wp-list-table.php:152` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/common/libraries/wp-list-table.php
+++ b/common/libraries/wp-list-table.php
@@ -152 +152 @@
+			// FIX: esc_html( $_REQUEST['order'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="order" value="' . esc_attr( $_REQUEST['order'] ) . '" />';
```

### ⚫ XSS — `common/libraries/wp-list-table.php:155` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/common/libraries/wp-list-table.php
+++ b/common/libraries/wp-list-table.php
@@ -155 +155 @@
+			// FIX: esc_html( $_REQUEST['post_mime_type'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="post_mime_type" value="' . esc_attr( $_REQUEST['post_mime_type'] ) . '" />';
```

### ⚫ XSS — `common/libraries/wp-list-table.php:158` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/common/libraries/wp-list-table.php
+++ b/common/libraries/wp-list-table.php
@@ -158 +158 @@
+			// FIX: esc_html( $_REQUEST['detached'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="detached" value="' . esc_attr( $_REQUEST['detached'] ) . '" />';
```

### ⚫ XSS — `common/modules/settings.php:140` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/common/modules/settings.php
+++ b/common/modules/settings.php
@@ -140 +140 @@
+        // FIX: esc_html( $options )   /* or esc_attr / wp_kses_post depending on context */
         echo wp_json_encode( $options );
```

### ⚫ XSS — `views/admin/html-page-authors.php:16` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/html-page-authors.php
+++ b/views/admin/html-page-authors.php
@@ -16 +16 @@
+                // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="hidden" name="page" value="<?php echo esc_attr( $_REQUEST['page'] ) ?>" />
```

---

```
======================================
Round Summary

Target:          molongui-authorship
Version:         5.2.9
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      25  FalsePositives(x-verified): 6
Root Cause:      echo $output;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
