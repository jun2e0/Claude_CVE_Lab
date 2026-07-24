# Vulnerability Scan Report — `calculated-fields-form` v5.4.9.3

- Generated: 2026-07-24 08:27:58Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `01afab198b558d4b9fe3a0aa0cceedd440a70829205877463d1565b36a18cc79`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 7 |

## Findings (candidates / confirmed)

### 🔵 XSS — `inc/cpcff_admin_int_list.inc.php:735` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/cpcff_admin_int_list.inc.php
+++ b/inc/cpcff_admin_int_list.inc.php
@@ -735 +735 @@
+// FIX: esc_html( $_GET['cff-tab'] )   /* or esc_attr / wp_kses_post depending on context */
 <div style="margin-top:20px;display:<?php print (( ! empty( $_GET['cff-tab'] ) && 'marketplace' == $_GET['cff-tab'] ) ? 'block' : 'none'); ?>;"><!-- Marketplace Section -->
```

### ⚪ XSS — `inc/cpcff_admin_int_list.inc.php:351` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/cpcff_admin_int_list.inc.php
+++ b/inc/cpcff_admin_int_list.inc.php
@@ -351 +351 @@
+// FIX: esc_html( $_GET['cff-tab'] )   /* or esc_attr / wp_kses_post depending on context */
 <div style="margin-top:20px;display:<?php print ( empty( $_GET['cff-tab'] ) || 'forms' == $_GET['cff-tab'] ) ? 'block' : 'none'; ?>;" class="cff-forms-list-and-settings"><!-- Forms & Settings Section -->
```

## Cross-verified false positives

### ⚫ XSS — `inc/cpcff_admin_ai_entry_searcher.inc.php:710` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/cpcff_admin_ai_entry_searcher.inc.php
+++ b/inc/cpcff_admin_ai_entry_searcher.inc.php
@@ -710 +710 @@
+                        // FIX: esc_html( $_GET['cff-ai-searcher-input'] )   /* or esc_attr / wp_kses_post depending on context */
                         <textarea id="cff-ai-searcher-input" class="width100" placeholder="<?php esc_attr_e('Ask about your form entries...', 'calculated-fields-form'); ?>" rows="3"><?php echo (isset($_GET['cff-ai-searcher-input']) ? esc_textarea(wp_unslash($_GET['cff-ai-searcher-input'])) : ''); ?></textarea>
```

### ⚫ XSS — `inc/cpcff_admin_int.inc.php:565` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/cpcff_admin_int.inc.php
+++ b/inc/cpcff_admin_int.inc.php
@@ -565 +565 @@
+                                // FIX: esc_html( $form_obj )   /* or esc_attr / wp_kses_post depending on context */
                                 <input type="text" name="fp_from_email" class="width75" value="<?php echo esc_attr($form_obj->get_option('fp_from_email', CP_CALCULATEDFIELDSF_DEFAULT_fp_from_email)); ?>" placeholder="<?php print esc_attr('Ex. admin@' . str_replace('www.', '', $_SERVER["HTTP_HOST"])); ?>" />
```

### ⚫ XSS — `inc/cpcff_admin_int.inc.php:565` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/cpcff_admin_int.inc.php
+++ b/inc/cpcff_admin_int.inc.php
@@ -565 +565 @@
+                                // FIX: esc_html( $form_obj )   /* or esc_attr / wp_kses_post depending on context */
                                 <input type="text" name="fp_from_email" class="width75" value="<?php echo esc_attr($form_obj->get_option('fp_from_email', CP_CALCULATEDFIELDSF_DEFAULT_fp_from_email)); ?>" placeholder="<?php print esc_attr('Ex. admin@' . str_replace('www.', '', $_SERVER["HTTP_HOST"])); ?>" />
```

### ⚫ XSS — `inc/cpcff_admin_int.inc.php:566` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/cpcff_admin_int.inc.php
+++ b/inc/cpcff_admin_int.inc.php
@@ -566 +566 @@
+                                // FIX: esc_html( $_SERVER["HTTP_HOST"] )   /* or esc_attr / wp_kses_post depending on context */
                                 <p class="width75"><b><em style="font-size:11px;">Ex. admin@<?php echo str_replace('www.', '', sanitize_text_field(wp_unslash($_SERVER["HTTP_HOST"]))); ?></em></b><br><em style="font-size:11px;"><?php _e('This email is required if the "From fixed email address" option is selected, or it is enabled the email copy to the user.', 'calculated-fields-form'); ?></em></p>
```

### ⚫ XSS — `inc/cpcff_admin_int_list.inc.php:403` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/cpcff_admin_int_list.inc.php
+++ b/inc/cpcff_admin_int_list.inc.php
@@ -403 +403 @@
+						// FIX: esc_html( $_GET['form_name'] )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="text" name="cp_itemname" id="cp_itemname"  value="<?php print esc_attr( ! empty( $_GET['form_name']) ? sanitize_text_field( wp_unslash( $_GET['form_name'] ) ) : '' ); ?>" onkeyup="cp_addItem_keyup( event );"  style="margin-top:5px;" required placeholder="<?php esc_attr_e( 'New form name', 'calculated-fields-form' ); ?> (*)" />
```

### ⚫ XSS — `inc/cpcff_admin_int_list.inc.php:404` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/cpcff_admin_int_list.inc.php
+++ b/inc/cpcff_admin_int_list.inc.php
@@ -404 +404 @@
+						// FIX: esc_html( $_GET['form_category'] )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="text" name="calculated-fields-form-category" id="calculated-fields-form-category"  value="<?php print esc_attr((isset( $_GET['form_category'] )) ? sanitize_text_field( wp_unslash( $_GET['form_category'] ) ) : $cff_current_form_category); ?>" style="margin-top:5px;" placeholder="<?php esc_attr_e('Category', 'calculated-fields-form'); ?>" list="calculated-fields-form-categories" />
```

### ⚫ XSS — `inc/cpcff_admin_int_list.inc.php:624` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/cpcff_admin_int_list.inc.php
+++ b/inc/cpcff_admin_int_list.inc.php
@@ -624 +624 @@
+					// FIX: esc_html( $cp_default_submit )   /* or esc_attr / wp_kses_post depending on context */
 					<label><input type="checkbox" aria-label="<?php esc_attr_e('Display Submit Button by Default', 'calculated-fields-form'); ?>" name="cp_default_submit" <?php print( ('' == $cp_default_submit) ? 'CHECKED' : ''); ?> /> <?php esc_html_e( 'Display Submit Button by Default', 'calculated-fields-form' ); ?></label><br /><br />
```

---

```
======================================
Round Summary

Target:          calculated-fields-form
Version:         5.4.9.3
Finding:         xss via print
Status:          inconclusive_authgated
Candidates:      2  FalsePositives(x-verified): 7
Root Cause:      <div style="margin-top:20px;display:<?php print (( ! empty( $_GET['cff-tab'] ) &
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
