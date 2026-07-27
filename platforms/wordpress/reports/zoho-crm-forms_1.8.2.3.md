# Vulnerability Scan Report — `zoho-crm-forms` v1.8.2.3

- Generated: 2026-07-27 00:30:00Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7f01d318f0b23e7a2e8d6f4bd6b8f505320f6cfe795ce2cfb68af3b75743909a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 15 |

## Cross-verified false positives

### ⚫ XSS — `includes/crmcontactformfields.php:67` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/crmcontactformfields.php
+++ b/includes/crmcontactformfields.php
@@ -67 +67 @@
+    // FIX: esc_html( $_REQUEST['third_module'] )   /* or esc_attr / wp_kses_post depending on context */
     <span id="inneroptions" class="leads-builder-sub-heading mr10"><span class="headerlabel">Module:</span> <span class="headerValue"> <?php echo esc_html($_REQUEST['third_module']); ?></span></span>
```

### ⚫ XSS — `includes/crmcontactformfields.php:68` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/crmcontactformfields.php
+++ b/includes/crmcontactformfields.php
@@ -68 +68 @@
+    // FIX: esc_html( $_REQUEST['layoutname'] )   /* or esc_attr / wp_kses_post depending on context */
     <span id="inneroptions" class="leads-builder-sub-heading mr10"><span class="headerlabel">Layout:</span> <span class="headerValue"><?php echo esc_html($_REQUEST['layoutname']); ?></span></span>
```

### ⚫ XSS — `includes/crmcontactformfields.php:153` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/crmcontactformfields.php
+++ b/includes/crmcontactformfields.php
@@ -153 +153 @@
+                            // FIX: esc_html( $_REQUEST['third_module'] )   /* or esc_attr / wp_kses_post depending on context */
                             <input type="hidden" name="modulename" id="modulename"  value="<?php echo esc_attr($_REQUEST['third_module']); ?>">
```

### ⚫ XSS — `includes/crmcontactformfields.php:154` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/crmcontactformfields.php
+++ b/includes/crmcontactformfields.php
@@ -154 +154 @@
+                            // FIX: esc_html( $_REQUEST['layoutname'] )   /* or esc_attr / wp_kses_post depending on context */
                             <input type="hidden" name="layoutname" id="layoutname"  value="<?php echo esc_attr($_REQUEST['layoutname']); ?>">
```

### ⚫ XSS — `includes/crmshortcodefunctions.php:407` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/crmshortcodefunctions.php
+++ b/includes/crmshortcodefunctions.php
@@ -407 +407 @@
+                        // FIX: esc_html( $_REQUEST['module'] )   /* or esc_attr / wp_kses_post depending on context */
                         var module = '<?php echo esc_html($_REQUEST['module']); ?>';
```

### ⚫ XSS — `includes/crmshortcodefunctions.php:409` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/crmshortcodefunctions.php
+++ b/includes/crmshortcodefunctions.php
@@ -409 +409 @@
+                        // FIX: esc_html( $_REQUEST['EditShortcode'] )   /* or esc_attr / wp_kses_post depending on context */
                         var shortcode = '<?php echo esc_html($_REQUEST['EditShortcode']); ?>';
```

### ⚫ XSS — `includes/crmshortcodefunctions.php:410` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/crmshortcodefunctions.php
+++ b/includes/crmshortcodefunctions.php
@@ -410 +410 @@
+                        // FIX: esc_html( $_REQUEST['onAction'] )   /* or esc_attr / wp_kses_post depending on context */
                         var onAction = '<?php echo esc_html($_REQUEST['onAction']); ?>';
```

### ⚫ XSS — `includes/crmwebformfields.php:22` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/crmwebformfields.php
+++ b/includes/crmwebformfields.php
@@ -22 +22 @@
+    // FIX: esc_html( $_REQUEST['onAction'] )   /* or esc_attr / wp_kses_post depending on context */
     <form id="field-form" action="<?php echo esc_url("" . site_url() . "/wp-admin/admin.php?page=create-leadform-builder&__module=ManageShortcodes&__action=zcfCrmManageFieldsLists&onAction=" . sanitize_text_field($_REQUEST['onAction']) . "&crmtype=" . sanitize_text_field($_REQUEST['crmtype']) . "&module=" . sanitize_text_field($_REQUEST['module']) . "&EditShortcode=" . $shortcode . ""); ?>" method="post">
```

### ⚫ XSS — `includes/crmwebformfields.php:165` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/crmwebformfields.php
+++ b/includes/crmwebformfields.php
@@ -165 +165 @@
+                                // FIX: esc_html( $FieldOperations )   /* or esc_attr / wp_kses_post depending on context */
                                 echo wp_kses($FieldOperations->zcfformFields("zcf_crmfields_shortcodes", sanitize_text_field($_REQUEST['onAction']), $shortcode, 'post', sanitize_text_field($_REQUEST['module']), sanitize_text_field($_REQUEST['LayoutName'])),$allowedposttags);
```

### ⚫ XSS — `includes/crmwebformfields.php:168` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/crmwebformfields.php
+++ b/includes/crmwebformfields.php
@@ -168 +168 @@
+                                // FIX: esc_html( $FieldOperations )   /* or esc_attr / wp_kses_post depending on context */
                                 echo wp_kses($FieldOperations->zcfformFields("zcf_crmfields_shortcodes", sanitize_text_field($_REQUEST['onAction']), '', 'post', sanitize_text_field($_REQUEST['onAction']), sanitize_text_field($_REQUEST['module']), sanitize_text_field($_REQUEST['LayoutName'])),$allowedposttags);
```

### ⚫ SQLI — `includes/crmwebformfields.php:216` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/crmwebformfields.php
+++ b/includes/crmwebformfields.php
@@ -216 +216 @@
+                    // FIX: $wpdb->prepare( "... WHERE col = %s", $resultaiss )   /* never interpolate raw */
                     $resultaiss = $wpdb->get_results($wpdb->prepare("select * from zcf_zohocrm_assignmentrule where modulename=%s", sanitize_text_field($_REQUEST['module'])));
```

### ⚫ SQLI — `includes/crmwebformfields.php:223` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/crmwebformfields.php
+++ b/includes/crmwebformfields.php
@@ -223 +223 @@
+                            // FIX: $wpdb->prepare( "... WHERE col = %s", $resultmodule )   /* never interpolate raw */
                             $resultmodule = $wpdb->get_results($wpdb->prepare("select * from zcf_zohocrm_assignmentrule where modulename=%s", sanitize_text_field($_REQUEST['module'])));
```

### ⚫ SQLI — `includes/crmwebformfields.php:291` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/crmwebformfields.php
+++ b/includes/crmwebformfields.php
@@ -291 +291 @@
+                    // FIX: $wpdb->prepare( "... WHERE col = %s", $resultlayout )   /* never interpolate raw */
                     $resultlayout = $wpdb->get_results($wpdb->prepare("select sm.assignmentrule_ID from zcf_zohocrm_assignmentrule ar join zcf_zohoshortcode_manager sm where sm.assignmentrule_ID=ar.assignmentrule_ID and sm.shortcode_name=%s",sanitize_text_field($_REQUEST['EditShortcode'])));
```

### ⚫ SQLI — `includes/crmwebformfields.php:470` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/crmwebformfields.php
+++ b/includes/crmwebformfields.php
@@ -470 +470 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $shortcode_array )   /* never interpolate raw */
         $shortcode_array = $wpdb->get_row($wpdb->prepare("select shortcode_id from zcf_zohoshortcode_manager where shortcode_name=%s",sanitize_text_field($_REQUEST['EditShortcode'])));
```

### ⚫ XSS — `includes/crmwebformgloablsetting.php:82` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/crmwebformgloablsetting.php
+++ b/includes/crmwebformgloablsetting.php
@@ -82 +82 @@
+                            // FIX: esc_html( $_SERVER["REQUEST_URI"] )   /* or esc_attr / wp_kses_post depending on context */
                             <form method="post" action="<?php echo esc_url($_SERVER["REQUEST_URI"]); ?>">
```

---

```
======================================
Round Summary

Target:          zoho-crm-forms
Version:         1.8.2.3
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 15
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
