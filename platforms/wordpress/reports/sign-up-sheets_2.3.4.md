# Vulnerability Scan Report — `sign-up-sheets` v2.3.4

- Generated: 2026-07-27 07:15:46Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e718f3cbe4067b16ecc46ba2d2ceb10c800e4a713c4d22e4cd50067e3e5a3973`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 2 |
| 🔵 inconclusive_authgated | 1 |
| ⚪ needs_review | 3 |
| ⚫ likely_false_positive | 7 |

## Findings (candidates / confirmed)

### 🟠 XSS — `lib/dls/meta-boxes/meta-boxes.php:438` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches die/exit with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/lib/dls/meta-boxes/meta-boxes.php
+++ b/lib/dls/meta-boxes/meta-boxes.php
@@ -438 +438 @@
+        // FIX: esc_html( $options['attachment_id'] )   /* or esc_attr / wp_kses_post depending on context */
         if(empty($options['attachment_id'])) die(0);
```

### 🟡 XSS — `theme-files/content-dlssus_task.php:19` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/theme-files/content-dlssus_task.php
+++ b/theme-files/content-dlssus_task.php
@@ -19 +19 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo do_shortcode(
```

### 🟡 XSS — `theme-files/fdsus/sheet.php:35` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/theme-files/fdsus/sheet.php
+++ b/theme-files/fdsus/sheet.php
@@ -35 +35 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo do_shortcode(
```

### 🔵 XSS — `controller/admin/edit-signup-page.php:94` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/controller/admin/edit-signup-page.php
+++ b/controller/admin/edit-signup-page.php
@@ -94 +94 @@
+                // FIX: esc_html( $_GET['action'] )   /* or esc_attr / wp_kses_post depending on context */
                 <?php echo $_GET['action'] === 'add'
```

### ⚪ XSS — `lib/dls/meta-boxes/meta-boxes.php:884` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/dls/meta-boxes/meta-boxes.php
+++ b/lib/dls/meta-boxes/meta-boxes.php
@@ -884 +884 @@
+                // FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
                 echo '<input type="text" id="' . $id . '" name="' . $field_name . '" value="' . $value . '" class="dlsmb-field-element dlsmb-datepicker"' . (!empty($field['style']) ? ' style="' . $field['style'] . '"' : null) . ' />';
```

### ⚪ XSS — `lib/dls/meta-boxes/meta-boxes.php:889` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/dls/meta-boxes/meta-boxes.php
+++ b/lib/dls/meta-boxes/meta-boxes.php
@@ -889 +889 @@
+                // FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
                 echo '<input type="text" id="' . $id . '" name="' . $field_name . '" value="' . $value . '" class="dlsmb-field-element dlsmb-timepicker"' . (!empty($field['style']) ? ' style="' . $field['style'] . '"' : null) . ' />';
```

### ⚪ XSS — `lib/dls/meta-boxes/meta-boxes.php:899` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/dls/meta-boxes/meta-boxes.php
+++ b/lib/dls/meta-boxes/meta-boxes.php
@@ -899 +899 @@
+                // FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
                 echo '<input type="text" id="' . $id . '" name="' . $field_name . '" value="' . $value . '" class="dlsmb-field-element dlsmb-datetimepicker"' . (!empty($field['style']) ? ' style="'.$field['style'].'"' : null) . ' />';
```

## Cross-verified false positives

### ⚫ XSS — `controller/admin/help.php:179` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/controller/admin/help.php
+++ b/controller/admin/help.php
@@ -179 +179 @@
+            // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
             <form method="post" action="<?php echo esc_url($_SERVER['REQUEST_URI']) ?>" class="dlssus-email-test">
```

### ⚫ XSS — `lib/dls/meta-boxes/meta-boxes.php:949` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/dls/meta-boxes/meta-boxes.php
+++ b/lib/dls/meta-boxes/meta-boxes.php
@@ -949 +949 @@
+                // FIX: esc_html( $field_name )   /* or esc_attr / wp_kses_post depending on context */
                 echo '<input type="hidden" id="dlsmb-map-address" name="' . $field_name . '[address]" value="' . esc_attr($value['address']) . '">';
```

### ⚫ XSS — `lib/dls/meta-boxes/meta-boxes.php:950` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/dls/meta-boxes/meta-boxes.php
+++ b/lib/dls/meta-boxes/meta-boxes.php
@@ -950 +950 @@
+                // FIX: esc_html( $field_name )   /* or esc_attr / wp_kses_post depending on context */
                 echo '<input type="hidden" id="dlsmb-map-lat" name="' . $field_name . '[lat]" value="' . esc_attr($value['lat']) . '">';
```

### ⚫ XSS — `lib/dls/meta-boxes/meta-boxes.php:951` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/dls/meta-boxes/meta-boxes.php
+++ b/lib/dls/meta-boxes/meta-boxes.php
@@ -951 +951 @@
+                // FIX: esc_html( $field_name )   /* or esc_attr / wp_kses_post depending on context */
                 echo '<input type="hidden" id="dlsmb-map-long" name="' . $field_name . '[long]" value="' . esc_attr($value['long']) . '">';
```

### ⚫ XSS — `lib/dls/meta-boxes/meta-boxes.php:965` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/dls/meta-boxes/meta-boxes.php
+++ b/lib/dls/meta-boxes/meta-boxes.php
@@ -965 +965 @@
+                // FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
                 echo '<input type="text" id="' . $id . '" name="' . $field_name . '" value="' . esc_html($value) . '" class="dlsmb-field-element" ' . (!empty($field['style']) ? ' style="' . $field['style'] . '"' : null) . ' />';
```

### ⚫ XSS — `theme-files/fdsus/parts/captcha-simple.php:23` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/theme-files/fdsus/parts/captcha-simple.php
+++ b/theme-files/fdsus/parts/captcha-simple.php
@@ -23 +23 @@
+           // FIX: esc_html( $_POST['spam_check'] )   /* or esc_attr / wp_kses_post depending on context */
            value="<?php echo esc_attr(isset($_POST['spam_check']) ? $_POST['spam_check'] : ''); ?>"/>
```

### ⚫ XSS — `theme-files/fdsus/sheet.php:23` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/theme-files/fdsus/sheet.php
+++ b/theme-files/fdsus/sheet.php
@@ -23 +23 @@
+        // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
         <a href="<?php echo esc_url(remove_query_arg(array('sheet_id', 'task_id'), $_SERVER['REQUEST_URI'])); ?>">
```

---

```
======================================
Round Summary

Target:          sign-up-sheets
Version:         2.3.4
Finding:         xss via die/exit
Status:          likely_true_positive
Candidates:      7  FalsePositives(x-verified): 7
Root Cause:      if(empty($options['attachment_id'])) die(0);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
