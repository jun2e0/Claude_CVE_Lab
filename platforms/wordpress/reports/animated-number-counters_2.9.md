# Vulnerability Scan Report — `animated-number-counters` v2.9

- Generated: 2026-08-05 10:23:51Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e546ff93caf06cfb63197b27be70413858fbbab3bbdec10f2781f3f5b16e67af`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 3 |
| 🔶 axis_review | 2 |
| 🟣 authz_review | 2 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 2 |
| ⚪ needs_review | 9 |
| ⚫ likely_false_positive | 38 |

## Findings (candidates / confirmed)

### 🟡 LFI — `counter-menu.php:39` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/counter-menu.php
+++ b/counter-menu.php
@@ -39 +39 @@
+// FIX: use an allowlist; validate_file($template_name) and restrict to a known base dir
 include anc_6310_plugin_url . 'settings/counters/' . $template_name . '.php';
```

### 🟡 LFI — `counter-menu.php:79` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/counter-menu.php
+++ b/counter-menu.php
@@ -79 +79 @@
+// FIX: use an allowlist; validate_file($template_name) and restrict to a known base dir
 include anc_6310_plugin_url . 'settings/counters/' . $template_name . '.php';
```

### 🟡 LFI — `counter-menu.php:119` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/counter-menu.php
+++ b/counter-menu.php
@@ -119 +119 @@
+// FIX: use an allowlist; validate_file($template_name) and restrict to a known base dir
 include anc_6310_plugin_url . 'settings/counters/' . $template_name . '.php';
```

### 🔵 SQLI — `settings/counter.php:488` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/settings/counter.php
+++ b/settings/counter.php
@@ -488 +488 @@
+                                            // FIX: $wpdb->prepare( "... WHERE col = %s", $icons )   /* never interpolate raw */
                                             $icons = $wpdb->get_row("SELECT * FROM $icon_table WHERE id={$iconIds[$i]}", ARRAY_A);
```

### ⚪ XSS — `header.php:4` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/header.php
+++ b/header.php
@@ -4 +4 @@
+      // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
       <a href="<?php echo admin_url("admin.php?page=anc-6310-counter"); ?>" class="<?php if(isset($_GET['page']) && ($_GET['page'] == 'animated-number-counters' || $_GET['page'] == 'anc-6310-counter-01-10' || $_GET['page'] == 'anc-6310-counter-11-20')) echo "anc-6310-active" ?>">Short code &amp; Templates</a>
```

### ⚪ XSS — `header.php:7` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/header.php
+++ b/header.php
@@ -7 +7 @@
+        // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
         <a href="<?php echo admin_url("admin.php?page=anc-6310-counter"); ?>" class="<?php if(isset($_GET['page']) && $_GET['page'] == 'animated-number-counters') echo "anc-6310-active" ?>">All Shortcode</a>
```

### ⚪ XSS — `header.php:10` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/header.php
+++ b/header.php
@@ -10 +10 @@
+        // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
         <a href="<?php echo admin_url("admin.php?page=anc-6310-counter-01-10"); ?>" class="<?php if(isset($_GET['page']) && $_GET['page'] == 'anc-6310-counter-01-10') echo "anc-6310-active" ?>">Template 01-10</a>
```

### ⚪ XSS — `header.php:13` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/header.php
+++ b/header.php
@@ -13 +13 @@
+        // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
         <a href="<?php echo admin_url("admin.php?page=anc-6310-counter-11-20"); ?>" class="<?php if(isset($_GET['page']) && $_GET['page'] == 'anc-6310-counter-11-20') echo "anc-6310-active" ?>">Template 11-20</a>
```

### ⚪ XSS — `header.php:16` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/header.php
+++ b/header.php
@@ -16 +16 @@
+        // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
         <a href="<?php echo admin_url("admin.php?page=anc-6310-counter-21-30"); ?>" class="<?php if(isset($_GET['page']) && $_GET['page'] == 'anc-6310-counter-21-30') echo "anc-6310-active" ?>">Template 21-30</a>
```

### ⚪ XSS — `header.php:22` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/header.php
+++ b/header.php
@@ -22 +22 @@
+      // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
       <a href="<?php echo admin_url("admin.php?page=anc-6310-accordion-add-edit"); ?>" class="<?php if(isset($_GET['page']) && $_GET['page'] == 'anc-6310-accordion-add-edit') echo "anc-6310-active" ?>">Manage Counter Profiles</a>
```

### ⚪ XSS — `header.php:25` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/header.php
+++ b/header.php
@@ -25 +25 @@
+      // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
       <a href="<?php echo admin_url("admin.php?page=anc-6310-animated-number-counter-license"); ?>" class="<?php if(isset($_GET['page']) && $_GET['page'] == 'anc-6310-animated-number-counter-license') echo "anc-6310-active" ?>">License</a>
```

### ⚪ XSS — `header.php:28` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/header.php
+++ b/header.php
@@ -28 +28 @@
+      // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
       <a href="<?php echo admin_url("admin.php?page=anc-6310-animated-number-counter-use"); ?>" class="<?php if(isset($_GET['page']) && $_GET['page'] == 'anc-6310-animated-number-counter-use') echo "anc-6310-active" ?>">How to Use</a>
```

### ⚪ XSS — `header.php:31` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/header.php
+++ b/header.php
@@ -31 +31 @@
+      // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
       <a href="<?php echo admin_url("admin.php?page=anc-6310-wpmart-plugins"); ?>" class="<?php if(isset($_GET['page']) && $_GET['page'] == 'anc-6310-wpmart-plugins') echo "anc-6310-active" ?> anc-6310-plugin-menu">WpMart Plugins</a>
```

### 🟣 BROKEN_ACCESS_CONTROL — `index.php:72` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:anc_6310_number_counter_details`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax entry 'anc_6310_number_counter_details' -> anc_6310_number_counter_details() (handler unresolved; review authorization)

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `index.php:75` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:anc_6310_number_counter_details`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax entry 'anc_6310_number_counter_details' -> anc_6310_number_counter_details() (handler unresolved; review authorization)

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `settings/counter.php:488` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $icons reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `settings/helper/functions.php:2073` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `secret compared with != not hash_equals`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: secret compared with != not hash_equals (HIGH) from SLASHED-REQUEST in anc_6310_check_license - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SQLI — `settings/counter.php:16` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/counter.php
+++ b/settings/counter.php
@@ -16 +16 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $selMember )   /* never interpolate raw */
             $selMember = $wpdb->get_row($wpdb->prepare("SELECT * FROM $counter_table WHERE id = %d ", $_POST['member_id']), ARRAY_A);
```

### ⚫ SQLI — `settings/counter.php:30` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/counter.php
+++ b/settings/counter.php
@@ -30 +30 @@
+                    // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
                     $wpdb->query($wpdb->prepare("UPDATE $counter_table SET iconids = %s, iconurl = %s WHERE id = %d", $_POST['rearrange_list'], $url, $_POST['member_id']));
```

### ⚫ SQLI — `settings/counter.php:43` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/counter.php
+++ b/settings/counter.php
@@ -43 +43 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $selMember )   /* never interpolate raw */
             $selMember = $wpdb->get_row($wpdb->prepare("SELECT * FROM $counter_table WHERE id = %d ", $_POST['member_id']), ARRAY_A);
```

### ⚫ SQLI — `settings/counter.php:50` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/counter.php
+++ b/settings/counter.php
@@ -50 +50 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
             $wpdb->query($wpdb->prepare("UPDATE $counter_table SET contact_info = %s WHERE id = %d", $iconsArray, $_POST['member_id']));
```

### ⚫ XSS — `settings/counter.php:489` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/counter.php
+++ b/settings/counter.php
@@ -489 +489 @@
+                                            // FIX: esc_html( $icons['id'] )   /* or esc_attr / wp_kses_post depending on context */
                                             echo "<li class='ui-state-default anc-6310-ui-state-default' id='{$icons['id']}'><b>".esc_attr($icons['name']).": </b> <button class='anc-6310-btn-icon' style='color:" . esc_attr($icons['color']) . "; background-color: " . esc_attr($icons['bgcolor']) . "; margin-right: 5px; margin-bottom: 5px;'><i class='" . esc_attr($icons['class_name']) . "'></i></button></li>";
```

### ⚫ SQLI — `settings/counters/counter-01.php:12` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/counters/counter-01.php
+++ b/settings/counters/counter-01.php
@@ -12 +12 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
                 $wpdb->query($wpdb->prepare("UPDATE $style_table SET css = %s WHERE id = %d", $css, sanitize_text_field($_POST['id'])));
```

### ⚫ SQLI — `settings/counters/counter-02.php:12` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/counters/counter-02.php
+++ b/settings/counters/counter-02.php
@@ -12 +12 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
                 $wpdb->query($wpdb->prepare("UPDATE $style_table SET css = %s WHERE id = %d", $css, sanitize_text_field($_POST['id'])));
```

### ⚫ SQLI — `settings/counters/counter-03.php:12` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/counters/counter-03.php
+++ b/settings/counters/counter-03.php
@@ -12 +12 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
                 $wpdb->query($wpdb->prepare("UPDATE $style_table SET css = %s WHERE id = %d", $css, sanitize_text_field($_POST['id'])));
```

### ⚫ SQLI — `settings/counters/counter-04.php:12` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/counters/counter-04.php
+++ b/settings/counters/counter-04.php
@@ -12 +12 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
                 $wpdb->query($wpdb->prepare("UPDATE $style_table SET css = %s WHERE id = %d", $css, sanitize_text_field($_POST['id'])));
```

### ⚫ SQLI — `settings/counters/counter-05.php:12` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/counters/counter-05.php
+++ b/settings/counters/counter-05.php
@@ -12 +12 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
                 $wpdb->query($wpdb->prepare("UPDATE $style_table SET css = %s WHERE id = %d", $css, sanitize_text_field($_POST['id'])));
```

### ⚫ SQLI — `settings/counters/counter-06.php:12` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/counters/counter-06.php
+++ b/settings/counters/counter-06.php
@@ -12 +12 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
                 $wpdb->query($wpdb->prepare("UPDATE $style_table SET css = %s WHERE id = %d", $css, sanitize_text_field($_POST['id'])));
```

### ⚫ SQLI — `settings/counters/counter-07.php:12` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/counters/counter-07.php
+++ b/settings/counters/counter-07.php
@@ -12 +12 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
                 $wpdb->query($wpdb->prepare("UPDATE $style_table SET css = %s WHERE id = %d", $css, sanitize_text_field($_POST['id'])));
```

### ⚫ SQLI — `settings/counters/counter-08.php:12` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/counters/counter-08.php
+++ b/settings/counters/counter-08.php
@@ -12 +12 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
                 $wpdb->query($wpdb->prepare("UPDATE $style_table SET css = %s WHERE id = %d", $css, sanitize_text_field($_POST['id'])));
```

### ⚫ SQLI — `settings/counters/counter-09.php:12` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/counters/counter-09.php
+++ b/settings/counters/counter-09.php
@@ -12 +12 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
                 $wpdb->query($wpdb->prepare("UPDATE $style_table SET css = %s WHERE id = %d", $css, sanitize_text_field($_POST['id'])));
```

### ⚫ SQLI — `settings/counters/counter-10.php:12` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/counters/counter-10.php
+++ b/settings/counters/counter-10.php
@@ -12 +12 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
                 $wpdb->query($wpdb->prepare("UPDATE $style_table SET css = %s WHERE id = %d", $css, sanitize_text_field($_POST['id'])));
```

### ⚫ SQLI — `settings/counters/counter-11.php:12` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/counters/counter-11.php
+++ b/settings/counters/counter-11.php
@@ -12 +12 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
                 $wpdb->query($wpdb->prepare("UPDATE $style_table SET css = %s WHERE id = %d", $css, sanitize_text_field($_POST['id'])));
```

### ⚫ SQLI — `settings/counters/counter-12.php:12` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/counters/counter-12.php
+++ b/settings/counters/counter-12.php
@@ -12 +12 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
                 $wpdb->query($wpdb->prepare("UPDATE $style_table SET css = %s WHERE id = %d", $css, sanitize_text_field($_POST['id'])));
```

### ⚫ SQLI — `settings/counters/counter-13.php:12` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/counters/counter-13.php
+++ b/settings/counters/counter-13.php
@@ -12 +12 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
                 $wpdb->query($wpdb->prepare("UPDATE $style_table SET css = %s WHERE id = %d", $css, sanitize_text_field($_POST['id'])));
```

### ⚫ SQLI — `settings/counters/counter-14.php:12` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/counters/counter-14.php
+++ b/settings/counters/counter-14.php
@@ -12 +12 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
                 $wpdb->query($wpdb->prepare("UPDATE $style_table SET css = %s WHERE id = %d", $css, sanitize_text_field($_POST['id'])));
```

### ⚫ SQLI — `settings/counters/counter-15.php:13` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/counters/counter-15.php
+++ b/settings/counters/counter-15.php
@@ -13 +13 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
                 $wpdb->query($wpdb->prepare("UPDATE $style_table SET css = %s WHERE id = %d", $css, sanitize_text_field($_POST['id'])));
```

### ⚫ SQLI — `settings/counters/counter-16.php:12` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/counters/counter-16.php
+++ b/settings/counters/counter-16.php
@@ -12 +12 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
                 $wpdb->query($wpdb->prepare("UPDATE $style_table SET css = %s WHERE id = %d", $css, sanitize_text_field($_POST['id'])));
```

### ⚫ SQLI — `settings/counters/counter-17.php:12` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/counters/counter-17.php
+++ b/settings/counters/counter-17.php
@@ -12 +12 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
                 $wpdb->query($wpdb->prepare("UPDATE $style_table SET css = %s WHERE id = %d", $css, sanitize_text_field($_POST['id'])));
```

### ⚫ SQLI — `settings/counters/counter-18.php:12` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/counters/counter-18.php
+++ b/settings/counters/counter-18.php
@@ -12 +12 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
                 $wpdb->query($wpdb->prepare("UPDATE $style_table SET css = %s WHERE id = %d", $css, sanitize_text_field($_POST['id'])));
```

### ⚫ SQLI — `settings/counters/counter-19.php:12` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/counters/counter-19.php
+++ b/settings/counters/counter-19.php
@@ -12 +12 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
                 $wpdb->query($wpdb->prepare("UPDATE $style_table SET css = %s WHERE id = %d", $css, sanitize_text_field($_POST['id'])));
```

### ⚫ SQLI — `settings/counters/counter-20.php:12` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/counters/counter-20.php
+++ b/settings/counters/counter-20.php
@@ -12 +12 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
                 $wpdb->query($wpdb->prepare("UPDATE $style_table SET css = %s WHERE id = %d", $css, sanitize_text_field($_POST['id'])));
```

### ⚫ SQLI — `settings/counters/counter-21.php:12` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/counters/counter-21.php
+++ b/settings/counters/counter-21.php
@@ -12 +12 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
                 $wpdb->query($wpdb->prepare("UPDATE $style_table SET css = %s WHERE id = %d", $css, sanitize_text_field($_POST['id'])));
```

### ⚫ SQLI — `settings/counters/counter-22.php:12` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/counters/counter-22.php
+++ b/settings/counters/counter-22.php
@@ -12 +12 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
                 $wpdb->query($wpdb->prepare("UPDATE $style_table SET css = %s WHERE id = %d", $css, sanitize_text_field($_POST['id'])));
```

### ⚫ SQLI — `settings/counters/counter-23.php:12` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/counters/counter-23.php
+++ b/settings/counters/counter-23.php
@@ -12 +12 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
                 $wpdb->query($wpdb->prepare("UPDATE $style_table SET css = %s WHERE id = %d", $css, sanitize_text_field($_POST['id'])));
```

### ⚫ SQLI — `settings/counters/counter-24.php:12` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/counters/counter-24.php
+++ b/settings/counters/counter-24.php
@@ -12 +12 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
                 $wpdb->query($wpdb->prepare("UPDATE $style_table SET css = %s WHERE id = %d", $css, sanitize_text_field($_POST['id'])));
```

### ⚫ SQLI — `settings/counters/counter-25.php:12` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/counters/counter-25.php
+++ b/settings/counters/counter-25.php
@@ -12 +12 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
                 $wpdb->query($wpdb->prepare("UPDATE $style_table SET css = %s WHERE id = %d", $css, sanitize_text_field($_POST['id'])));
```

### ⚫ SQLI — `settings/counters/counter-26.php:12` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/counters/counter-26.php
+++ b/settings/counters/counter-26.php
@@ -12 +12 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
                 $wpdb->query($wpdb->prepare("UPDATE $style_table SET css = %s WHERE id = %d", $css, sanitize_text_field($_POST['id'])));
```

### ⚫ SQLI — `settings/counters/counter-27.php:12` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/counters/counter-27.php
+++ b/settings/counters/counter-27.php
@@ -12 +12 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
                 $wpdb->query($wpdb->prepare("UPDATE $style_table SET css = %s WHERE id = %d", $css, sanitize_text_field($_POST['id'])));
```

### ⚫ SQLI — `settings/counters/counter-28.php:12` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/counters/counter-28.php
+++ b/settings/counters/counter-28.php
@@ -12 +12 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
                 $wpdb->query($wpdb->prepare("UPDATE $style_table SET css = %s WHERE id = %d", $css, sanitize_text_field($_POST['id'])));
```

### ⚫ SQLI — `settings/counters/counter-29.php:12` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/counters/counter-29.php
+++ b/settings/counters/counter-29.php
@@ -12 +12 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
                 $wpdb->query($wpdb->prepare("UPDATE $style_table SET css = %s WHERE id = %d", $css, sanitize_text_field($_POST['id'])));
```

### ⚫ SQLI — `settings/counters/counter-30.php:12` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/counters/counter-30.php
+++ b/settings/counters/counter-30.php
@@ -12 +12 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
                 $wpdb->query($wpdb->prepare("UPDATE $style_table SET css = %s WHERE id = %d", $css, sanitize_text_field($_POST['id'])));
```

### ⚫ SQLI — `settings/helper/number-counter-save.php:12` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/helper/number-counter-save.php
+++ b/settings/helper/number-counter-save.php
@@ -12 +12 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
         $wpdb->query($wpdb->prepare("UPDATE $style_table SET counterids = %s WHERE id = %d", $counterId, sanitize_text_field($_POST['add_edit_counter_id'])));
```

### ⚫ SQLI — `settings/helper/number-counter-save.php:23` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/helper/number-counter-save.php
+++ b/settings/helper/number-counter-save.php
@@ -23 +23 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
         $wpdb->query($wpdb->prepare("UPDATE $style_table SET counterids = %s WHERE id = %d", $counterId, sanitize_text_field($_POST['rearrange_counter_id'])));
```

### ⚫ SSRF — `settings/helper/functions.php:2095` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote_* (no validation)`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** sev:HIGH, body:returned
- **Axis:** `axes/ssrf`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). axis ssrf: STORED(2nd-order) reaches an unvalidated wp_remote_* (no validation) from STORED(2nd-order) in anc_6310_check_license, and the fetched body is returned to the caller (read-SSRF - the only shape Patchstack has accepted, see §H-7b)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          animated-number-counters
Version:         2.9
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      17  FalsePositives(x-verified): 38
Root Cause:      include anc_6310_plugin_url . 'settings/counters/' . $template_name . '.php';
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
