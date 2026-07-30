# Vulnerability Scan Report — `interactive-image-map-builder` v3.2

- Generated: 2026-07-30 01:17:03Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `cc0061816ec79bf57f56109ba2e0c66347381f7158685fbae3ba569a6eb785f9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔵 inconclusive_authgated | 9 |
| ⚪ needs_review | 4 |
| ⚫ likely_false_positive | 11 |

## Findings (candidates / confirmed)

### 🟡 SQLI — `settings/plugin-settings.php:38` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/settings/plugin-settings.php
+++ b/settings/plugin-settings.php
@@ -38 +38 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query("UPDATE {$wpdb->prefix}options set
```

### 🔵 SQLI — `settings/plugin-settings.php:44` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 2 engines agree input reaches wpdb->query, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/settings/plugin-settings.php
+++ b/settings/plugin-settings.php
@@ -44 +44 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
         $wpdb->query("INSERT INTO {$wpdb->prefix}options(option_name, option_value) VALUES ('isimb_6310_font_awesome_status', '". sanitize_text_field($_POST['font_awesome']) ."')");
```

### 🔵 SQLI — `settings/plugin-settings.php:52` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 2 engines agree input reaches wpdb->query, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/settings/plugin-settings.php
+++ b/settings/plugin-settings.php
@@ -52 +52 @@
+           // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
            $wpdb->query("INSERT INTO {$wpdb->prefix}options(option_name, option_value) VALUES ('isimb_6310_close_icon', '". sanitize_text_field($_POST['isimb_6310_close_icon']) ."')");
```

### 🔵 SQLI — `settings/plugin-settings.php:66` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 2 engines agree input reaches wpdb->query, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/settings/plugin-settings.php
+++ b/settings/plugin-settings.php
@@ -66 +66 @@
+           // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
            $wpdb->query("INSERT INTO {$wpdb->prefix}options(option_name, option_value) VALUES ('isimb_6310_desktop_size', '". sanitize_text_field($_POST['isimb_6310_desktop_size']) ."')");
```

### 🔵 SQLI — `settings/plugin-settings.php:79` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 2 engines agree input reaches wpdb->query, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/settings/plugin-settings.php
+++ b/settings/plugin-settings.php
@@ -79 +79 @@
+           // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
            $wpdb->query("INSERT INTO {$wpdb->prefix}options(option_name, option_value) VALUES ('isimb_6310_mobile_size', '". sanitize_text_field($_POST['isimb_6310_mobile_size']) ."')");
```

### 🔵 SQLI — `settings/plugin-settings.php:92` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 2 engines agree input reaches wpdb->query, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/settings/plugin-settings.php
+++ b/settings/plugin-settings.php
@@ -92 +92 @@
+           // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
            $wpdb->query("INSERT INTO {$wpdb->prefix}options(option_name, option_value) VALUES ('isimb_6310_tab_class', '". sanitize_text_field($_POST['isimb_6310_tab_class']) ."')");
```

### 🔵 SQLI — `settings/plugin-settings.php:105` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 2 engines agree input reaches wpdb->query, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/settings/plugin-settings.php
+++ b/settings/plugin-settings.php
@@ -105 +105 @@
+          // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
           $wpdb->query("INSERT INTO {$wpdb->prefix}options(option_name, option_value) VALUES ('isimb_6310_desktop_menu_height', '". sanitize_text_field($_POST['isimb_6310_desktop_menu_height']) ."')");
```

### 🔵 SQLI — `settings/plugin-settings.php:118` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 2 engines agree input reaches wpdb->query, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/settings/plugin-settings.php
+++ b/settings/plugin-settings.php
@@ -118 +118 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
             $wpdb->query("INSERT INTO {$wpdb->prefix}options(option_name, option_value) VALUES ('isimb_6310_tab_menu_height', '". sanitize_text_field($_POST['isimb_6310_tab_menu_height']) ."')");
```

### 🔵 SQLI — `settings/plugin-settings.php:131` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 2 engines agree input reaches wpdb->query, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/settings/plugin-settings.php
+++ b/settings/plugin-settings.php
@@ -131 +131 @@
+          // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
           $wpdb->query("INSERT INTO {$wpdb->prefix}options(option_name, option_value) VALUES ('isimb_6310_mobile_menu_height', '". sanitize_text_field($_POST['isimb_6310_mobile_menu_height']) ."')");
```

### 🔵 XSS — `settings/plugin-settings.php:153` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/settings/plugin-settings.php
+++ b/settings/plugin-settings.php
@@ -153 +153 @@
+             // FIX: esc_html( $font_awesome )   /* or esc_attr / wp_kses_post depending on context */
              <input type="radio" name="font_awesome" value="1" <?php echo ($font_awesome == 1) ? ' checked':'' ?>> Inactive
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
       <a href="<?php echo admin_url("admin.php?page=isimb-6310-image-map-builder"); ?>" class="<?php if(isset($_GET['page']) && $_GET['page'] == 'isimb-6310-image-map-builder') echo "isimb-6310-menu-active" ?>">Image Map Builder</a>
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
+      // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
       <a href="<?php echo admin_url("admin.php?page=isimb-6310-image-map-builder-license"); ?>" class="<?php if(isset($_GET['page']) && $_GET['page'] == 'isimb-6310-image-map-builder-license') echo "isimb-6310-menu-active" ?>">License</a>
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
+      // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
       <a href="<?php echo admin_url("admin.php?page=isimb-6310-image-map-builder-use"); ?>" class="<?php if(isset($_GET['page']) && $_GET['page'] == 'isimb-6310-image-map-builder-use') echo "isimb-6310-menu-active" ?>">Help</a>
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
+      // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
       <a href="<?php echo admin_url("admin.php?page=isimb-6310-wpmart-plugins"); ?>" class="<?php if(isset($_GET['page']) && $_GET['page'] == 'isimb-6310-wpmart-plugins') echo "isimb-6310-menu-active" ?> isimb-6310-plugin-menu">WpMart Plugins</a>
```

## Cross-verified false positives

### ⚫ XSS — `settings/builder.php:15` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/builder.php
+++ b/settings/builder.php
@@ -15 +15 @@
+            // FIX: esc_html( $_GET['styleid'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<div class="shortcode">Shortcode <input type="text" class="isimb-6310-6330-shortcode" onclick="this.setSelectionRange(0, this.value.length)" value="[isimb_6310_builder id=&quot;'.esc_attr($_GET['styleid']).'&quot;]"></div>';
```

### ⚫ XSS — `settings/plugin-settings.php:159` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/plugin-settings.php
+++ b/settings/plugin-settings.php
@@ -159 +159 @@
+            // FIX: esc_html( $closeIcon )   /* or esc_attr / wp_kses_post depending on context */
             <input type="text" required name="isimb_6310_close_icon" id="close-icon-src" value="<?php echo esc_attr($closeIcon) ?>" class="isimb-form-input lg">
```

### ⚫ XSS — `settings/plugin-settings.php:163` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/plugin-settings.php
+++ b/settings/plugin-settings.php
@@ -163 +163 @@
+            // FIX: esc_html( $closeIcon )   /* or esc_attr / wp_kses_post depending on context */
             <img src="<?php echo esc_attr($closeIcon) ?>" width="40" />
```

### ⚫ XSS — `settings/plugin-settings.php:169` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/plugin-settings.php
+++ b/settings/plugin-settings.php
@@ -169 +169 @@
+            // FIX: esc_html( $desktopSize )   /* or esc_attr / wp_kses_post depending on context */
             <input type="number" required min="10" name="isimb_6310_desktop_size" id="close-icon-src" value="<?php echo esc_attr($desktopSize) ?>" class="isimb-form-input lg">
```

### ⚫ XSS — `settings/plugin-settings.php:175` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/plugin-settings.php
+++ b/settings/plugin-settings.php
@@ -175 +175 @@
+            // FIX: esc_html( $mobileSize )   /* or esc_attr / wp_kses_post depending on context */
             <input type="number" required min="10" name="isimb_6310_mobile_size" id="close-icon-src" value="<?php echo esc_attr($mobileSize) ?>" class="isimb-form-input lg">
```

### ⚫ XSS — `settings/plugin-settings.php:181` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/plugin-settings.php
+++ b/settings/plugin-settings.php
@@ -181 +181 @@
+            // FIX: esc_html( $tabClass )   /* or esc_attr / wp_kses_post depending on context */
             <input type="text" required name="isimb_6310_tab_class" value="<?php echo $tabClass != '' ? esc_attr($tabClass) : '.elementor-tab-title' ?>" class="isimb-form-input isimb-form-input-lg">
```

### ⚫ XSS — `settings/plugin-settings.php:188` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/plugin-settings.php
+++ b/settings/plugin-settings.php
@@ -188 +188 @@
+            // FIX: esc_html( $desktopMenuHeight )   /* or esc_attr / wp_kses_post depending on context */
             <input type="number" required min="0" name="isimb_6310_desktop_menu_height" id="close-icon-src" value="<?php echo esc_attr($desktopMenuHeight) ?>" class="isimb-form-input lg">
```

### ⚫ XSS — `settings/plugin-settings.php:194` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/plugin-settings.php
+++ b/settings/plugin-settings.php
@@ -194 +194 @@
+            // FIX: esc_html( $tabMenuHeight )   /* or esc_attr / wp_kses_post depending on context */
             <input type="number" required min="0" name="isimb_6310_tab_menu_height" id="close-icon-src" value="<?php echo esc_attr($tabMenuHeight) ?>" class="isimb-form-input lg">
```

### ⚫ XSS — `settings/plugin-settings.php:200` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/plugin-settings.php
+++ b/settings/plugin-settings.php
@@ -200 +200 @@
+            // FIX: esc_html( $mobileMenuHeight )   /* or esc_attr / wp_kses_post depending on context */
             <input type="number" required min="0" name="isimb_6310_mobile_menu_height" id="close-icon-src" value="<?php echo esc_attr($mobileMenuHeight) ?>" class="isimb-form-input lg">
```

### ⚫ SQLI — `settings/save.php:11` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/save.php
+++ b/settings/save.php
@@ -11 +11 @@
+      // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
       $wpdb->query($wpdb->prepare("UPDATE $style_table SET name = %s, css = %s WHERE id = %d", $name, $css, $id));
```

### ⚫ SQLI — `settings/save.php:13` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/save.php
+++ b/settings/save.php
@@ -13 +13 @@
+      // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
       $wpdb->query($wpdb->prepare("INSERT into $style_table SET name = %s, css = %s", $name, $css));
```

---

```
======================================
Round Summary

Target:          interactive-image-map-builder
Version:         3.2
Finding:         sqli via rt-wp-sqli-wpdb
Status:          likely_true_positive_semgrep
Candidates:      14  FalsePositives(x-verified): 11
Root Cause:      $wpdb->query("UPDATE {$wpdb->prefix}options set
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
