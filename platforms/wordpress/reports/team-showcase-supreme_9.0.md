# Vulnerability Scan Report — `team-showcase-supreme` v9.0

- Generated: 2026-07-28 08:18:25Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f3f7c3eac062f3426ec3c652db1e46976954d2d1d7da6ab39b831524f475d9f2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 9 |
| 🟡 likely_true_positive_semgrep | 10 |
| 🔵 inconclusive_authgated | 10 |
| ⚪ needs_review | 11 |
| ⚫ likely_false_positive | 17 |

## Findings (candidates / confirmed)

### 🟠 SQLI — `settings/plugin-settings.php:29` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches wpdb->query with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/settings/plugin-settings.php
+++ b/settings/plugin-settings.php
@@ -29 +29 @@
+               // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
                $wpdb->query("INSERT INTO {$wpdb->prefix}options(option_name, option_value) VALUES ('wpm_6310_loading_icon', '". sanitize_text_field($_POST['loading_image']) ."')");
```

### 🟠 SQLI — `settings/plugin-settings.php:42` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches wpdb->query with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/settings/plugin-settings.php
+++ b/settings/plugin-settings.php
@@ -42 +42 @@
+              // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
               $wpdb->query("INSERT INTO {$wpdb->prefix}options(option_name, option_value) VALUES ('wpm_6310_loading_image_width', '". sanitize_text_field($_POST['wpm_6310_loading_image_width']) ."')");
```

### 🟠 SQLI — `settings/plugin-settings.php:55` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches wpdb->query with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/settings/plugin-settings.php
+++ b/settings/plugin-settings.php
@@ -55 +55 @@
+               // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
                $wpdb->query("INSERT INTO {$wpdb->prefix}options(option_name, option_value) VALUES ('wpm_6310_loading_image_height', '". sanitize_text_field($_POST['wpm_6310_loading_image_height']) ."')");
```

### 🟠 SQLI — `settings/plugin-settings.php:68` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches wpdb->query with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/settings/plugin-settings.php
+++ b/settings/plugin-settings.php
@@ -68 +68 @@
+              // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
               $wpdb->query("INSERT INTO {$wpdb->prefix}options(option_name, option_value) VALUES ('wpm_6310_prev_icon', '". sanitize_text_field($_POST['prev_image']) ."')");
```

### 🟠 SQLI — `settings/plugin-settings.php:81` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches wpdb->query with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/settings/plugin-settings.php
+++ b/settings/plugin-settings.php
@@ -81 +81 @@
+              // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
               $wpdb->query("INSERT INTO {$wpdb->prefix}options(option_name, option_value) VALUES ('wpm_6310_next_icon', '". sanitize_text_field($_POST['next_image']) ."')");
```

### 🟠 SQLI — `settings/plugin-settings.php:98` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches wpdb->query with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/settings/plugin-settings.php
+++ b/settings/plugin-settings.php
@@ -98 +98 @@
+         // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
          $wpdb->query("INSERT INTO {$wpdb->prefix}options(option_name, option_value) VALUES ('wpm_6310_arrow_activation', '". sanitize_text_field($_POST['wpm_6310_arrow_activation']) ."')");
```

### 🟠 SQLI — `settings/plugin-settings.php:109` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches wpdb->query with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/settings/plugin-settings.php
+++ b/settings/plugin-settings.php
@@ -109 +109 @@
+         // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
          $wpdb->query("INSERT INTO {$wpdb->prefix}options(option_name, option_value) VALUES ('wpm_6310_google_font_status', '". sanitize_text_field($_POST['google_font']) ."')");
```

### 🟠 SQLI — `settings/plugin-settings.php:120` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches wpdb->query with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/settings/plugin-settings.php
+++ b/settings/plugin-settings.php
@@ -120 +120 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
             $wpdb->query("INSERT INTO {$wpdb->prefix}options(option_name, option_value) VALUES ('wpm_6310_font_awesome_status', '" . sanitize_text_field($_POST['font_awesome']) . "')");
```

### 🟠 SQLI — `settings/plugin-settings.php:127` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches wpdb->query with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/settings/plugin-settings.php
+++ b/settings/plugin-settings.php
@@ -127 +127 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
             $wpdb->query("INSERT INTO {$wpdb->prefix}options(option_name, option_value) VALUES ('wpm_6310_selected_server', '". sanitize_text_field($_POST['wpm_6310_selected_server']) ."')");
```

### 🟡 SSRF — `index.php:279` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -279 +279 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

### 🟡 SQLI — `settings/plugin-settings.php:92` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/settings/plugin-settings.php
+++ b/settings/plugin-settings.php
@@ -92 +92 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query("UPDATE {$wpdb->prefix}options set
```

### 🟡 SQLI — `settings/plugin-settings.php:104` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/settings/plugin-settings.php
+++ b/settings/plugin-settings.php
@@ -104 +104 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query("UPDATE {$wpdb->prefix}options set
```

### 🟡 SQLI — `settings/plugin-settings.php:115` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/settings/plugin-settings.php
+++ b/settings/plugin-settings.php
@@ -115 +115 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query("UPDATE {$wpdb->prefix}options set
```

### 🟡 LFI — `template-menu.php:56` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/template-menu.php
+++ b/template-menu.php
@@ -56 +56 @@
+// FIX: use an allowlist; validate_file($template_name) and restrict to a known base dir
 include wpm_6310_plugin_url . 'settings/templates/' .$template_name . '.php';
```

### 🟡 LFI — `template-menu.php:113` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/template-menu.php
+++ b/template-menu.php
@@ -113 +113 @@
+// FIX: use an allowlist; validate_file($template_name) and restrict to a known base dir
 include wpm_6310_plugin_url . 'settings/templates/' .$template_name . '.php';
```

### 🟡 LFI — `template-menu.php:170` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/template-menu.php
+++ b/template-menu.php
@@ -170 +170 @@
+// FIX: use an allowlist; validate_file($template_name) and restrict to a known base dir
 include wpm_6310_plugin_url . 'settings/templates/' . $template_name . '.php';
```

### 🟡 LFI — `template-menu.php:225` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/template-menu.php
+++ b/template-menu.php
@@ -225 +225 @@
+// FIX: use an allowlist; validate_file($template_name) and restrict to a known base dir
 include wpm_6310_plugin_url . 'settings/templates/' . $template_name . '.php';
```

### 🟡 LFI — `template-menu.php:284` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/template-menu.php
+++ b/template-menu.php
@@ -284 +284 @@
+// FIX: use an allowlist; validate_file($template_name) and restrict to a known base dir
 include wpm_6310_plugin_url . 'settings/templates/' . $template_name . '.php';
```

### 🟡 LFI — `templates/select-template.php:30` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/templates/select-template.php
+++ b/templates/select-template.php
@@ -30 +30 @@
+// FIX: use an allowlist; validate_file($id) and restrict to a known base dir
 include wpm_6310_plugin_url . "templates/setting-template-{$id}.php";
```

### 🔵 XSS — `settings/plugin-settings.php:199` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/settings/plugin-settings.php
+++ b/settings/plugin-settings.php
@@ -199 +199 @@
+                  // FIX: esc_html( $wpm_6310_arrow_activation )   /* or esc_attr / wp_kses_post depending on context */
                   <input type="radio" name="wpm_6310_arrow_activation" value="0"  <?php echo ($wpm_6310_arrow_activation != 1) ? ' checked':'' ?>> Yes &nbsp;&nbsp;&nbsp;
```

### 🔵 XSS — `settings/plugin-settings.php:200` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/settings/plugin-settings.php
+++ b/settings/plugin-settings.php
@@ -200 +200 @@
+                  // FIX: esc_html( $wpm_6310_arrow_activation )   /* or esc_attr / wp_kses_post depending on context */
                   <input type="radio" name="wpm_6310_arrow_activation" value="1" <?php echo ($wpm_6310_arrow_activation == 1) ? ' checked':'' ?>> No
```

### 🔵 XSS — `settings/plugin-settings.php:209` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/settings/plugin-settings.php
+++ b/settings/plugin-settings.php
@@ -209 +209 @@
+                  // FIX: esc_html( $google_font )   /* or esc_attr / wp_kses_post depending on context */
                   <input type="radio" name="google_font" value="-1"  <?php echo ($google_font != 1) ? ' checked':'' ?>> Yes &nbsp;&nbsp;&nbsp;
```

### 🔵 XSS — `settings/plugin-settings.php:210` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/settings/plugin-settings.php
+++ b/settings/plugin-settings.php
@@ -210 +210 @@
+                  // FIX: esc_html( $google_font )   /* or esc_attr / wp_kses_post depending on context */
                   <input type="radio" name="google_font" value="1" <?php echo ($google_font == 1) ? ' checked':'' ?>> No
```

### 🔵 XSS — `settings/plugin-settings.php:219` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/settings/plugin-settings.php
+++ b/settings/plugin-settings.php
@@ -219 +219 @@
+                  // FIX: esc_html( $font_awesome )   /* or esc_attr / wp_kses_post depending on context */
                   <input type="radio" name="font_awesome" value="-1" <?php echo ($font_awesome != 1) ? ' checked' : '' ?>>
```

### 🔵 XSS — `settings/plugin-settings.php:221` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/settings/plugin-settings.php
+++ b/settings/plugin-settings.php
@@ -221 +221 @@
+                  // FIX: esc_html( $font_awesome )   /* or esc_attr / wp_kses_post depending on context */
                   <input type="radio" name="font_awesome" value="1" <?php echo ($font_awesome == 1) ? ' checked' : '' ?>> No
```

### 🔵 XSS — `settings/plugin-settings.php:230` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/settings/plugin-settings.php
+++ b/settings/plugin-settings.php
@@ -230 +230 @@
+                  // FIX: esc_html( $wpm_6310_selected_server )   /* or esc_attr / wp_kses_post depending on context */
                   <input type="radio" name="wpm_6310_selected_server" value="1"  <?php echo ($wpm_6310_selected_server != 2) ? ' checked':'' ?>> Server 1 &nbsp;&nbsp;&nbsp;
```

### 🔵 XSS — `settings/plugin-settings.php:231` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/settings/plugin-settings.php
+++ b/settings/plugin-settings.php
@@ -231 +231 @@
+                  // FIX: esc_html( $wpm_6310_selected_server )   /* or esc_attr / wp_kses_post depending on context */
                   <input type="radio" name="wpm_6310_selected_server" value="2" <?php echo ($wpm_6310_selected_server == 2) ? ' checked':'' ?>> Server 2
```

### 🔵 SQLI — `settings/team-member.php:1085` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/settings/team-member.php
+++ b/settings/team-member.php
@@ -1085 +1085 @@
+                              // FIX: $wpdb->prepare( "... WHERE col = %s", $icons )   /* never interpolate raw */
                               $icons = $wpdb->get_row("SELECT * FROM $icon_table WHERE id={$iconIds[$i]}", ARRAY_A);
```

### 🔵 XSS — `settings/team-member.php:1086` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/settings/team-member.php
+++ b/settings/team-member.php
@@ -1086 +1086 @@
+                              // FIX: esc_html( $icons['id'] )   /* or esc_attr / wp_kses_post depending on context */
                               echo "<li class='ui-state-default wpm-6310-ui-state-default' id='{$icons['id']}'><b>{$icons['name']}: </b> <button class='wpm-btn-icon' style='color:" . $icons['color'] . "; background-color: " . $icons['bgcolor'] . "; margin-right: 5px; margin-bottom: 5px;'><i class='" . $icons['class_name'] . "'></i></button></li>";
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
       <a class="<?php if (isset($_GET['page']) && ($_GET['page'] == 'team-showcase-supreme' || $_GET['page'] == 'wpm-template-01-10' || $_GET['page'] == 'wpm-template-11-20' || $_GET['page'] == "wpm-template-21-30" || $_GET['page'] == "wpm-template-31-40")) echo "wpm-6310-active" ?>">Short code & Templates</a>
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
+          // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
           <a href="<?php echo admin_url("admin.php?page=team-showcase-supreme"); ?>" class="<?php if (isset($_GET['page']) && $_GET['page'] == 'team-showcase-supreme') echo "wpm-6310-active" ?>">All ShortCode</a>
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
+          // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
           <a href="<?php echo admin_url("admin.php?page=wpm-template-01-10"); ?>" class="<?php if (isset($_GET['page']) && $_GET['page'] == 'wpm-template-01-10') echo "wpm-6310-active" ?>">Template 01-10</a>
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
+          // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
           <a href="<?php echo admin_url("admin.php?page=wpm-template-11-20"); ?>" class="<?php if (isset($_GET['page']) && $_GET['page'] == 'wpm-template-11-20') echo "wpm-6310-active" ?>">Template 11-20</a>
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
+          // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
           <a href="<?php echo admin_url("admin.php?page=wpm-template-21-30"); ?>" class="<?php if (isset($_GET['page']) && $_GET['page'] == 'wpm-template-21-30') echo "wpm-6310-active" ?>">Template 21-30</a>
```

### ⚪ XSS — `header.php:19` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/header.php
+++ b/header.php
@@ -19 +19 @@
+          // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
           <a href="<?php echo admin_url("admin.php?page=wpm-template-31-40"); ?>" class="<?php if (isset($_GET['page']) && $_GET['page'] == 'wpm-template-31-40') echo "wpm-6310-active" ?>">Template 31-40</a>
```

### ⚪ XSS — `header.php:24` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/header.php
+++ b/header.php
@@ -24 +24 @@
+      // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
       <a href="<?php echo admin_url("admin.php?page=team-showcase-supreme-team-member"); ?>" class="<?php if (isset($_GET['page']) && $_GET['page'] == 'team-showcase-supreme-team-member') echo "wpm-6310-active" ?>">Manage Members</a>
```

### ⚪ XSS — `header.php:27` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/header.php
+++ b/header.php
@@ -27 +27 @@
+      // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
       <a href="<?php echo admin_url("admin.php?page=team-showcase-supreme-category"); ?>" class="<?php if (isset($_GET['page']) && $_GET['page'] == 'team-showcase-supreme-category') echo "wpm-6310-active" ?>">Manage Category</a>
```

### ⚪ XSS — `header.php:30` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/header.php
+++ b/header.php
@@ -30 +30 @@
+      // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
       <a href="<?php echo admin_url("admin.php?page=team-showcase-supreme-license"); ?>" class="<?php if (isset($_GET['page']) && $_GET['page'] == 'team-showcase-supreme-license') echo "wpm-6310-active" ?>">License</a>
```

### ⚪ XSS — `header.php:33` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/header.php
+++ b/header.php
@@ -33 +33 @@
+      // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
       <a href="<?php echo admin_url("admin.php?page=team-showcase-supreme-settings-help"); ?>" class="<?php if (isset($_GET['page']) && $_GET['page'] == 'team-showcase-supreme-settings-help') echo "wpm-6310-active" ?>">Help</a>
```

### ⚪ XSS — `header.php:36` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/header.php
+++ b/header.php
@@ -36 +36 @@
+      // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
       <a href="<?php echo admin_url("admin.php?page=wpm-6310-wpmart-plugins"); ?>" class="<?php if (isset($_GET['page']) && $_GET['page'] == 'wpm-6310-wpmart-plugins') echo "wpm-6310-active" ?> wpm-6310-plugin-menu">WpMart Plugins</a>
```

## Cross-verified false positives

### ⚫ SQLI — `settings/helper/slider_form_save.php:531` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/helper/slider_form_save.php
+++ b/settings/helper/slider_form_save.php
@@ -531 +531 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query($wpdb->prepare("UPDATE $style_table SET name = %s, css = %s, slider = %s, memberorder=%s WHERE id = %d", sanitize_text_field($_POST['template_name']), $css, $slider, $memberorder, $styleId));
```

### ⚫ SQLI — `settings/helper/team-member-save.php:7` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/helper/team-member-save.php
+++ b/settings/helper/team-member-save.php
@@ -7 +7 @@
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
     $wpdb->query($wpdb->prepare("UPDATE $style_table SET memberid = %s WHERE id = %d", $memberId, $_POST['rearrange_id']));
```

### ⚫ XSS — `settings/plugin-settings.php:155` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/plugin-settings.php
+++ b/settings/plugin-settings.php
@@ -155 +155 @@
+                  // FIX: esc_html( $loading )   /* or esc_attr / wp_kses_post depending on context */
                   <input type="text" required name="loading_image" id="loading-image-src" value="<?php echo esc_attr($loading) ?>" class="wpm-form-input" style="width: 70%">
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
+                  // FIX: esc_html( $loading )   /* or esc_attr / wp_kses_post depending on context */
                   <img src="<?php echo esc_attr($loading) ?>" height="70" />
```

### ⚫ XSS — `settings/plugin-settings.php:165` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/plugin-settings.php
+++ b/settings/plugin-settings.php
@@ -165 +165 @@
+                  // FIX: esc_html( $wpm_6310_loading_image_width )   /* or esc_attr / wp_kses_post depending on context */
                   <input type="number" min="1" required name="wpm_6310_loading_image_width" value="<?php echo esc_attr($wpm_6310_loading_image_width) ?>" class="wpm-form-input" style="width: 40%">
```

### ⚫ XSS — `settings/plugin-settings.php:171` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/plugin-settings.php
+++ b/settings/plugin-settings.php
@@ -171 +171 @@
+                  // FIX: esc_html( $wpm_6310_loading_image_height )   /* or esc_attr / wp_kses_post depending on context */
                   <input type="number" min="1" required name="wpm_6310_loading_image_height" value="<?php echo esc_attr($wpm_6310_loading_image_height) ?>" class="wpm-form-input" style="width: 40%">
```

### ⚫ XSS — `settings/plugin-settings.php:177` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/plugin-settings.php
+++ b/settings/plugin-settings.php
@@ -177 +177 @@
+                  // FIX: esc_html( $prev )   /* or esc_attr / wp_kses_post depending on context */
                   <input type="text" required name="prev_image" id="prev-image-src" value="<?php echo esc_attr($prev) ?>" class="wpm-form-input" style="width: 70%">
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
+                  // FIX: esc_html( $prev )   /* or esc_attr / wp_kses_post depending on context */
                   <img src="<?php echo esc_attr($prev) ?>" height="70" />
```

### ⚫ XSS — `settings/plugin-settings.php:187` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/plugin-settings.php
+++ b/settings/plugin-settings.php
@@ -187 +187 @@
+                  // FIX: esc_html( $next )   /* or esc_attr / wp_kses_post depending on context */
                   <input type="text" required name="next_image" id="next-image-src" value="<?php echo esc_attr($next) ?>" class="wpm-form-input" style="width: 70%">
```

### ⚫ XSS — `settings/plugin-settings.php:191` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/plugin-settings.php
+++ b/settings/plugin-settings.php
@@ -191 +191 @@
+                  // FIX: esc_html( $next )   /* or esc_attr / wp_kses_post depending on context */
                   <img src="<?php echo esc_attr($next) ?>" height="70" />
```

### ⚫ SQLI — `settings/team-member.php:71` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/team-member.php
+++ b/settings/team-member.php
@@ -71 +71 @@
+         // FIX: $wpdb->prepare( "... WHERE col = %s", $selMember )   /* never interpolate raw */
          $selMember = $wpdb->get_row($wpdb->prepare("SELECT * FROM $member_table WHERE id = %d ", $_POST['member_id']), ARRAY_A);
```

### ⚫ SQLI — `settings/team-member.php:85` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/team-member.php
+++ b/settings/team-member.php
@@ -85 +85 @@
+               // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
                $wpdb->query($wpdb->prepare("UPDATE $member_table SET iconids = %s, iconurl = %s WHERE id = %d", $_POST['rearrange_list'], $url, $_POST['member_id']));
```

### ⚫ SQLI — `settings/team-member.php:92` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/team-member.php
+++ b/settings/team-member.php
@@ -92 +92 @@
+         // FIX: $wpdb->prepare( "... WHERE col = %s", $selMember )   /* never interpolate raw */
          $selMember = $wpdb->get_row($wpdb->prepare("SELECT * FROM $member_table WHERE id = %d ", $_POST['member_id']), ARRAY_A);
```

### ⚫ SQLI — `settings/team-member.php:99` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/team-member.php
+++ b/settings/team-member.php
@@ -99 +99 @@
+          // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
           $wpdb->query($wpdb->prepare("UPDATE $member_table SET skills = %s WHERE id = %d", $iconsArray, $_POST['member_id']));
```

### ⚫ SQLI — `settings/team-member.php:105` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/team-member.php
+++ b/settings/team-member.php
@@ -105 +105 @@
+         // FIX: $wpdb->prepare( "... WHERE col = %s", $selMember )   /* never interpolate raw */
          $selMember = $wpdb->get_row($wpdb->prepare("SELECT * FROM $member_table WHERE id = %d ", $_POST['member_id']), ARRAY_A);
```

### ⚫ SQLI — `settings/team-member.php:112` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/settings/team-member.php
+++ b/settings/team-member.php
@@ -112 +112 @@
+          // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
           $wpdb->query($wpdb->prepare("UPDATE $member_table SET contact_info = %s WHERE id = %d", $iconsArray, $_POST['member_id']));
```

### ⚫ SQLI — `templates/select-template.php:18` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/select-template.php
+++ b/templates/select-template.php
@@ -18 +18 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
         $wpdb->query($wpdb->prepare("UPDATE $template_table SET css = %s WHERE name = %s", $css, $id));
```

---

```
======================================
Round Summary

Target:          team-showcase-supreme
Version:         9.0
Finding:         sqli via wpdb->query
Status:          likely_true_positive
Candidates:      40  FalsePositives(x-verified): 17
Root Cause:      $wpdb->query("INSERT INTO {$wpdb->prefix}options(option_name, option_value) VALU
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
