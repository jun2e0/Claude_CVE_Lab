# Vulnerability Scan Report — `contact-manager` v9.1.1

- Generated: 2026-07-17 17:15:10Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e5d365c3e74f3e7d27d6869b86ef22c6dbf35ff734f6d0cf1313a569ba713554`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 20 |
| 🟡 likely_true_positive_semgrep | 22 |
| 🔵 inconclusive_authgated | 304 |
| ⚪ needs_review | 27 |
| ⚫ likely_false_positive | 21 |

## Findings (candidates / confirmed)

### 🟠 SSRF — `admin-pages-functions.php:52` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches wp_remote with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/admin-pages-functions.php
+++ b/admin-pages-functions.php
@@ -52 +52 @@
+// FIX: wp_http_validate_url( $body ) + host allowlist before the request
 $body = wp_remote_retrieve_body(wp_remote_get('https://www.kleor.com/assistant.php?lang='.$lang.'&plugin=Contact%20Manager&version='.CONTACT_MANAGER_VERSION.'&page='.$page.'&context='.$context.'&submitted='.(isset($_POST['submit']) ? 'yes' : 'no').'&pages='.implode(',', contact_manager_admin_menu_pages()).'&pages_viewed='.($pages_viewed == array() ? 'none': implode(',', $pages_viewed)).'&answers='.$answers.'&device='.$GLOBALS['device_detected'].'&session='.urlencode(serialize($_SESSION['kleor_assistant_'.$ip])),
```

### 🟠 XSS — `admin-pages-functions.php:492` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/admin-pages-functions.php
+++ b/admin-pages-functions.php
@@ -492 +492 @@
+// FIX: esc_html( $_GET['s'] )   /* or esc_attr / wp_kses_post depending on context */
 <input type="text" name="s" id="s" size="30" value="<?php if (isset($_GET['s'])) { echo $_GET['s']; } ?>" />
```

### 🟠 XSS — `form-page.php:103` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -103 +103 @@
+// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 <?php if (isset($_GET['id'])) { echo '<tr style="vertical-align: top;"><th scope="row" style="width: 20%;"><strong><label for="id">'.__('ID', 'contact-manager').'</label></strong></th>
```

### 🟠 XSS — `form-page.php:116` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -116 +116 @@
+// FIX: esc_html( $ids_fields[] )   /* or esc_attr / wp_kses_post depending on context */
 <?php $ids_fields[] = 'category_id'; echo '<span id="category-id-links">'.contact_manager_pages_field_links($back_office_options, 'category_id', $_POST['category_id']).'</span>'; ?></td></tr>
```

### 🟠 XSS — `form-page.php:119` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -119 +119 @@
+// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><textarea style="padding: 0 0.25em; height: 1.75em; width: 50%;" name="name" id="name" rows="1" cols="50"<?php if ((!isset($_GET['id'])) && (isset($_POST['submit'])) && ($_POST['name'] == '')) { echo ' placeholder="'.__('This field is required.', 'contact-manager').'"'; } ?> onchange="kleor_update_form(this.form);"><?php echo $_POST['name']; ?></textarea>
```

### 🟠 XSS — `form-page.php:120` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -120 +120 @@
+// FIX: esc_html( $_POST['name_error'] )   /* or esc_attr / wp_kses_post depending on context */
 <br /><span style="color: #c00000;" id="name_error"><?php echo (isset($_POST['name_error']) ? $_POST['name_error'] : ''); ?></span></td></tr>
```

### 🟠 XSS — `form-page.php:122` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -122 +122 @@
+// FIX: esc_html( $_POST['description'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><textarea style="padding: 0 0.25em; height: 1.75em; width: 75%;" name="description" id="description" rows="1" cols="75"><?php echo $_POST['description']; ?></textarea></td></tr>
```

### 🟠 XSS — `form-page.php:124` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -124 +124 @@
+// FIX: esc_html( $_POST['keywords'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><textarea style="padding: 0 0.25em; height: 1.75em; width: 75%;" name="keywords" id="keywords" rows="1" cols="75" onchange="kleor_update_form(this.form);"><?php echo $_POST['keywords']; ?></textarea><br />
```

### 🟠 XSS — `form-page.php:127` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -127 +127 @@
+// FIX: esc_html( $_POST['date'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><input class="date-pick" type="text" name="date" id="date" size="20" value="<?php echo ($_POST['date'] != '' ? $_POST['date'] : $current_date); ?>" onchange="kleor_update_form(this.form);" /></td></tr>
```

### 🟠 DESERIALIZE — `form-page.php:140` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches unserialize with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -140 +140 @@
+// FIX: json_decode($item_custom_fields) OR unserialize($item_custom_fields, ['allowed_classes' => false])
 $item_custom_fields = (array) unserialize(htmlspecialchars_decode($_POST['custom_fields']));
```

### 🟠 SQLI — `includes/forms/processing.php:5` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches wpdb->get_row with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/includes/forms/processing.php
+++ b/includes/forms/processing.php
@@ -5 +5 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
 $row = $wpdb->get_row("SELECT count(*) as total FROM ".$wpdb->prefix."contact_manager_messages WHERE email_address = '".$_POST[$prefix.'email_address']."' AND form_id = ".$id, OBJECT);
```

### 🟠 SSRF — `includes/forms/processing.php:19` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches wp_remote with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/includes/forms/processing.php
+++ b/includes/forms/processing.php
@@ -19 +19 @@
+// FIX: wp_http_validate_url( $request ) + host allowlist before the request
 $request = wp_remote_get('https://www.google.com/recaptcha/api/siteverify?secret='.($GLOBALS[$prefix.'recaptcha_version'] == '3' ? RECAPTCHA3_PRIVATE_KEY : RECAPTCHA_PRIVATE_KEY).'&response='.$_POST['g-recaptcha-response'].'&remoteip='.$_SERVER['REMOTE_ADDR']);
```

### 🟠 SSRF — `includes/forms/processing.php:27` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches wp_remote with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/includes/forms/processing.php
+++ b/includes/forms/processing.php
@@ -27 +27 @@
+// FIX: wp_http_validate_url( $request ) + host allowlist before the request
 $request = wp_remote_post('https://hcaptcha.com/siteverify', array('timeout' => 10, 'body' => array('secret' => HCAPTCHA_PRIVATE_KEY, 'response' => $_POST['h-captcha-response'], 'remoteip' => $_SERVER['REMOTE_ADDR'])));
```

### 🟠 SQLI — `includes/forms/processing.php:63` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches wpdb->get_row with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/includes/forms/processing.php
+++ b/includes/forms/processing.php
@@ -63 +63 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $affiliate )   /* never interpolate raw */
 $affiliate = $wpdb->get_row("SELECT id, overpayment_amount FROM ".$wpdb->prefix."affiliation_manager_affiliates WHERE login = '".$_POST['referrer']."'", OBJECT);
```

### 🟠 SQLI — `includes/forms/processing.php:72` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches wpdb->query with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/includes/forms/processing.php
+++ b/includes/forms/processing.php
@@ -72 +72 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->query("UPDATE ".$wpdb->prefix."affiliation_manager_affiliates SET overpayment_amount = ".$overpayment_amount." WHERE login = '".$_POST['referrer']."'");
```

### 🟠 SQLI — `includes/forms/processing.php:78` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches wpdb->get_row with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/includes/forms/processing.php
+++ b/includes/forms/processing.php
@@ -78 +78 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $affiliate )   /* never interpolate raw */
 $affiliate = $wpdb->get_row("SELECT id, overpayment_amount FROM ".$wpdb->prefix."affiliation_manager_affiliates WHERE login = '".$_POST['referrer2']."'", OBJECT);
```

### 🟠 SQLI — `includes/forms/processing.php:87` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches wpdb->query with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/includes/forms/processing.php
+++ b/includes/forms/processing.php
@@ -87 +87 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->query("UPDATE ".$wpdb->prefix."affiliation_manager_affiliates SET overpayment_amount = ".$overpayment_amount." WHERE login = '".$_POST['referrer2']."'");
```

### 🟠 SQLI — `includes/forms/processing.php:101` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches wpdb->get_results with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/includes/forms/processing.php
+++ b/includes/forms/processing.php
@@ -101 +101 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 $result = $wpdb->get_results("SELECT id FROM ".$wpdb->prefix."contact_manager_messages WHERE email_address = '".$_POST['email_address']."' AND subject = '".str_replace(array("\\", "'"), array("", "''"), $_POST['subject'])."' AND content = '".str_replace(array("\\", "'"), array("", "''"), $_POST['content'])."'", OBJECT);
```

### 🟠 SQLI — `includes/update-form.php:7` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches wpdb->get_row with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/includes/update-form.php
+++ b/includes/update-form.php
@@ -7 +7 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $_GET['id'] )   /* never interpolate raw */
 if (isset($_GET['id'])) { $current_item = $wpdb->get_row("SELECT * FROM ".$wpdb->prefix."contact_manager_".$table_slug." WHERE id = ".$_GET['id'], OBJECT); }
```

### 🟠 XSS — `libraries/formatting-functions.php:129` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/libraries/formatting-functions.php
+++ b/libraries/formatting-functions.php
@@ -129 +129 @@
+// FIX: esc_html( $protocol )   /* or esc_attr / wp_kses_post depending on context */
 else { string = "<?php echo $protocol; ?>://<?php echo $_SERVER['SERVER_NAME']; ?>/"+string; } }
```

### 🟡 DESERIALIZE — `admin-pages-functions.php:54` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin-pages-functions.php
+++ b/admin-pages-functions.php
@@ -54 +54 @@
+// FIX: json_decode($GLOBALS['kleor_assistant']) OR unserialize($GLOBALS['kleor_assistant'], ['allowed_classes' => false])
 $GLOBALS['kleor_assistant'] = (array) (is_serialized($body) ? unserialize($body) : array()); }
```

### 🟡 XSS — `admin-pages-functions.php:532` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin-pages-functions.php
+++ b/admin-pages-functions.php
@@ -532 +532 @@
+// FIX: esc_html( $summary_displayed )   /* or esc_attr / wp_kses_post depending on context */
 echo ($summary_displayed == 'yes' ? '' : '<p style="color: #0070c0; cursor: pointer; font-size: 1.2em; margin-left: 0.25em;" onclick="this.style.display = \'none\'; document.getElementById(\'page-summary\').style.display = \'\';">'.__('View the summary of this page', 'contact-manager').' <span style="font-size: 0.8em;">&#x25BC;</span></p>')
```

### 🟡 XSS — `back-office-page.php:102` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/back-office-page.php
+++ b/back-office-page.php
@@ -102 +102 @@
+// FIX: esc_html( $options['custom_icon_url'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><textarea style="padding: 0 0.25em; height: 1.75em; width: 75%;" name="custom_icon_url" id="custom_icon_url" rows="1" cols="75" onkeyup="document.getElementById('custom-icon-url-link').href = kleor_format_url(this.value);" onchange="document.getElementById('custom-icon-url-link').href = kleor_format_url(this.value);"><?php echo $options['custom_icon_url']; ?></textarea>
```

### 🟡 XSS — `back-office-page.php:103` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/back-office-page.php
+++ b/back-office-page.php
@@ -103 +103 @@
+// FIX: esc_html( $options['urls_fields_links_target'] )   /* or esc_attr / wp_kses_post depending on context */
 <span style="vertical-align: 25%;"><a id="custom-icon-url-link" target="<?php echo $options['urls_fields_links_target']; ?>" href="<?php echo htmlspecialchars(kleor_format_url(kleor_do_shortcode($options['custom_icon_url']))); ?>"><?php _e('Link', 'contact-manager'); ?></a>
```

### 🟡 LFI — `includes/add-message.php:284` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/add-message.php
+++ b/includes/add-message.php
@@ -284 +284 @@
+// FIX: use an allowlist; validate_file($instructions) and restrict to a known base dir
 if (file_exists($instructions)) { include $instructions; } }
```

### 🟡 RCE — `includes/add-message.php:285` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-rce-exec`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-rce-exec`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/add-message.php
+++ b/includes/add-message.php
@@ -285 +285 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $instructions ) + allowlist
 else { eval($instructions); } }
```

### 🟡 DESERIALIZE — `includes/item-data.php:49` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/item-data.php
+++ b/includes/item-data.php
@@ -49 +49 @@
+// FIX: json_decode($item_custom_fields) OR unserialize($item_custom_fields, ['allowed_classes' => false])
 $item_custom_fields = (array) unserialize(stripslashes($item_data['custom_fields']));
```

### 🟡 XSS — `index.php:27` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -27 +27 @@
+// FIX: esc_html( $selector )   /* or esc_attr / wp_kses_post depending on context */
 echo $selector; } }
```

### 🟡 XSS — `index.php:67` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -67 +67 @@
+// FIX: esc_html( $file )   /* or esc_attr / wp_kses_post depending on context */
 print $file;
```

### 🟡 XSS — `statistics-page.php:166` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/statistics-page.php
+++ b/statistics-page.php
@@ -166 +166 @@
+// FIX: esc_html( $summary )   /* or esc_attr / wp_kses_post depending on context */
 echo $summary.'
```

### 🟡 SQLI — `table-page.php:17` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/table-page.php
+++ b/table-page.php
@@ -17 +17 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $message_data )   /* never interpolate raw */
 $message_data = $wpdb->get_row("SELECT * FROM ".$wpdb->prefix."contact_manager_messages WHERE id = ".$id, OBJECT);
```

### 🟡 SQLI — `table-page.php:21` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/table-page.php
+++ b/table-page.php
@@ -21 +21 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->query("DELETE FROM ".$wpdb->prefix."contact_manager_messages WHERE id = ".$id);
```

### 🟡 SQLI — `table-page.php:23` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/table-page.php
+++ b/table-page.php
@@ -23 +23 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $contact_form_data )   /* never interpolate raw */
 $contact_form_data = $wpdb->get_row("SELECT * FROM ".$wpdb->prefix."contact_manager_forms WHERE id = ".$message_data->form_id, OBJECT);
```

### 🟡 SQLI — `table-page.php:28` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/table-page.php
+++ b/table-page.php
@@ -28 +28 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->query("UPDATE ".$wpdb->prefix."contact_manager_forms SET messages_count = ".$messages_count." WHERE id = ".$contact_form_data->id);
```

### 🟡 XSS — `table-page.php:50` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/table-page.php
+++ b/table-page.php
@@ -50 +50 @@
+// FIX: esc_html( $deleted )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div class="updated-notice"><p><strong>'.$deleted.'</strong></p></div>
```

### 🟡 XSS — `table-page.php:207` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/table-page.php
+++ b/table-page.php
@@ -207 +207 @@
+// FIX: esc_html( $limit )   /* or esc_attr / wp_kses_post depending on context */
 <?php _e('Display', 'contact-manager'); ?> <input type="hidden" name="old_limit" value="<?php echo $limit; ?>" /><input style="text-align: center;" type="text" name="limit" id="limit" size="2" value="<?php echo $limit; ?>" onfocus="this.value = '';" onblur="if (this.value == '') { this.value = <?php echo $limit; ?>; }" onkeyup="this.value = kleor_format_integer(this.value);" onchange="this.value = kleor_format_integer(this.value); if ((this.value == '') || (this.value == 0)) { this.value = <?php echo $limit; ?>; } if (this.value > 1000) { this.value = 1000; }" />
```

### 🟡 XSS — `table-page.php:207` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/table-page.php
+++ b/table-page.php
@@ -207 +207 @@
+// FIX: esc_html( $limit )   /* or esc_attr / wp_kses_post depending on context */
 <?php _e('Display', 'contact-manager'); ?> <input type="hidden" name="old_limit" value="<?php echo $limit; ?>" /><input style="text-align: center;" type="text" name="limit" id="limit" size="2" value="<?php echo $limit; ?>" onfocus="this.value = '';" onblur="if (this.value == '') { this.value = <?php echo $limit; ?>; }" onkeyup="this.value = kleor_format_integer(this.value);" onchange="this.value = kleor_format_integer(this.value); if ((this.value == '') || (this.value == 0)) { this.value = <?php echo $limit; ?>; } if (this.value > 1000) { this.value = 1000; }" />
```

### 🟡 XSS — `table-page.php:207` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/table-page.php
+++ b/table-page.php
@@ -207 +207 @@
+// FIX: esc_html( $limit )   /* or esc_attr / wp_kses_post depending on context */
 <?php _e('Display', 'contact-manager'); ?> <input type="hidden" name="old_limit" value="<?php echo $limit; ?>" /><input style="text-align: center;" type="text" name="limit" id="limit" size="2" value="<?php echo $limit; ?>" onfocus="this.value = '';" onblur="if (this.value == '') { this.value = <?php echo $limit; ?>; }" onkeyup="this.value = kleor_format_integer(this.value);" onchange="this.value = kleor_format_integer(this.value); if ((this.value == '') || (this.value == 0)) { this.value = <?php echo $limit; ?>; } if (this.value > 1000) { this.value = 1000; }" />
```

### 🟡 XSS — `table-page.php:207` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/table-page.php
+++ b/table-page.php
@@ -207 +207 @@
+// FIX: esc_html( $limit )   /* or esc_attr / wp_kses_post depending on context */
 <?php _e('Display', 'contact-manager'); ?> <input type="hidden" name="old_limit" value="<?php echo $limit; ?>" /><input style="text-align: center;" type="text" name="limit" id="limit" size="2" value="<?php echo $limit; ?>" onfocus="this.value = '';" onblur="if (this.value == '') { this.value = <?php echo $limit; ?>; }" onkeyup="this.value = kleor_format_integer(this.value);" onchange="this.value = kleor_format_integer(this.value); if ((this.value == '') || (this.value == 0)) { this.value = <?php echo $limit; ?>; } if (this.value > 1000) { this.value = 1000; }" />
```

### 🟡 XSS — `table-page.php:228` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/table-page.php
+++ b/table-page.php
@@ -228 +228 @@
+// FIX: esc_html( $n )   /* or esc_attr / wp_kses_post depending on context */
 echo '<thead><tr>'.($n > 0 ? $check_all_items1_input : '').$table_ths.'</tr></thead><tfoot><tr>'.($n > 0 ? $check_all_items2_input : '').$table_ths.'</tr></tfoot>'; } ?>
```

### 🟡 XSS — `table-page.php:250` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/table-page.php
+++ b/table-page.php
@@ -250 +250 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo '<input style="margin-bottom: 0.5em; margin-right: 0.5em;" type="submit" class="button-secondary" name="submit" value="'.__('Update', 'contact-manager').'" />
```

### 🟡 XSS — `tables-functions.php:227` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/tables-functions.php
+++ b/tables-functions.php
@@ -227 +227 @@
+// FIX: esc_html( $n )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div class="tablenav-pages" style="float: right;"><span class="displaying-num">'.$n.' '.($n <= 1 ? $singular : $plural).'</span><span class="pagination-links">
```

### 🔵 XSS — `back-office-page.php:87` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/back-office-page.php
+++ b/back-office-page.php
@@ -87 +87 @@
+// FIX: esc_html( $_POST['submit'] )   /* or esc_attr / wp_kses_post depending on context */
 <?php if (isset($_POST['submit'])) { echo '<div class="updated-notice"><p><strong>'.__('Settings saved.', 'contact-manager').'</strong></p></div>'; } ?>
```

### 🔵 XSS — `back-office-page.php:151` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/back-office-page.php
+++ b/back-office-page.php
@@ -151 +151 @@
+// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 <tr style="<?php if ($key != $last) { echo 'border-bottom: 1px solid #b8d0e8; '; } ?>vertical-align: top;">
```

### 🔵 XSS — `back-office-page.php:153` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/back-office-page.php
+++ b/back-office-page.php
@@ -153 +153 @@
+// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 <label id="<?php echo $key; ?>_question_label" style="cursor: default;"><strong style="font-weight: 700;"><?php echo $value['label']; ?></strong>
```

### 🔵 XSS — `back-office-page.php:155` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/back-office-page.php
+++ b/back-office-page.php
@@ -155 +155 @@
+// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 <input type="hidden" name="<?php echo $key; ?>_question" id="<?php echo $key; ?>_question" value="<?php echo ($a[$key] ? 'yes' : 'no'); ?>" /></label></th>
```

### 🔵 XSS — `back-office-page.php:156` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/back-office-page.php
+++ b/back-office-page.php
@@ -156 +156 @@
+// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 <td class="answer" style="text-align: center; width: 20%;"><span id="<?php echo $key; ?>_question_yes_button" class="yes-button" style="opacity: <?php echo ($a[$key] ? 1 : 0.4); ?>;" onclick="this_form.<?php echo $key; ?>_question.value = 'yes'; this.style.opacity = 1; document.getElementById('<?php echo $key; ?>_question_no_button').style.opacity = 0.4;" onmouseover="this.style.opacity = 1;" onmouseout="if (this_form.<?php echo $key; ?>_question.value == 'yes') { this.style.opacity = 1; document.getElementById('<?php echo $key; ?>_question_no_button').style.opacity = 0.4; } else { this.style.opacity = 0.4; document.getElementById('<?php echo $key; ?>_question_no_button').style.opacity = 1; }"><?php _e('Yes', 'contact-manager'); ?></span></td>
```

### 🔵 XSS — `back-office-page.php:157` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/back-office-page.php
+++ b/back-office-page.php
@@ -157 +157 @@
+// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 <td class="answer" style="text-align: center; width: 20%;"><span id="<?php echo $key; ?>_question_no_button" class="no-button" style="opacity: <?php echo ($a[$key] ? 0.4 : 1); ?>;" onclick="this_form.<?php echo $key; ?>_question.value = 'no'; this.style.opacity = 1; document.getElementById('<?php echo $key; ?>_question_yes_button').style.opacity = 0.4;" onmouseover="this.style.opacity = 1;" onmouseout="if (this_form.<?php echo $key; ?>_question.value == 'yes') { this.style.opacity = 0.4; document.getElementById('<?php echo $key; ?>_question_yes_button').style.opacity = 1; } else { this.style.opacity = 1; document.getElementById('<?php echo $key; ?>_question_yes_button').style.opacity = 0.4; }"><?php _e('No', 'contact-manager'); ?></span></td>
```

### 🔵 XSS — `back-office-page.php:167` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/back-office-page.php
+++ b/back-office-page.php
@@ -167 +167 @@
+// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 <script>this_form = document.forms['<?php echo $_GET['page']; ?>'];</script>
```

### 🔵 XSS — `back-office-page.php:194` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/back-office-page.php
+++ b/back-office-page.php
@@ -194 +194 @@
+// FIX: esc_html( $admin_links )   /* or esc_attr / wp_kses_post depending on context */
 foreach ($admin_links as $key => $value) { echo '<option value="'.$key.'"'.($draggable_links[$i]['key'] == $key ? ' selected="selected"' : '').'>'.$value['name'].'</option>'."\n"; }
```

### 🔵 XSS — `back-office-page.php:224` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/back-office-page.php
+++ b/back-office-page.php
@@ -224 +224 @@
+// FIX: esc_html( $admin_pages )   /* or esc_attr / wp_kses_post depending on context */
 foreach ($admin_pages as $key => $value) { echo '<option value="'.$key.'"'.($draggable_pages[$i]['key'] == $key ? ' selected="selected"' : '').'>'.$value['menu_title'].'</option>'."\n"; }
```

### 🔵 XSS — `back-office-page.php:245` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/back-office-page.php
+++ b/back-office-page.php
@@ -245 +245 @@
+// FIX: esc_html( $name )   /* or esc_attr / wp_kses_post depending on context */
 echo '<label><input type="checkbox" name="'.$name.'" id="'.$name.'" value="yes"'.($options[$key.'_links_target'] != '_blank' ? '' : ' checked="checked"').' /> '.$value.'</label><br />'; } ?></td></tr>
```

### 🔵 XSS — `back-office-page.php:272` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/back-office-page.php
+++ b/back-office-page.php
@@ -272 +272 @@
+// FIX: esc_html( $title )   /* or esc_attr / wp_kses_post depending on context */
 else { echo '<label'.$title.'><input type="checkbox" name="'.$name.'" id="'.$name.'" value="yes"'.(in_array($key, $undisplayed_columns) ? '' : ' checked="checked"').' /> '.$value['name'].'</label><br />'; } } ?></td></tr>
```

### 🔵 XSS — `back-office-page.php:282` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/back-office-page.php
+++ b/back-office-page.php
@@ -282 +282 @@
+// FIX: esc_html( $title )   /* or esc_attr / wp_kses_post depending on context */
 else { echo '<label'.$title.'><input type="checkbox" name="'.$name.'" id="'.$name.'" value="yes"'.(in_array($key, $undisplayed_rows) ? '' : ' checked="checked"').' /> '.$value['name'].'</label><br />'; } } ?></td></tr>
```

### 🔵 XSS — `back-office-page.php:310` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/back-office-page.php
+++ b/back-office-page.php
@@ -310 +310 @@
+// FIX: esc_html( $fields )   /* or esc_attr / wp_kses_post depending on context */
 foreach ($fields as $field) { echo 'default_values["'.$field.'"] = "'.str_replace(array('\\', '"', "\r", "\n", 'script'), array('\\\\', '\"', "\\r", "\\n", 'scr"+"ipt'), $initial_options['back_office'][$field]).'";'."\n"; }
```

### 🔵 XSS — `back-office-page.php:317` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/back-office-page.php
+++ b/back-office-page.php
@@ -317 +317 @@
+// FIX: esc_html( $field )   /* or esc_attr / wp_kses_post depending on context */
 <?php foreach (array('reset_links' => 'top', 'reset_menu_items' => 'menu') as $field => $location) { if (isset($_POST[$field])) { echo 'window.location = \'#'.$location.'\';'; } }
```

### 🔵 XSS — `back-office-page.php:320` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/back-office-page.php
+++ b/back-office-page.php
@@ -320 +320 @@
+// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 echo 'window.location = \'#'.str_replace('_', '-', $key).'-page-custom-fields-module\';'; } } ?>
```

### 🔵 SQLI — `form-page.php:17` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Both engines agree input reaches wpdb->get_row, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -17 +17 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $category )   /* never interpolate raw */
 $category = $wpdb->get_row("SELECT category_id FROM ".$wpdb->prefix."contact_manager_forms_categories WHERE id = ".$_GET['id'], OBJECT);
```

### 🔵 SQLI — `form-page.php:19` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Both engines agree input reaches wpdb->query, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -19 +19 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->query("UPDATE ".$wpdb->prefix."contact_manager_".$table." SET category_id = ".$category->category_id." WHERE category_id = ".$_GET['id']); } }
```

### 🔵 SQLI — `form-page.php:20` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Both engines agree input reaches wpdb->query, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -20 +20 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->query("DELETE FROM ".$wpdb->prefix."contact_manager_".$table_slug." WHERE id = ".$_GET['id']); } } ?>
```

### 🔵 XSS — `form-page.php:25` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -25 +25 @@
+// FIX: esc_html( $is_category )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div class="updated-notice"><p><strong>'.($is_category ? __('Category deleted.', 'contact-manager') : __('Form deleted.', 'contact-manager')).'</strong></p></div>
```

### 🔵 XSS — `form-page.php:33` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -33 +33 @@
+// FIX: esc_html( $is_category )   /* or esc_attr / wp_kses_post depending on context */
 <p style="font-size: 1.2em;"><strong style="color: #c00000;"><?php echo ($is_category ? __('Do you really want to permanently delete this category?', 'contact-manager') : __('Do you really want to permanently delete this form?', 'contact-manager')); ?></strong></p>
```

### 🔵 SQLI — `form-page.php:55` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Both engines agree input reaches wpdb->get_row, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -55 +55 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $item_data )   /* never interpolate raw */
 $item_data = $wpdb->get_row("SELECT * FROM ".$wpdb->prefix."contact_manager_".$table_slug." WHERE id = ".$_GET['id'], OBJECT);
```

### 🔵 XSS — `form-page.php:60` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -60 +60 @@
+// FIX: esc_html( $is_category )   /* or esc_attr / wp_kses_post depending on context */
 elseif (!headers_sent()) { header('Location: admin.php?page=contact-manager-forms'.($is_category ? '-categories' : '')); exit(); }
```

### 🔵 OPEN_REDIRECT — `form-page.php:60` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -60 +60 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $is_category, home_url() ) )
 elseif (!headers_sent()) { header('Location: admin.php?page=contact-manager-forms'.($is_category ? '-categories' : '')); exit(); }
```

### 🔵 HEADER_INJECTION — `form-page.php:60` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -60 +60 @@
+// FIX: strip CR/LF and sanitize before header( $is_category )
 elseif (!headers_sent()) { header('Location: admin.php?page=contact-manager-forms'.($is_category ? '-categories' : '')); exit(); }
```

### 🔵 XSS — `form-page.php:61` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -61 +61 @@
+// FIX: esc_html( $is_category )   /* or esc_attr / wp_kses_post depending on context */
 else { echo '<script>window.location = "admin.php?page=contact-manager-forms'.($is_category ? '-categories' : '').'";</script>'; } }
```

### 🔵 XSS — `form-page.php:78` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -78 +78 @@
+// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div class="updated-notice"><p><strong>'.(isset($_GET['id']) ? ($is_category ? __('Category updated.', 'contact-manager') : __('Form updated.', 'contact-manager')) : ($is_category ? __('Category saved.', 'contact-manager') : __('Form saved.', 'contact-manager'))).'</strong></p></div>
```

### 🔵 XSS — `form-page.php:167` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -167 +167 @@
+// FIX: esc_html( $_POST['gift_instructions'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><textarea style="float: left; margin-right: 1em; width: 75%;" name="gift_instructions" id="gift_instructions" rows="5" cols="75"><?php echo $_POST['gift_instructions']; ?></textarea>
```

### 🔵 XSS — `form-page.php:169` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -169 +169 @@
+// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 <tr style="vertical-align: top;"><th scope="row" style="width: 20%;"></th><td><input type="submit" class="button-secondary" name="submit" value="<?php echo (isset($_GET['id']) ? __('Update', 'contact-manager') : __('Save', 'contact-manager')); ?>" /></td></tr>
```

### 🔵 XSS — `form-page.php:179` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -179 +179 @@
+// FIX: esc_html( $_POST['maximum_messages_quantity_per_sender'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><textarea style="padding: 0 0.25em; height: 1.75em; width: 25%;" name="maximum_messages_quantity_per_sender" id="maximum_messages_quantity_per_sender" rows="1" cols="25" onchange="kleor_update_form(this.form);"><?php echo (!is_numeric($_POST['maximum_messages_quantity_per_sender']) ? '' : $_POST['maximum_messages_quantity_per_sender']); ?></textarea>
```

### 🔵 XSS — `form-page.php:185` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -185 +185 @@
+// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 <?php if (isset($_GET['id'])) { echo '<br /><a id="messages-count-link" style="text-decoration: none;'.($_POST['messages_count'] > 0 ? '' : ' display: none;').'" '.$ids_fields_links_markup.' href="admin.php?page=contact-manager-messages&amp;form_id='.$_GET['id'].'&amp;start_date=0">'.__('Display the messages', 'contact-manager').'</a>
```

### 🔵 XSS — `form-page.php:189` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -189 +189 @@
+// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 <tr style="vertical-align: top;"><th scope="row" style="width: 20%;"></th><td><input type="submit" class="button-secondary" name="submit" value="<?php echo (isset($_GET['id']) ? __('Update', 'contact-manager') : __('Save', 'contact-manager')); ?>" /></td></tr>
```

### 🔵 XSS — `form-page.php:200` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -200 +200 @@
+// FIX: esc_html( $_POST['code'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><span style="float: left; width: 75%;"><textarea style="margin-right: 1em; width: 98%;" name="code" id="code" rows="15" cols="75"><?php echo $_POST['code']; ?></textarea><br />
```

### 🔵 XSS — `form-page.php:213` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -213 +213 @@
+// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><input type="submit" class="button-secondary" name="submit" value="<?php echo (isset($_GET['id']) ? __('Update', 'contact-manager') : __('Save', 'contact-manager')); ?>" /></td></tr>
```

### 🔵 XSS — `form-page.php:220` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -220 +220 @@
+// FIX: esc_html( $_POST['unfilled_fields_message'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><textarea style="padding: 0 0.25em; height: 1.75em; width: 75%;" name="unfilled_fields_message" id="unfilled_fields_message" rows="1" cols="75"><?php echo $_POST['unfilled_fields_message']; ?></textarea><br />
```

### 🔵 XSS — `form-page.php:223` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -223 +223 @@
+// FIX: esc_html( $_POST['unfilled_field_message'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><textarea style="padding: 0 0.25em; height: 1.75em; width: 75%;" name="unfilled_field_message" id="unfilled_field_message" rows="1" cols="75"><?php echo $_POST['unfilled_field_message']; ?></textarea><br />
```

### 🔵 XSS — `form-page.php:226` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -226 +226 @@
+// FIX: esc_html( $_POST['invalid_fields_message'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><textarea style="padding: 0 0.25em; height: 1.75em; width: 75%;" name="invalid_fields_message" id="invalid_fields_message" rows="1" cols="75"><?php echo $_POST['invalid_fields_message']; ?></textarea><br />
```

### 🔵 XSS — `form-page.php:229` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -229 +229 @@
+// FIX: esc_html( $_POST['invalid_field_message'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><textarea style="padding: 0 0.25em; height: 1.75em; width: 75%;" name="invalid_field_message" id="invalid_field_message" rows="1" cols="75"><?php echo $_POST['invalid_field_message']; ?></textarea><br />
```

### 🔵 XSS — `form-page.php:232` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -232 +232 @@
+// FIX: esc_html( $_POST['invalid_email_address_message'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><textarea style="padding: 0 0.25em; height: 1.75em; width: 75%;" name="invalid_email_address_message" id="invalid_email_address_message" rows="1" cols="75"><?php echo $_POST['invalid_email_address_message']; ?></textarea><br />
```

### 🔵 XSS — `form-page.php:235` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -235 +235 @@
+// FIX: esc_html( $_POST['invalid_captcha_message'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><textarea style="padding: 0 0.25em; height: 1.75em; width: 75%;" name="invalid_captcha_message" id="invalid_captcha_message" rows="1" cols="75"><?php echo $_POST['invalid_captcha_message']; ?></textarea><br />
```

### 🔵 XSS — `form-page.php:238` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -238 +238 @@
+// FIX: esc_html( $_POST['failed_upload_message'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><textarea style="padding: 0 0.25em; height: 1.75em; width: 75%;" name="failed_upload_message" id="failed_upload_message" rows="1" cols="75"><?php echo $_POST['failed_upload_message']; ?></textarea><br />
```

### 🔵 XSS — `form-page.php:241` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -241 +241 @@
+// FIX: esc_html( $_POST['too_large_file_message'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><textarea style="padding: 0 0.25em; height: 1.75em; width: 75%;" name="too_large_file_message" id="too_large_file_message" rows="1" cols="75"><?php echo $_POST['too_large_file_message']; ?></textarea><br />
```

### 🔵 XSS — `form-page.php:244` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -244 +244 @@
+// FIX: esc_html( $_POST['unauthorized_extension_message'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><textarea style="padding: 0 0.25em; height: 1.75em; width: 75%;" name="unauthorized_extension_message" id="unauthorized_extension_message" rows="1" cols="75"><?php echo $_POST['unauthorized_extension_message']; ?></textarea><br />
```

### 🔵 XSS — `form-page.php:247` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -247 +247 @@
+// FIX: esc_html( $_POST['maximum_messages_quantity_reached_message'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><textarea style="padding: 0 0.25em; height: 1.75em; width: 75%;" name="maximum_messages_quantity_reached_message" id="maximum_messages_quantity_reached_message" rows="1" cols="75"><?php echo $_POST['maximum_messages_quantity_reached_message']; ?></textarea><br />
```

### 🔵 XSS — `form-page.php:250` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -250 +250 @@
+// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><input type="submit" class="button-secondary" name="submit" value="<?php echo (isset($_GET['id']) ? __('Update', 'contact-manager') : __('Save', 'contact-manager')); ?>" /></td></tr>
```

### 🔵 XSS — `form-page.php:262` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -262 +262 @@
+// FIX: esc_html( $default_options_select_fields[] )   /* or esc_attr / wp_kses_post depending on context */
 <option value=""<?php $default_options_select_fields[] = 'messages_registration_enabled'; if ($_POST['messages_registration_enabled'] == '') { echo ' selected="selected"'; } ?> id="messages_registration_enabled_default_option"><?php _e('Default option', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:263` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -263 +263 @@
+// FIX: esc_html( $_POST['messages_registration_enabled'] )   /* or esc_attr / wp_kses_post depending on context */
 <option value="yes"<?php if ($_POST['messages_registration_enabled'] == 'yes') { echo ' selected="selected"'; } ?>><?php _e('Yes', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:264` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -264 +264 @@
+// FIX: esc_html( $_POST['messages_registration_enabled'] )   /* or esc_attr / wp_kses_post depending on context */
 <option value="no"<?php if ($_POST['messages_registration_enabled'] == 'no') { echo ' selected="selected"'; } ?>><?php _e('No', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:269` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -269 +269 @@
+// FIX: esc_html( $_POST['maximum_messages_quantity'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><textarea style="padding: 0 0.25em; height: 1.75em; width: 25%;" name="maximum_messages_quantity" id="maximum_messages_quantity" rows="1" cols="25" onchange="kleor_update_form(this.form);"><?php echo ($_POST['maximum_messages_quantity'] === 'unlimited' ? 'i' : $_POST['maximum_messages_quantity']); ?></textarea>
```

### 🔵 XSS — `form-page.php:272` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -272 +272 @@
+// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 <tr style="vertical-align: top;"><th scope="row" style="width: 20%;"></th><td><input type="submit" class="button-secondary" name="submit" value="<?php echo (isset($_GET['id']) ? __('Update', 'contact-manager') : __('Save', 'contact-manager')); ?>" /></td></tr>
```

### 🔵 XSS — `form-page.php:283` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -283 +283 @@
+// FIX: esc_html( $default_options_select_fields[] )   /* or esc_attr / wp_kses_post depending on context */
 <option value=""<?php $default_options_select_fields[] = 'message_confirmation_email_sent'; if ($_POST['message_confirmation_email_sent'] == '') { echo ' selected="selected"'; } ?> id="message_confirmation_email_sent_default_option"><?php _e('Default option', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:284` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -284 +284 @@
+// FIX: esc_html( $_POST['message_confirmation_email_sent'] )   /* or esc_attr / wp_kses_post depending on context */
 <option value="yes"<?php if ($_POST['message_confirmation_email_sent'] == 'yes') { echo ' selected="selected"'; } ?>><?php _e('Yes', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:285` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -285 +285 @@
+// FIX: esc_html( $_POST['message_confirmation_email_sent'] )   /* or esc_attr / wp_kses_post depending on context */
 <option value="no"<?php if ($_POST['message_confirmation_email_sent'] == 'no') { echo ' selected="selected"'; } ?>><?php _e('No', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:288` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -288 +288 @@
+// FIX: esc_html( $_POST['message_confirmation_email_sender'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><textarea style="padding: 0 0.25em; height: 1.75em; width: 75%;" name="message_confirmation_email_sender" id="message_confirmation_email_sender" rows="1" cols="75"><?php echo $_POST['message_confirmation_email_sender']; ?></textarea><br />
```

### 🔵 XSS — `form-page.php:291` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -291 +291 @@
+// FIX: esc_html( $_POST['message_confirmation_email_receiver'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><textarea style="padding: 0 0.25em; height: 1.75em; width: 75%;" name="message_confirmation_email_receiver" id="message_confirmation_email_receiver" rows="1" cols="75"><?php echo $_POST['message_confirmation_email_receiver']; ?></textarea><br />
```

### 🔵 XSS — `form-page.php:295` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -295 +295 @@
+// FIX: esc_html( $_POST['message_confirmation_email_subject'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><textarea style="padding: 0 0.25em; height: 1.75em; width: 75%;" name="message_confirmation_email_subject" id="message_confirmation_email_subject" rows="1" cols="75"><?php echo $_POST['message_confirmation_email_subject']; ?></textarea><br />
```

### 🔵 XSS — `form-page.php:298` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -298 +298 @@
+// FIX: esc_html( $_POST['message_confirmation_email_body'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><textarea style="float: left; margin-right: 1em; width: 75%;" name="message_confirmation_email_body" id="message_confirmation_email_body" rows="15" cols="75"><?php echo $_POST['message_confirmation_email_body']; ?></textarea>
```

### 🔵 XSS — `form-page.php:301` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -301 +301 @@
+// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 <tr style="vertical-align: top;"><th scope="row" style="width: 20%;"></th><td><input type="submit" class="button-secondary" name="submit" value="<?php echo (isset($_GET['id']) ? __('Update', 'contact-manager') : __('Save', 'contact-manager')); ?>" /></td></tr>
```

### 🔵 XSS — `form-page.php:312` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -312 +312 @@
+// FIX: esc_html( $default_options_select_fields[] )   /* or esc_attr / wp_kses_post depending on context */
 <option value=""<?php $default_options_select_fields[] = 'message_notification_email_sent'; if ($_POST['message_notification_email_sent'] == '') { echo ' selected="selected"'; } ?> id="message_notification_email_sent_default_option"><?php _e('Default option', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:313` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -313 +313 @@
+// FIX: esc_html( $_POST['message_notification_email_sent'] )   /* or esc_attr / wp_kses_post depending on context */
 <option value="yes"<?php if ($_POST['message_notification_email_sent'] == 'yes') { echo ' selected="selected"'; } ?>><?php _e('Yes', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:314` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -314 +314 @@
+// FIX: esc_html( $_POST['message_notification_email_sent'] )   /* or esc_attr / wp_kses_post depending on context */
 <option value="no"<?php if ($_POST['message_notification_email_sent'] == 'no') { echo ' selected="selected"'; } ?>><?php _e('No', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:317` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -317 +317 @@
+// FIX: esc_html( $_POST['message_notification_email_sender'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><textarea style="padding: 0 0.25em; height: 1.75em; width: 75%;" name="message_notification_email_sender" id="message_notification_email_sender" rows="1" cols="75"><?php echo $_POST['message_notification_email_sender']; ?></textarea><br />
```

### 🔵 XSS — `form-page.php:320` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -320 +320 @@
+// FIX: esc_html( $_POST['message_notification_email_receiver'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><textarea style="padding: 0 0.25em; height: 1.75em; width: 75%;" name="message_notification_email_receiver" id="message_notification_email_receiver" rows="1" cols="75"><?php echo $_POST['message_notification_email_receiver']; ?></textarea><br />
```

### 🔵 XSS — `form-page.php:324` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -324 +324 @@
+// FIX: esc_html( $_POST['message_notification_email_subject'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><textarea style="padding: 0 0.25em; height: 1.75em; width: 75%;" name="message_notification_email_subject" id="message_notification_email_subject" rows="1" cols="75"><?php echo $_POST['message_notification_email_subject']; ?></textarea><br />
```

### 🔵 XSS — `form-page.php:327` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -327 +327 @@
+// FIX: esc_html( $_POST['message_notification_email_body'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><textarea style="float: left; margin-right: 1em; width: 75%;" name="message_notification_email_body" id="message_notification_email_body" rows="15" cols="75"><?php echo $_POST['message_notification_email_body']; ?></textarea>
```

### 🔵 XSS — `form-page.php:330` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -330 +330 @@
+// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 <tr style="vertical-align: top;"><th scope="row" style="width: 20%;"></th><td><input type="submit" class="button-secondary" name="submit" value="<?php echo (isset($_GET['id']) ? __('Update', 'contact-manager') : __('Save', 'contact-manager')); ?>" /></td></tr>
```

### 🔵 XSS — `form-page.php:343` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -343 +343 @@
+// FIX: esc_html( $default_options_select_fields[] )   /* or esc_attr / wp_kses_post depending on context */
 <option value=""<?php $default_options_select_fields[] = 'sender_subscribed_to_autoresponder'; if ($_POST['sender_subscribed_to_autoresponder'] == '') { echo ' selected="selected"'; } ?> id="sender_subscribed_to_autoresponder_default_option"><?php _e('Default option', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:344` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -344 +344 @@
+// FIX: esc_html( $_POST['sender_subscribed_to_autoresponder'] )   /* or esc_attr / wp_kses_post depending on context */
 <option value="yes"<?php if ($_POST['sender_subscribed_to_autoresponder'] == 'yes') { echo ' selected="selected"'; } ?>><?php _e('Yes', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:345` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -345 +345 @@
+// FIX: esc_html( $_POST['sender_subscribed_to_autoresponder'] )   /* or esc_attr / wp_kses_post depending on context */
 <option value="no"<?php if ($_POST['sender_subscribed_to_autoresponder'] == 'no') { echo ' selected="selected"'; } ?>><?php _e('No', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:350` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -350 +350 @@
+// FIX: esc_html( $default_options_select_fields[] )   /* or esc_attr / wp_kses_post depending on context */
 $default_options_select_fields[] = 'sender_autoresponder'; echo '<option value=""'.($autoresponder == '' ? ' selected="selected"' : '').' id="sender_autoresponder_default_option">'.__('Default option', 'contact-manager').'</option>'."\n";
```

### 🔵 XSS — `form-page.php:352` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -352 +352 @@
+// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 echo '<option value="'.$key.'"'.($autoresponder == $key ? ' selected="selected"' : '').'>'.$key.'</option>'."\n"; } ?>
```

### 🔵 XSS — `form-page.php:355` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -355 +355 @@
+// FIX: esc_html( $_POST['sender_autoresponder_list'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><textarea style="padding: 0 0.25em; height: 1.75em; width: 50%;" name="sender_autoresponder_list" id="sender_autoresponder_list" rows="1" cols="50"><?php echo $_POST['sender_autoresponder_list']; ?></textarea><br />
```

### 🔵 XSS — `form-page.php:358` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -358 +358 @@
+// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 <tr style="vertical-align: top;"><th scope="row" style="width: 20%;"></th><td><input type="submit" class="button-secondary" name="submit" value="<?php echo (isset($_GET['id']) ? __('Update', 'contact-manager') : __('Save', 'contact-manager')); ?>" /></td></tr>
```

### 🔵 XSS — `form-page.php:369` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -369 +369 @@
+// FIX: esc_html( $default_options_select_fields[] )   /* or esc_attr / wp_kses_post depending on context */
 <option value=""<?php $default_options_select_fields[] = 'sender_subscribed_as_a_client'; if ($_POST['sender_subscribed_as_a_client'] == '') { echo ' selected="selected"'; } ?> id="sender_subscribed_as_a_client_default_option"><?php _e('Default option', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:370` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -370 +370 @@
+// FIX: esc_html( $_POST['sender_subscribed_as_a_client'] )   /* or esc_attr / wp_kses_post depending on context */
 <option value="yes"<?php if ($_POST['sender_subscribed_as_a_client'] == 'yes') { echo ' selected="selected"'; } ?>><?php _e('Yes', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:371` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -371 +371 @@
+// FIX: esc_html( $_POST['sender_subscribed_as_a_client'] )   /* or esc_attr / wp_kses_post depending on context */
 <option value="no"<?php if ($_POST['sender_subscribed_as_a_client'] == 'no') { echo ' selected="selected"'; } ?>><?php _e('No', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:379` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -379 +379 @@
+// FIX: esc_html( $default_options_select_fields[] )   /* or esc_attr / wp_kses_post depending on context */
 <option value=""<?php $default_options_select_fields[] = 'sender_client_category_id'; if ($_POST['sender_client_category_id'] == '') { echo ' selected="selected"'; } ?> id="sender_client_category_id_default_option"><?php _e('Default option', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:380` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -380 +380 @@
+// FIX: esc_html( $_POST['sender_client_category_id'] )   /* or esc_attr / wp_kses_post depending on context */
 <option value="0"<?php if ($_POST['sender_client_category_id'] == '0') { echo ' selected="selected"'; } ?>><?php _e('None ', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:382` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -382 +382 @@
+// FIX: esc_html( $category )   /* or esc_attr / wp_kses_post depending on context */
 echo '<option value="'.$category->id.'"'.($_POST['sender_client_category_id'] == $category->id ? ' selected="selected"' : '').'>'.kleor_do_shortcode($category->name).'</option>'."\n"; } ?>
```

### 🔵 XSS — `form-page.php:388` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -388 +388 @@
+// FIX: esc_html( $back_office_options )   /* or esc_attr / wp_kses_post depending on context */
 echo '<span id="sender-client-category-id-links">'.contact_manager_pages_field_links($back_office_options, 'sender_client_category_id', $applied_value).'</span>'; } ?></td></tr>
```

### 🔵 XSS — `form-page.php:392` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -392 +392 @@
+// FIX: esc_html( $default_options_select_fields[] )   /* or esc_attr / wp_kses_post depending on context */
 <option value=""<?php $default_options_select_fields[] = 'sender_client_status'; if ($_POST['sender_client_status'] == '') { echo ' selected="selected"'; } ?> id="sender_client_status_default_option"><?php _e('Default option', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:393` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -393 +393 @@
+// FIX: esc_html( $_POST['sender_client_status'] )   /* or esc_attr / wp_kses_post depending on context */
 <option value="active"<?php if ($_POST['sender_client_status'] == 'active') { echo ' selected="selected"'; } ?>><?php _e('Active', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:394` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -394 +394 @@
+// FIX: esc_html( $_POST['sender_client_status'] )   /* or esc_attr / wp_kses_post depending on context */
 <option value="inactive"<?php if ($_POST['sender_client_status'] == 'inactive') { echo ' selected="selected"'; } ?>><?php _e('Inactive', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:399` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -399 +399 @@
+// FIX: esc_html( $default_options_select_fields[] )   /* or esc_attr / wp_kses_post depending on context */
 <option value=""<?php $default_options_select_fields[] = 'commerce_registration_confirmation_email_sent'; if ($_POST['commerce_registration_confirmation_email_sent'] == '') { echo ' selected="selected"'; } ?> id="commerce_registration_confirmation_email_sent_default_option"><?php _e('Default option', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:400` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -400 +400 @@
+// FIX: esc_html( $_POST['commerce_registration_confirmation_email_sent'] )   /* or esc_attr / wp_kses_post depending on context */
 <option value="yes"<?php if ($_POST['commerce_registration_confirmation_email_sent'] == 'yes') { echo ' selected="selected"'; } ?>><?php _e('Yes', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:401` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -401 +401 @@
+// FIX: esc_html( $_POST['commerce_registration_confirmation_email_sent'] )   /* or esc_attr / wp_kses_post depending on context */
 <option value="no"<?php if ($_POST['commerce_registration_confirmation_email_sent'] == 'no') { echo ' selected="selected"'; } ?>><?php _e('No', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:406` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -406 +406 @@
+// FIX: esc_html( $default_options_select_fields[] )   /* or esc_attr / wp_kses_post depending on context */
 <option value=""<?php $default_options_select_fields[] = 'commerce_registration_notification_email_sent'; if ($_POST['commerce_registration_notification_email_sent'] == '') { echo ' selected="selected"'; } ?> id="commerce_registration_notification_email_sent_default_option"><?php _e('Default option', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:407` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -407 +407 @@
+// FIX: esc_html( $_POST['commerce_registration_notification_email_sent'] )   /* or esc_attr / wp_kses_post depending on context */
 <option value="yes"<?php if ($_POST['commerce_registration_notification_email_sent'] == 'yes') { echo ' selected="selected"'; } ?>><?php _e('Yes', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:408` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -408 +408 @@
+// FIX: esc_html( $_POST['commerce_registration_notification_email_sent'] )   /* or esc_attr / wp_kses_post depending on context */
 <option value="no"<?php if ($_POST['commerce_registration_notification_email_sent'] == 'no') { echo ' selected="selected"'; } ?>><?php _e('No', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:411` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -411 +411 @@
+// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 <tr style="vertical-align: top;"><th scope="row" style="width: 20%;"></th><td><input type="submit" class="button-secondary" name="submit" value="<?php echo (isset($_GET['id']) ? __('Update', 'contact-manager') : __('Save', 'contact-manager')); ?>" /></td></tr>
```

### 🔵 XSS — `form-page.php:422` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -422 +422 @@
+// FIX: esc_html( $default_options_select_fields[] )   /* or esc_attr / wp_kses_post depending on context */
 <option value=""<?php $default_options_select_fields[] = 'sender_subscribed_to_affiliate_program'; if ($_POST['sender_subscribed_to_affiliate_program'] == '') { echo ' selected="selected"'; } ?> id="sender_subscribed_to_affiliate_program_default_option"><?php _e('Default option', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:423` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -423 +423 @@
+// FIX: esc_html( $_POST['sender_subscribed_to_affiliate_program'] )   /* or esc_attr / wp_kses_post depending on context */
 <option value="yes"<?php if ($_POST['sender_subscribed_to_affiliate_program'] == 'yes') { echo ' selected="selected"'; } ?>><?php _e('Yes', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:424` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -424 +424 @@
+// FIX: esc_html( $_POST['sender_subscribed_to_affiliate_program'] )   /* or esc_attr / wp_kses_post depending on context */
 <option value="no"<?php if ($_POST['sender_subscribed_to_affiliate_program'] == 'no') { echo ' selected="selected"'; } ?>><?php _e('No', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:432` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -432 +432 @@
+// FIX: esc_html( $default_options_select_fields[] )   /* or esc_attr / wp_kses_post depending on context */
 <option value=""<?php $default_options_select_fields[] = 'sender_affiliate_category_id'; if ($_POST['sender_affiliate_category_id'] == '') { echo ' selected="selected"'; } ?> id="sender_affiliate_category_id_default_option"><?php _e('Default option', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:433` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -433 +433 @@
+// FIX: esc_html( $_POST['sender_affiliate_category_id'] )   /* or esc_attr / wp_kses_post depending on context */
 <option value="0"<?php if ($_POST['sender_affiliate_category_id'] == '0') { echo ' selected="selected"'; } ?>><?php _e('None ', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:435` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -435 +435 @@
+// FIX: esc_html( $category )   /* or esc_attr / wp_kses_post depending on context */
 echo '<option value="'.$category->id.'"'.($_POST['sender_affiliate_category_id'] == $category->id ? ' selected="selected"' : '').'>'.kleor_do_shortcode($category->name).'</option>'."\n"; } ?>
```

### 🔵 XSS — `form-page.php:441` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -441 +441 @@
+// FIX: esc_html( $back_office_options )   /* or esc_attr / wp_kses_post depending on context */
 echo '<span id="sender-affiliate-category-id-links">'.contact_manager_pages_field_links($back_office_options, 'sender_affiliate_category_id', $applied_value).'</span>'; } ?></td></tr>
```

### 🔵 XSS — `form-page.php:445` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -445 +445 @@
+// FIX: esc_html( $default_options_select_fields[] )   /* or esc_attr / wp_kses_post depending on context */
 <option value=""<?php $default_options_select_fields[] = 'sender_affiliate_status'; if ($_POST['sender_affiliate_status'] == '') { echo ' selected="selected"'; } ?> id="sender_affiliate_status_default_option"><?php _e('Default option', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:446` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -446 +446 @@
+// FIX: esc_html( $_POST['sender_affiliate_status'] )   /* or esc_attr / wp_kses_post depending on context */
 <option value="active"<?php if ($_POST['sender_affiliate_status'] == 'active') { echo ' selected="selected"'; } ?>><?php _e('Active', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:447` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -447 +447 @@
+// FIX: esc_html( $_POST['sender_affiliate_status'] )   /* or esc_attr / wp_kses_post depending on context */
 <option value="inactive"<?php if ($_POST['sender_affiliate_status'] == 'inactive') { echo ' selected="selected"'; } ?>><?php _e('Inactive', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:452` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -452 +452 @@
+// FIX: esc_html( $default_options_select_fields[] )   /* or esc_attr / wp_kses_post depending on context */
 <option value=""<?php $default_options_select_fields[] = 'affiliation_registration_confirmation_email_sent'; if ($_POST['affiliation_registration_confirmation_email_sent'] == '') { echo ' selected="selected"'; } ?> id="affiliation_registration_confirmation_email_sent_default_option"><?php _e('Default option', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:453` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -453 +453 @@
+// FIX: esc_html( $_POST['affiliation_registration_confirmation_email_sent'] )   /* or esc_attr / wp_kses_post depending on context */
 <option value="yes"<?php if ($_POST['affiliation_registration_confirmation_email_sent'] == 'yes') { echo ' selected="selected"'; } ?>><?php _e('Yes', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:454` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -454 +454 @@
+// FIX: esc_html( $_POST['affiliation_registration_confirmation_email_sent'] )   /* or esc_attr / wp_kses_post depending on context */
 <option value="no"<?php if ($_POST['affiliation_registration_confirmation_email_sent'] == 'no') { echo ' selected="selected"'; } ?>><?php _e('No', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:459` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -459 +459 @@
+// FIX: esc_html( $default_options_select_fields[] )   /* or esc_attr / wp_kses_post depending on context */
 <option value=""<?php $default_options_select_fields[] = 'affiliation_registration_notification_email_sent'; if ($_POST['affiliation_registration_notification_email_sent'] == '') { echo ' selected="selected"'; } ?> id="affiliation_registration_notification_email_sent_default_option"><?php _e('Default option', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:460` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -460 +460 @@
+// FIX: esc_html( $_POST['affiliation_registration_notification_email_sent'] )   /* or esc_attr / wp_kses_post depending on context */
 <option value="yes"<?php if ($_POST['affiliation_registration_notification_email_sent'] == 'yes') { echo ' selected="selected"'; } ?>><?php _e('Yes', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:461` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -461 +461 @@
+// FIX: esc_html( $_POST['affiliation_registration_notification_email_sent'] )   /* or esc_attr / wp_kses_post depending on context */
 <option value="no"<?php if ($_POST['affiliation_registration_notification_email_sent'] == 'no') { echo ' selected="selected"'; } ?>><?php _e('No', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:464` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -464 +464 @@
+// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 <tr style="vertical-align: top;"><th scope="row" style="width: 20%;"></th><td><input type="submit" class="button-secondary" name="submit" value="<?php echo (isset($_GET['id']) ? __('Update', 'contact-manager') : __('Save', 'contact-manager')); ?>" /></td></tr>
```

### 🔵 XSS — `form-page.php:475` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -475 +475 @@
+// FIX: esc_html( $default_options_select_fields[] )   /* or esc_attr / wp_kses_post depending on context */
 <option value=""<?php $default_options_select_fields[] = 'sender_subscribed_to_members_areas'; if ($_POST['sender_subscribed_to_members_areas'] == '') { echo ' selected="selected"'; } ?> id="sender_subscribed_to_members_areas_default_option"><?php _e('Default option', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:476` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -476 +476 @@
+// FIX: esc_html( $_POST['sender_subscribed_to_members_areas'] )   /* or esc_attr / wp_kses_post depending on context */
 <option value="yes"<?php if ($_POST['sender_subscribed_to_members_areas'] == 'yes') { echo ' selected="selected"'; } ?>><?php _e('Yes', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:477` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -477 +477 @@
+// FIX: esc_html( $_POST['sender_subscribed_to_members_areas'] )   /* or esc_attr / wp_kses_post depending on context */
 <option value="no"<?php if ($_POST['sender_subscribed_to_members_areas'] == 'no') { echo ' selected="selected"'; } ?>><?php _e('No', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:481` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -481 +481 @@
+// FIX: esc_html( $_POST['sender_members_areas'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><textarea style="padding: 0 0.25em; height: 1.75em; width: 50%;" name="sender_members_areas" id="sender_members_areas" rows="1" cols="50" onkeyup="kleor_update_links(this.form); kleor_update_form(this.form);" onchange="kleor_update_links(this.form); kleor_update_form(this.form);"><?php echo $_POST['sender_members_areas']; ?></textarea>
```

### 🔵 XSS — `form-page.php:491` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -491 +491 @@
+// FIX: esc_html( $_POST['sender_members_areas_modifications'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><textarea style="float: left; margin-right: 1em; width: 50%;" name="sender_members_areas_modifications" id="sender_members_areas_modifications" rows="2" cols="50" onchange="kleor_update_form(this.form);"><?php echo $_POST['sender_members_areas_modifications']; ?></textarea>
```

### 🔵 XSS — `form-page.php:500` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -500 +500 @@
+// FIX: esc_html( $default_options_select_fields[] )   /* or esc_attr / wp_kses_post depending on context */
 <option value=""<?php $default_options_select_fields[] = 'sender_member_category_id'; if ($_POST['sender_member_category_id'] == '') { echo ' selected="selected"'; } ?> id="sender_member_category_id_default_option"><?php _e('Default option', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:501` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -501 +501 @@
+// FIX: esc_html( $_POST['sender_member_category_id'] )   /* or esc_attr / wp_kses_post depending on context */
 <option value="0"<?php if ($_POST['sender_member_category_id'] == '0') { echo ' selected="selected"'; } ?>><?php _e('None ', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:503` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -503 +503 @@
+// FIX: esc_html( $category )   /* or esc_attr / wp_kses_post depending on context */
 echo '<option value="'.$category->id.'"'.($_POST['sender_member_category_id'] == $category->id ? ' selected="selected"' : '').'>'.kleor_do_shortcode($category->name).'</option>'."\n"; } ?>
```

### 🔵 XSS — `form-page.php:512` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -512 +512 @@
+// FIX: esc_html( $back_office_options )   /* or esc_attr / wp_kses_post depending on context */
 echo '<span id="sender-member-category-id-links">'.contact_manager_pages_field_links($back_office_options, 'sender_member_category_id', $applied_value).'</span>'; } ?></td></tr>
```

### 🔵 XSS — `form-page.php:516` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -516 +516 @@
+// FIX: esc_html( $default_options_select_fields[] )   /* or esc_attr / wp_kses_post depending on context */
 <option value=""<?php $default_options_select_fields[] = 'sender_member_status'; if ($_POST['sender_member_status'] == '') { echo ' selected="selected"'; } ?> id="sender_member_status_default_option"><?php _e('Default option', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:517` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -517 +517 @@
+// FIX: esc_html( $_POST['sender_member_status'] )   /* or esc_attr / wp_kses_post depending on context */
 <option value="active"<?php if ($_POST['sender_member_status'] == 'active') { echo ' selected="selected"'; } ?>><?php _e('Active', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:518` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -518 +518 @@
+// FIX: esc_html( $_POST['sender_member_status'] )   /* or esc_attr / wp_kses_post depending on context */
 <option value="inactive"<?php if ($_POST['sender_member_status'] == 'inactive') { echo ' selected="selected"'; } ?>><?php _e('Inactive', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:523` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -523 +523 @@
+// FIX: esc_html( $default_options_select_fields[] )   /* or esc_attr / wp_kses_post depending on context */
 <option value=""<?php $default_options_select_fields[] = 'membership_registration_confirmation_email_sent'; if ($_POST['membership_registration_confirmation_email_sent'] == '') { echo ' selected="selected"'; } ?> id="membership_registration_confirmation_email_sent_default_option"><?php _e('Default option', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:524` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -524 +524 @@
+// FIX: esc_html( $_POST['membership_registration_confirmation_email_sent'] )   /* or esc_attr / wp_kses_post depending on context */
 <option value="yes"<?php if ($_POST['membership_registration_confirmation_email_sent'] == 'yes') { echo ' selected="selected"'; } ?>><?php _e('Yes', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:525` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -525 +525 @@
+// FIX: esc_html( $_POST['membership_registration_confirmation_email_sent'] )   /* or esc_attr / wp_kses_post depending on context */
 <option value="no"<?php if ($_POST['membership_registration_confirmation_email_sent'] == 'no') { echo ' selected="selected"'; } ?>><?php _e('No', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:530` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -530 +530 @@
+// FIX: esc_html( $default_options_select_fields[] )   /* or esc_attr / wp_kses_post depending on context */
 <option value=""<?php $default_options_select_fields[] = 'membership_registration_notification_email_sent'; if ($_POST['membership_registration_notification_email_sent'] == '') { echo ' selected="selected"'; } ?> id="membership_registration_notification_email_sent_default_option"><?php _e('Default option', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:531` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -531 +531 @@
+// FIX: esc_html( $_POST['membership_registration_notification_email_sent'] )   /* or esc_attr / wp_kses_post depending on context */
 <option value="yes"<?php if ($_POST['membership_registration_notification_email_sent'] == 'yes') { echo ' selected="selected"'; } ?>><?php _e('Yes', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:532` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -532 +532 @@
+// FIX: esc_html( $_POST['membership_registration_notification_email_sent'] )   /* or esc_attr / wp_kses_post depending on context */
 <option value="no"<?php if ($_POST['membership_registration_notification_email_sent'] == 'no') { echo ' selected="selected"'; } ?>><?php _e('No', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:535` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -535 +535 @@
+// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 <tr style="vertical-align: top;"><th scope="row" style="width: 20%;"></th><td><input type="submit" class="button-secondary" name="submit" value="<?php echo (isset($_GET['id']) ? __('Update', 'contact-manager') : __('Save', 'contact-manager')); ?>" /></td></tr>
```

### 🔵 XSS — `form-page.php:546` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -546 +546 @@
+// FIX: esc_html( $default_options_select_fields[] )   /* or esc_attr / wp_kses_post depending on context */
 <option value=""<?php $default_options_select_fields[] = 'sender_subscribed_as_a_user'; if ($_POST['sender_subscribed_as_a_user'] == '') { echo ' selected="selected"'; } ?> id="sender_subscribed_as_a_user_default_option"><?php _e('Default option', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:547` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -547 +547 @@
+// FIX: esc_html( $_POST['sender_subscribed_as_a_user'] )   /* or esc_attr / wp_kses_post depending on context */
 <option value="yes"<?php if ($_POST['sender_subscribed_as_a_user'] == 'yes') { echo ' selected="selected"'; } ?>><?php _e('Yes', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:548` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -548 +548 @@
+// FIX: esc_html( $_POST['sender_subscribed_as_a_user'] )   /* or esc_attr / wp_kses_post depending on context */
 <option value="no"<?php if ($_POST['sender_subscribed_as_a_user'] == 'no') { echo ' selected="selected"'; } ?>><?php _e('No', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:553` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -553 +553 @@
+// FIX: esc_html( $default_options_select_fields[] )   /* or esc_attr / wp_kses_post depending on context */
 <option value=""<?php $default_options_select_fields[] = 'sender_user_role'; if ($_POST['sender_user_role'] == '') { echo ' selected="selected"'; } ?> id="sender_user_role_default_option"><?php _e('Default option', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:555` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -555 +555 @@
+// FIX: esc_html( $role )   /* or esc_attr / wp_kses_post depending on context */
 echo '<option value="'.$role.'"'.($_POST['sender_user_role'] == $role ? ' selected="selected"' : '').'>'.$name.'</option>'."\n"; } ?>
```

### 🔵 XSS — `form-page.php:557` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -557 +557 @@
+// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 <tr style="vertical-align: top;"><th scope="row" style="width: 20%;"></th><td><input type="submit" class="button-secondary" name="submit" value="<?php echo (isset($_GET['id']) ? __('Update', 'contact-manager') : __('Save', 'contact-manager')); ?>" /></td></tr>
```

### 🔵 XSS — `form-page.php:568` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -568 +568 @@
+// FIX: esc_html( $default_options_select_fields[] )   /* or esc_attr / wp_kses_post depending on context */
 <option value=""<?php $default_options_select_fields[] = 'message_custom_instructions_executed'; if ($_POST['message_custom_instructions_executed'] == '') { echo ' selected="selected"'; } ?> id="message_custom_instructions_executed_default_option"><?php _e('Default option', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:569` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -569 +569 @@
+// FIX: esc_html( $_POST['message_custom_instructions_executed'] )   /* or esc_attr / wp_kses_post depending on context */
 <option value="yes"<?php if ($_POST['message_custom_instructions_executed'] == 'yes') { echo ' selected="selected"'; } ?>><?php _e('Yes', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:570` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -570 +570 @@
+// FIX: esc_html( $_POST['message_custom_instructions_executed'] )   /* or esc_attr / wp_kses_post depending on context */
 <option value="no"<?php if ($_POST['message_custom_instructions_executed'] == 'no') { echo ' selected="selected"'; } ?>><?php _e('No', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:574` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -574 +574 @@
+// FIX: esc_html( $_POST['message_custom_instructions'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><textarea style="float: left; margin-right: 1em; width: 75%;" name="message_custom_instructions" id="message_custom_instructions" rows="10" cols="75" <?php if (current_user_can('edit_plugins')) { echo 'placeholder="'.__('You can enter a PHP code or the path (relative to the directory in which your wp-config.php file is located) of a PHP file on your website. In the latter case, it\'s the PHP code of this file that will be executed.', 'contact-manager').'"'; } else { echo 'disabled="disabled" title="'.__('You don\'t have the capability required (edit_plugins) to change this code.', 'contact-manager').'"'; } ?>><?php echo $_POST['message_custom_instructions']; ?></textarea>
```

### 🔵 XSS — `form-page.php:577` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -577 +577 @@
+// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 <tr style="vertical-align: top;"><th scope="row" style="width: 20%;"></th><td><input type="submit" class="button-secondary" name="submit" value="<?php echo (isset($_GET['id']) ? __('Update', 'contact-manager') : __('Save', 'contact-manager')); ?>" /></td></tr>
```

### 🔵 XSS — `form-page.php:588` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -588 +588 @@
+// FIX: esc_html( $default_options_select_fields[] )   /* or esc_attr / wp_kses_post depending on context */
 <option value=""<?php $default_options_select_fields[] = 'affiliation_enabled'; if ($_POST['affiliation_enabled'] == '') { echo ' selected="selected"'; } ?> id="affiliation_enabled_default_option"><?php _e('Default option', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:589` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -589 +589 @@
+// FIX: esc_html( $_POST['affiliation_enabled'] )   /* or esc_attr / wp_kses_post depending on context */
 <option value="yes"<?php if ($_POST['affiliation_enabled'] == 'yes') { echo ' selected="selected"'; } ?>><?php _e('Yes', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:590` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -590 +590 @@
+// FIX: esc_html( $_POST['affiliation_enabled'] )   /* or esc_attr / wp_kses_post depending on context */
 <option value="no"<?php if ($_POST['affiliation_enabled'] == 'no') { echo ' selected="selected"'; } ?>><?php _e('No', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:600` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -600 +600 @@
-<td><textarea style="padding: 0 0.25em; height: 1.75em; width: 25%;" name="commission_amount" id="commission_amount" rows="1" cols="25" onchange="kleor_update_form(this.form);"><?php echo $_POST['commission_amount']; ?></textarea> <span style="vertical-align: 25%;"><?php echo $currency_code; ?></span> 
+// FIX: esc_html( $_POST['commission_amount'] )   /* or esc_attr / wp_kses_post depending on context */
+<td><textarea style="padding: 0 0.25em; height: 1.75em; width: 25%;" name="commission_amount" id="commission_amount" rows="1" cols="25" onchange="kleor_update_form(this.form);"><?php echo $_POST['commission_amount']; ?></textarea> <span style="vertical-align: 25%;"><?php echo $currency_code; ?></span>
```

### 🔵 XSS — `form-page.php:603` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -603 +603 @@
+// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><input type="submit" class="button-secondary" name="submit" value="<?php echo (isset($_GET['id']) ? __('Update', 'contact-manager') : __('Save', 'contact-manager')); ?>" /></td></tr>
```

### 🔵 XSS — `form-page.php:613` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -613 +613 @@
+// FIX: esc_html( $default_options_select_fields[] )   /* or esc_attr / wp_kses_post depending on context */
 <option value=""<?php $default_options_select_fields[] = 'commission2_enabled'; if ($_POST['commission2_enabled'] == '') { echo ' selected="selected"'; } ?> id="commission2_enabled_default_option"><?php _e('Default option', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:614` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -614 +614 @@
+// FIX: esc_html( $_POST['commission2_enabled'] )   /* or esc_attr / wp_kses_post depending on context */
 <option value="yes"<?php if ($_POST['commission2_enabled'] == 'yes') { echo ' selected="selected"'; } ?>><?php _e('Yes', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:615` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -615 +615 @@
+// FIX: esc_html( $_POST['commission2_enabled'] )   /* or esc_attr / wp_kses_post depending on context */
 <option value="no"<?php if ($_POST['commission2_enabled'] == 'no') { echo ' selected="selected"'; } ?>><?php _e('No', 'contact-manager'); ?></option>
```

### 🔵 XSS — `form-page.php:618` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -618 +618 @@
-<td><textarea style="padding: 0 0.25em; height: 1.75em; width: 25%;" name="commission2_amount" id="commission2_amount" rows="1" cols="25" onchange="kleor_update_form(this.form);"><?php echo $_POST['commission2_amount']; ?></textarea> <span style="vertical-align: 25%;"><?php echo $currency_code; ?></span> 
+// FIX: esc_html( $_POST['commission2_amount'] )   /* or esc_attr / wp_kses_post depending on context */
+<td><textarea style="padding: 0 0.25em; height: 1.75em; width: 25%;" name="commission2_amount" id="commission2_amount" rows="1" cols="25" onchange="kleor_update_form(this.form);"><?php echo $_POST['commission2_amount']; ?></textarea> <span style="vertical-align: 25%;"><?php echo $currency_code; ?></span>
```

### 🔵 XSS — `form-page.php:621` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -621 +621 @@
+// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><input type="submit" class="button-secondary" name="submit" value="<?php echo (isset($_GET['id']) ? __('Update', 'contact-manager') : __('Save', 'contact-manager')); ?>" /></td></tr>
```

### 🔵 LFI — `forms.php:84` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/forms.php
+++ b/forms.php
@@ -84 +84 @@
+// FIX: use an allowlist; validate_file($_POST[$prefix.'submit']) and restrict to a known base dir
 if ((isset($_POST[$prefix.'submit'])) && (!isset($GLOBALS[$prefix.'processed']))) { include contact_path('includes/forms/processing.php'); }
```

### 🔵 SQLI — `includes/update-form.php:54` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** capability
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Both engines agree input reaches wpdb->get_row, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/update-form.php
+++ b/includes/update-form.php
@@ -54 +54 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 $result = $wpdb->get_row("SELECT id FROM ".$wpdb->prefix."contact_manager_forms_categories WHERE name = '".str_replace(array("\\", "'"), array("", "''"), $_POST['name'])."'", OBJECT);
```

### 🔵 SQLI — `includes/update-form.php:58` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** capability
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Both engines agree input reaches wpdb->get_row, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/update-form.php
+++ b/includes/update-form.php
@@ -58 +58 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 else { $result = $wpdb->get_row("SELECT id FROM ".$wpdb->prefix."contact_manager_forms WHERE name = '".str_replace(array("\\", "'"), array("", "''"), $_POST['name'])."' AND date = '".$_POST['date']."'", OBJECT); }
```

### 🔵 SQLI — `includes/update-form.php:64` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** capability
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Both engines agree input reaches wpdb->query, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/update-form.php
+++ b/includes/update-form.php
@@ -64 +64 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->query("INSERT INTO ".$wpdb->prefix."contact_manager_".$table_slug." (".substr($keys_list, 0, -1).") VALUES(".substr($values_list, 0, -1).")"); } } }
```

### 🔵 SQLI — `includes/update-form.php:70` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** capability
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Both engines agree input reaches wpdb->get_row, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/update-form.php
+++ b/includes/update-form.php
@@ -70 +70 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
 $row = $wpdb->get_row("SELECT count(*) as total FROM ".$wpdb->prefix."contact_manager_messages WHERE form_id = ".$_GET['id'], OBJECT);
```

### 🔵 SQLI — `includes/update-form.php:73` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** capability
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Both engines agree input reaches wpdb->query, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/update-form.php
+++ b/includes/update-form.php
@@ -73 +73 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->query("UPDATE ".$wpdb->prefix."contact_manager_forms SET
```

### 🔵 SQLI — `includes/update-form.php:77` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** capability
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Both engines agree input reaches wpdb->get_results, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/update-form.php
+++ b/includes/update-form.php
@@ -77 +77 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $forms )   /* never interpolate raw */
 $forms = $wpdb->get_results("SELECT id, displays_count FROM ".$wpdb->prefix."contact_manager_forms WHERE id != ".$_GET['id'], OBJECT);
```

### 🔵 SQLI — `includes/update-form.php:80` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** capability
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Both engines agree input reaches wpdb->get_row, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/update-form.php
+++ b/includes/update-form.php
@@ -80 +80 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
 $row = $wpdb->get_row("SELECT count(*) as total FROM ".$wpdb->prefix."contact_manager_messages WHERE form_id = ".$form->id, OBJECT);
```

### 🔵 SQLI — `includes/update-form.php:83` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** capability
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Both engines agree input reaches wpdb->query, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/update-form.php
+++ b/includes/update-form.php
@@ -83 +83 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->query("UPDATE ".$wpdb->prefix."contact_manager_forms SET
```

### 🔵 SQLI — `includes/update-form.php:87` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** capability
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Both engines agree input reaches wpdb->query, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/update-form.php
+++ b/includes/update-form.php
@@ -87 +87 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $is_category )   /* never interpolate raw */
 if (!$is_category) { if (isset($_POST['submit'])) { $results = $wpdb->query("UPDATE ".$wpdb->prefix."contact_manager_".$table_slug." SET name = '".str_replace(array("\\", "'"), array("", "''"), $_POST['name'])."' WHERE id = ".$_GET['id']); } }
```

### 🔵 SQLI — `includes/update-form.php:89` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** capability
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Both engines agree input reaches wpdb->get_row, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/update-form.php
+++ b/includes/update-form.php
@@ -89 +89 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 $result = $wpdb->get_row("SELECT id FROM ".$wpdb->prefix."contact_manager_forms_categories WHERE name = '".str_replace(array("\\", "'"), array("", "''"), $_POST['name'])."' AND id != ".$_GET['id'], OBJECT);
```

### 🔵 SQLI — `includes/update-form.php:91` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** capability
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Both engines agree input reaches wpdb->query, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/update-form.php
+++ b/includes/update-form.php
@@ -91 +91 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $_POST['submit'] )   /* never interpolate raw */
 elseif (isset($_POST['submit'])) { $results = $wpdb->query("UPDATE ".$wpdb->prefix."contact_manager_forms_categories SET name = '".str_replace(array("\\", "'"), array("", "''"), $_POST['name'])."' WHERE id = ".$_GET['id']); } } }
```

### 🔵 SQLI — `includes/update-form.php:98` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** capability
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Both engines agree input reaches wpdb->query, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/update-form.php
+++ b/includes/update-form.php
@@ -98 +98 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->query("UPDATE ".$wpdb->prefix."contact_manager_".$table_slug." SET ".substr($list, 0, -1)." WHERE id = ".$_GET['id']); } }
```

### 🔵 SQLI — `includes/update-form.php:138` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/update-form.php
+++ b/includes/update-form.php
@@ -138 +138 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $_GET['id'] )   /* never interpolate raw */
 if (isset($_GET['id'])) { $current_item = $wpdb->get_row("SELECT * FROM ".$wpdb->prefix."contact_manager_messages WHERE id = ".$_GET['id'], OBJECT); }
```

### 🔵 SQLI — `includes/update-form.php:153` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/update-form.php
+++ b/includes/update-form.php
@@ -153 +153 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 $result = $wpdb->get_row("SELECT id FROM ".$wpdb->prefix."contact_manager_forms ORDER BY messages_count DESC LIMIT 1", OBJECT);
```

### 🔵 SQLI — `includes/update-form.php:156` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/update-form.php
+++ b/includes/update-form.php
@@ -156 +156 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $GLOBALS['contact_form_data'] )   /* never interpolate raw */
 $GLOBALS['contact_form_data'] = (array) $wpdb->get_row("SELECT * FROM ".$wpdb->prefix."contact_manager_forms WHERE id = ".$_POST['form_id'], OBJECT);
```

### 🔵 SQLI — `includes/update-form.php:185` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/update-form.php
+++ b/includes/update-form.php
@@ -185 +185 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 $result = $wpdb->get_row("SELECT login FROM ".$wpdb->prefix."affiliation_manager_affiliates WHERE id = ".$_POST['referrer'], OBJECT);
```

### 🔵 SQLI — `includes/update-form.php:190` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/update-form.php
+++ b/includes/update-form.php
@@ -190 +190 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 $result = $wpdb->get_row("SELECT login FROM ".$wpdb->prefix."affiliation_manager_affiliates WHERE (email_address = '".$_POST['referrer']."' OR paypal_email_address = '".$_POST['referrer']."')", OBJECT);
```

### 🔵 SQLI — `includes/update-form.php:204` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/update-form.php
+++ b/includes/update-form.php
@@ -204 +204 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $GLOBALS['affiliate_data'] )   /* never interpolate raw */
 $GLOBALS['affiliate_data'] = (array) $wpdb->get_row("SELECT * FROM ".$wpdb->prefix."affiliation_manager_affiliates WHERE login = '".$_POST['referrer']."'", OBJECT);
```

### 🔵 SQLI — `includes/update-form.php:225` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/update-form.php
+++ b/includes/update-form.php
@@ -225 +225 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 $result = $wpdb->get_row("SELECT referrer FROM ".$wpdb->prefix."affiliation_manager_affiliates WHERE login = '".$_POST['referrer']."'", OBJECT);
```

### 🔵 SQLI — `includes/update-form.php:231` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/update-form.php
+++ b/includes/update-form.php
@@ -231 +231 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 $result = $wpdb->get_row("SELECT login FROM ".$wpdb->prefix."affiliation_manager_affiliates WHERE id = ".$_POST['referrer2'], OBJECT);
```

### 🔵 SQLI — `includes/update-form.php:236` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/update-form.php
+++ b/includes/update-form.php
@@ -236 +236 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 $result = $wpdb->get_row("SELECT login FROM ".$wpdb->prefix."affiliation_manager_affiliates WHERE (email_address = '".$_POST['referrer2']."' OR paypal_email_address = '".$_POST['referrer2']."')", OBJECT);
```

### 🔵 SQLI — `includes/update-form.php:250` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/update-form.php
+++ b/includes/update-form.php
@@ -250 +250 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $GLOBALS['affiliate_data'] )   /* never interpolate raw */
 $GLOBALS['affiliate_data'] = (array) $wpdb->get_row("SELECT * FROM ".$wpdb->prefix."affiliation_manager_affiliates WHERE login = '".$_POST['referrer2']."'", OBJECT);
```

### 🔵 SQLI — `includes/update-form.php:290` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/update-form.php
+++ b/includes/update-form.php
@@ -290 +290 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $GLOBALS['referrer_data'] )   /* never interpolate raw */
 $GLOBALS['referrer_data'] = (array) $wpdb->get_row("SELECT * FROM ".$wpdb->prefix."affiliation_manager_affiliates WHERE login = '".$_POST['referrer']."'", OBJECT);
```

### 🔵 SQLI — `includes/update-form.php:353` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/update-form.php
+++ b/includes/update-form.php
@@ -353 +353 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 $result = $wpdb->get_results("SELECT id FROM ".$wpdb->prefix."contact_manager_messages WHERE email_address = '".$_POST['email_address']."' AND subject = '".str_replace(array("\\", "'"), array("", "''"), $_POST['subject'])."' AND content = '".str_replace(array("\\", "'"), array("", "''"), $_POST['content'])."' AND date = '".$_POST['date']."'", OBJECT);
```

### 🔵 SQLI — `includes/update-form.php:359` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** capability
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Both engines agree input reaches wpdb->get_row, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/update-form.php
+++ b/includes/update-form.php
@@ -359 +359 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $message_data )   /* never interpolate raw */
 $message_data = $wpdb->get_row("SELECT * FROM ".$wpdb->prefix."contact_manager_messages WHERE id = ".$_GET['id'], OBJECT);
```

### 🔵 SQLI — `includes/update-form.php:365` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/update-form.php
+++ b/includes/update-form.php
@@ -365 +365 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->query("UPDATE ".$wpdb->prefix."contact_manager_messages SET ".substr($list, 0, -1)." WHERE id = ".$_GET['id']);
```

### 🔵 SQLI — `includes/update-form.php:369` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** capability
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Both engines agree input reaches wpdb->get_row, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/update-form.php
+++ b/includes/update-form.php
@@ -369 +369 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $contact_form_data )   /* never interpolate raw */
 $contact_form_data = $wpdb->get_row("SELECT * FROM ".$wpdb->prefix."contact_manager_forms WHERE id = ".$message_data->form_id, OBJECT);
```

### 🔵 SQLI — `includes/update-form.php:373` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/update-form.php
+++ b/includes/update-form.php
@@ -373 +373 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->query("UPDATE ".$wpdb->prefix."contact_manager_forms SET messages_count = ".$messages_count." WHERE id = ".$message_data->form_id);
```

### 🔵 SQLI — `includes/update-form.php:380` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/update-form.php
+++ b/includes/update-form.php
@@ -380 +380 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->query("UPDATE ".$wpdb->prefix."contact_manager_forms SET
```

### 🔵 SQLI — `includes/update-form.php:423` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/update-form.php
+++ b/includes/update-form.php
@@ -423 +423 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
 $row = $wpdb->get_row("SELECT count(*) as total FROM ".$wpdb->prefix."contact_manager_messages", OBJECT);
```

### 🔵 SQLI — `includes/update-form.php:426` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/update-form.php
+++ b/includes/update-form.php
@@ -426 +426 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $n )   /* never interpolate raw */
 if ($n > 0) { $results = $wpdb->query("DELETE FROM ".$wpdb->prefix."contact_manager_messages ORDER BY date ASC LIMIT $n"); } }
```

### 🔵 XSS — `index.php:112` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -112 +112 @@
+// FIX: esc_html( $url )   /* or esc_attr / wp_kses_post depending on context */
 if (!headers_sent()) { header('Location: '.str_replace(array("'", '"', ';'), '', $url)); exit(); } } }
```

### 🔵 OPEN_REDIRECT — `index.php:112` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -112 +112 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $url, home_url() ) )
 if (!headers_sent()) { header('Location: '.str_replace(array("'", '"', ';'), '', $url)); exit(); } } }
```

### 🔵 HEADER_INJECTION — `index.php:112` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -112 +112 @@
+// FIX: strip CR/LF and sanitize before header( $url )
 if (!headers_sent()) { header('Location: '.str_replace(array("'", '"', ';'), '', $url)); exit(); } } }
```

### 🔵 SQLI — `message-page.php:14` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Both engines agree input reaches wpdb->get_row, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -14 +14 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $message_data )   /* never interpolate raw */
 $message_data = $wpdb->get_row("SELECT * FROM ".$wpdb->prefix."contact_manager_messages WHERE id = ".$_GET['id'], OBJECT);
```

### 🔵 SQLI — `message-page.php:18` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Both engines agree input reaches wpdb->query, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -18 +18 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->query("DELETE FROM ".$wpdb->prefix."contact_manager_messages WHERE id = ".$_GET['id']);
```

### 🔵 SQLI — `message-page.php:20` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Both engines agree input reaches wpdb->get_row, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -20 +20 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $contact_form_data )   /* never interpolate raw */
 $contact_form_data = $wpdb->get_row("SELECT * FROM ".$wpdb->prefix."contact_manager_forms WHERE id = ".$message_data->form_id, OBJECT);
```

### 🔵 SQLI — `message-page.php:25` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Both engines agree input reaches wpdb->query, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -25 +25 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->query("UPDATE ".$wpdb->prefix."contact_manager_forms SET messages_count = ".$messages_count." WHERE id = ".$contact_form_data->id);
```

### 🔵 SQLI — `message-page.php:70` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Both engines agree input reaches wpdb->get_row, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -70 +70 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $message_data )   /* never interpolate raw */
 $message_data = $wpdb->get_row("SELECT * FROM ".$wpdb->prefix."contact_manager_messages WHERE id = ".$_GET['id'], OBJECT);
```

### 🔵 XSS — `message-page.php:94` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -94 +94 @@
+// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div class="updated-notice"><p><strong>'.(isset($_GET['id']) ? __('Message updated.', 'contact-manager') : __('Message saved.', 'contact-manager')).'</strong></p></div>
```

### 🔵 XSS — `message-page.php:106` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -106 +106 @@
+// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 <?php if (isset($_GET['id'])) { echo '<tr style="vertical-align: top;"><th scope="row" style="width: 20%;"><strong><label for="id">'.__('ID', 'contact-manager').'</label></strong></th>
```

### 🔵 SQLI — `message-page.php:110` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -110 +110 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $_POST['form_id'] )   /* never interpolate raw */
 if ($_POST['form_id'] == 0) { $item = $wpdb->get_row("SELECT id FROM ".$wpdb->prefix."contact_manager_forms ORDER BY messages_count DESC", OBJECT); if ($item) { $_POST['form_id'] = $item->id; } }
```

### 🔵 XSS — `message-page.php:119` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -119 +119 @@
+// FIX: esc_html( $selector )   /* or esc_attr / wp_kses_post depending on context */
 <td><span id="form_id_selector"><?php if ($selector != '') { echo $selector; } else { ?><textarea style="padding: 0 0.25em; height: 1.75em; width: 25%;" name="form_id" id="form_id" rows="1" cols="25" onkeyup="<?php if (!isset($_GET['id'])) { echo "this.setAttribute('data-changed', 'yes'); "; } ?>if (this.value != '') { kleor_update_form(this.form); }" onchange="<?php if (!isset($_GET['id'])) { echo "this.setAttribute('data-changed', 'yes'); "; } ?>kleor_update_form(this.form);"><?php echo $_POST['form_id']; ?></textarea>
```

### 🔵 XSS — `message-page.php:120` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -120 +120 @@
+// FIX: esc_html( $_POST['form_id'] )   /* or esc_attr / wp_kses_post depending on context */
 <span class="description" style="vertical-align: 25%;" id="form-id-description"><?php echo contact_manager_pages_field_description('form_id', $_POST['form_id']); ?></span><?php } ?></span>
```

### 🔵 XSS — `message-page.php:121` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -121 +121 @@
+// FIX: esc_html( $ids_fields[] )   /* or esc_attr / wp_kses_post depending on context */
 <span id="form-id-links"><?php $ids_fields[] = 'form_id'; echo contact_manager_pages_field_links($back_office_options, 'form_id', $_POST['form_id']); ?></span>
```

### 🔵 XSS — `message-page.php:125` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -125 +125 @@
+// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><textarea style="padding: 0 0.25em; height: 1.75em; width: 75%;" name="receiver" id="receiver" rows="1" cols="75" onchange="<?php if (!isset($_GET['id'])) { echo "this.setAttribute('data-changed', 'yes'); "; } ?>kleor_update_form(this.form);"><?php echo $_POST['receiver']; ?></textarea></td></tr>
```

### 🔵 XSS — `message-page.php:127` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -127 +127 @@
+// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><textarea style="padding: 0 0.25em; height: 1.75em; width: 75%;" name="subject" id="subject" rows="1" cols="75" onchange="<?php if (!isset($_GET['id'])) { echo "this.setAttribute('data-changed', 'yes'); "; } ?>kleor_update_form(this.form);"><?php echo $_POST['subject']; ?></textarea></td></tr>
```

### 🔵 XSS — `message-page.php:129` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -129 +129 @@
+// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><textarea style="float: left; margin-right: 1em; width: 75%;" name="content" id="content" rows="10" cols="75" onchange="<?php if (!isset($_GET['id'])) { echo "this.setAttribute('data-changed', 'yes'); "; } ?>kleor_update_form(this.form);"><?php echo $_POST['content']; ?></textarea></td></tr>
```

### 🔵 XSS — `message-page.php:131` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -131 +131 @@
+// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><textarea style="padding: 0 0.25em; height: 1.75em; width: 75%;" name="keywords" id="keywords" rows="1" cols="75" onchange="<?php if (!isset($_GET['id'])) { echo "this.setAttribute('data-changed', 'yes'); "; } ?>kleor_update_form(this.form);"><?php echo $_POST['keywords']; ?></textarea><br />
```

### 🔵 XSS — `message-page.php:134` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -134 +134 @@
+// FIX: esc_html( $_POST['date'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><input class="date-pick" type="text" name="date" id="date" size="20" value="<?php echo ($_POST['date'] != '' ? $_POST['date'] : $current_date); ?>" onchange="<?php if (!isset($_GET['id'])) { echo "this.setAttribute('data-changed', 'yes'); "; } ?>kleor_update_form(this.form);" /></td></tr>
```

### 🔵 XSS — `message-page.php:135` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -135 +135 @@
+// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 <tr style="vertical-align: top;"><th scope="row" style="width: 20%;"></th><td><input type="submit" class="button-secondary" name="submit" value="<?php echo (isset($_GET['id']) ? __('Update', 'contact-manager') : __('Save', 'contact-manager')); ?>" /></td></tr>
```

### 🔵 XSS — `message-page.php:143` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -143 +143 @@
+// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 <?php if (isset($_GET['id'])) { echo '<tr style="vertical-align: top;"><th scope="row" style="width: 20%;"></th>
```

### 🔵 XSS — `message-page.php:146` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -146 +146 @@
+// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><textarea style="padding: 0 0.25em; height: 1.75em; width: 50%;" name="first_name" id="first_name" rows="1" cols="50" onchange="<?php if (!isset($_GET['id'])) { echo "this.setAttribute('data-changed', 'yes'); "; } ?>kleor_update_form(this.form);"><?php echo $_POST['first_name']; ?></textarea></td></tr>
```

### 🔵 XSS — `message-page.php:148` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -148 +148 @@
+// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><textarea style="padding: 0 0.25em; height: 1.75em; width: 50%;" name="last_name" id="last_name" rows="1" cols="50" onchange="<?php if (!isset($_GET['id'])) { echo "this.setAttribute('data-changed', 'yes'); "; } ?>kleor_update_form(this.form);"><?php echo $_POST['last_name']; ?></textarea></td></tr>
```

### 🔵 XSS — `message-page.php:150` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -150 +150 @@
+// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><textarea style="padding: 0 0.25em; height: 1.75em; width: 50%;" name="email_address" id="email_address" rows="1" cols="50" onchange="<?php if (!isset($_GET['id'])) { echo "this.setAttribute('data-changed', 'yes'); "; } ?>kleor_update_form(this.form);"><?php echo $_POST['email_address']; ?></textarea></td></tr>
```

### 🔵 XSS — `message-page.php:152` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -152 +152 @@
-<td><textarea style="padding: 0 0.25em; height: 1.75em; width: 50%;" name="website_name" id="website_name" rows="1" cols="50" onchange="<?php if (!isset($_GET['id'])) { echo "this.setAttribute('data-changed', 'yes'); "; } ?>kleor_update_form(this.form);"><?php echo $_POST['website_name']; ?></textarea> 
+// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
+<td><textarea style="padding: 0 0.25em; height: 1.75em; width: 50%;" name="website_name" id="website_name" rows="1" cols="50" onchange="<?php if (!isset($_GET['id'])) { echo "this.setAttribute('data-changed', 'yes'); "; } ?>kleor_update_form(this.form);"><?php echo $_POST['website_name']; ?></textarea>
```

### 🔵 XSS — `message-page.php:155` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -155 +155 @@
-<td><textarea style="padding: 0 0.25em; height: 1.75em; width: 75%;" name="website_url" id="website_url" rows="1" cols="75" onkeyup="kleor_update_links(this.form);" onchange="<?php if (!isset($_GET['id'])) { echo "this.setAttribute('data-changed', 'yes'); "; } ?>kleor_update_links(this.form); kleor_update_form(this.form);"><?php echo $_POST['website_url']; ?></textarea> 
+// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
+<td><textarea style="padding: 0 0.25em; height: 1.75em; width: 75%;" name="website_url" id="website_url" rows="1" cols="75" onkeyup="kleor_update_links(this.form);" onchange="<?php if (!isset($_GET['id'])) { echo "this.setAttribute('data-changed', 'yes'); "; } ?>kleor_update_links(this.form); kleor_update_form(this.form);"><?php echo $_POST['website_url']; ?></textarea>
```

### 🔵 XSS — `message-page.php:158` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -158 +158 @@
+// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><textarea style="padding: 0 0.25em; height: 1.75em; width: 50%;" name="address" id="address" rows="1" cols="50" onchange="<?php if (!isset($_GET['id'])) { echo "this.setAttribute('data-changed', 'yes'); "; } ?>kleor_update_form(this.form);"><?php echo $_POST['address']; ?></textarea></td></tr>
```

### 🔵 XSS — `message-page.php:160` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -160 +160 @@
+// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><textarea style="padding: 0 0.25em; height: 1.75em; width: 50%;" name="postcode" id="postcode" rows="1" cols="50" onchange="<?php if (!isset($_GET['id'])) { echo "this.setAttribute('data-changed', 'yes'); "; } ?>kleor_update_form(this.form);"><?php echo $_POST['postcode']; ?></textarea></td></tr>
```

### 🔵 XSS — `message-page.php:162` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -162 +162 @@
+// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><textarea style="padding: 0 0.25em; height: 1.75em; width: 50%;" name="town" id="town" rows="1" cols="50" onchange="<?php if (!isset($_GET['id'])) { echo "this.setAttribute('data-changed', 'yes'); "; } ?>kleor_update_form(this.form);"><?php echo $_POST['town']; ?></textarea></td></tr>
```

### 🔵 XSS — `message-page.php:164` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -164 +164 @@
+// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><textarea style="padding: 0 0.25em; height: 1.75em; width: 50%;" name="country" id="country" rows="1" cols="50" onkeyup="kleor_update_country_code(this.form);" onchange="<?php if (!isset($_GET['id'])) { echo "this.setAttribute('data-changed', 'yes'); "; } ?>kleor_update_country_code(this.form); kleor_update_form(this.form);"><?php echo $_POST['country']; ?></textarea>
```

### 🔵 XSS — `message-page.php:165` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -165 +165 @@
+// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 <span style="vertical-align: 25%; margin-left: 2em;"><label style="font-weight: bold;" for="country_code"><?php _e('Country code', 'contact-manager'); ?></label> <select style="font-family: Consolas, Monaco, monospace; margin-left: 0.5em; max-width: 10em;" name="country_code" id="country_code" onkeyup="kleor_update_country(this.form);" onchange="<?php if (!isset($_GET['id'])) { echo "this.setAttribute('data-changed', 'yes'); "; } ?>kleor_update_country(this.form); kleor_update_form(this.form);">
```

### 🔵 XSS — `message-page.php:171` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -171 +171 @@
+// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><textarea style="padding: 0 0.25em; height: 1.75em; width: 50%;" name="phone_number" id="phone_number" rows="1" cols="50" onchange="<?php if (!isset($_GET['id'])) { echo "this.setAttribute('data-changed', 'yes'); "; } ?>kleor_update_form(this.form);"><?php echo $_POST['phone_number']; ?></textarea></td></tr>
```

### 🔵 XSS — `message-page.php:173` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -173 +173 @@
+// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><textarea style="padding: 0 0.25em; height: 1.75em; width: 50%;" name="ip_address" id="ip_address" rows="1" cols="50" onchange="<?php if (!isset($_GET['id'])) { echo "this.setAttribute('data-changed', 'yes'); "; } ?>kleor_update_form(this.form);"><?php echo $_POST['ip_address']; ?></textarea></td></tr>
```

### 🔵 XSS — `message-page.php:175` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -175 +175 @@
+// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><textarea style="padding: 0 0.25em; height: 1.75em; width: 75%;" name="user_agent" id="user_agent" rows="1" cols="75" onchange="<?php if (!isset($_GET['id'])) { echo "this.setAttribute('data-changed', 'yes'); "; } ?>kleor_update_form(this.form);"><?php echo $_POST['user_agent']; ?></textarea></td></tr>
```

### 🔵 XSS — `message-page.php:177` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -177 +177 @@
-<td><textarea style="padding: 0 0.25em; height: 1.75em; width: 75%;" name="referring_url" id="referring_url" rows="1" cols="75" onkeyup="kleor_update_links(this.form);" onchange="<?php if (!isset($_GET['id'])) { echo "this.setAttribute('data-changed', 'yes'); "; } ?>if (this.value == '') { this.form.referring_url_emptied.value = 'yes'; } kleor_update_links(this.form); kleor_update_form(this.form);"><?php echo $_POST['referring_url']; ?></textarea><input type="hidden" name="referring_url_emptied" value="no" /> 
+// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
+<td><textarea style="padding: 0 0.25em; height: 1.75em; width: 75%;" name="referring_url" id="referring_url" rows="1" cols="75" onkeyup="kleor_update_links(this.form);" onchange="<?php if (!isset($_GET['id'])) { echo "this.setAttribute('data-changed', 'yes'); "; } ?>if (this.value == '') { this.form.referring_url_emptied.value = 'yes'; } kleor_update_links(this.form); kleor_update_form(this.form);"><?php echo $_POST['referring_url']; ?></textarea><input type="hidden" name="referring_url_emptied" value="no" />
```

### 🔵 XSS — `message-page.php:179` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -179 +179 @@
+// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 <tr style="vertical-align: top;"><th scope="row" style="width: 20%;"></th><td><input type="submit" class="button-secondary" name="submit" value="<?php echo (isset($_GET['id']) ? __('Update', 'contact-manager') : __('Save', 'contact-manager')); ?>" /></td></tr>
```

### 🔵 DESERIALIZE — `message-page.php:191` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Both engines agree input reaches unserialize, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -191 +191 @@
+// FIX: json_decode($item_custom_fields) OR unserialize($item_custom_fields, ['allowed_classes' => false])
 $item_custom_fields = (array) unserialize(htmlspecialchars_decode($_POST['custom_fields']));
```

### 🔵 XSS — `message-page.php:202` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -202 +202 @@
+// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 <tr style="vertical-align: top;"><th scope="row" style="width: 20%;"></th><td><input type="submit" class="button-secondary" name="submit" value="<?php echo (isset($_GET['id']) ? __('Update', 'contact-manager') : __('Save', 'contact-manager')); ?>" /></td></tr>
```

### 🔵 XSS — `message-page.php:221` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -221 +221 @@
+// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><textarea style="padding: 0 0.25em; height: 1.75em; width: 50%;" name="referrer" id="referrer" rows="1" cols="50" onkeyup="<?php if (!isset($_GET['id'])) { echo "this.setAttribute('data-changed', 'yes'); "; } ?>if (this.value == '') { this.form.referrer_emptied.value = 'yes'; } kleor_update_form(this.form);" onchange="<?php if (!isset($_GET['id'])) { echo "this.setAttribute('data-changed', 'yes'); "; } ?>if (this.value == '') { this.form.referrer_emptied.value = 'yes'; } kleor_update_form(this.form);"><?php echo $_POST['referrer']; ?></textarea><input type="hidden" name="referrer_emptied" value="no" />
```

### 🔵 XSS — `message-page.php:223` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -223 +223 @@
+// FIX: esc_html( $ids_fields[] )   /* or esc_attr / wp_kses_post depending on context */
 <span id="referrer-links"><?php $ids_fields[] = 'referrer'; echo contact_manager_pages_field_links($back_office_options, 'referrer', $_POST['referrer']); ?></span></td></tr>
```

### 🔵 XSS — `message-page.php:225` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -225 +225 @@
-<td><textarea style="padding: 0 0.25em; height: 1.75em; width: 25%;" name="commission_amount" id="commission_amount" rows="1" cols="25" onchange="<?php if (!isset($_GET['id'])) { echo "this.setAttribute('data-changed', 'yes'); "; } ?>kleor_update_form(this.form);"><?php echo number_format((float) $_POST['commission_amount'], 2, '.', ''); ?></textarea> <span style="vertical-align: 25%;"><?php echo $currency_code; ?></span> 
+// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
+<td><textarea style="padding: 0 0.25em; height: 1.75em; width: 25%;" name="commission_amount" id="commission_amount" rows="1" cols="25" onchange="<?php if (!isset($_GET['id'])) { echo "this.setAttribute('data-changed', 'yes'); "; } ?>kleor_update_form(this.form);"><?php echo number_format((float) $_POST['commission_amount'], 2, '.', ''); ?></textarea> <span style="vertical-align: 25%;"><?php echo $currency_code; ?></span>
```

### 🔵 XSS — `message-page.php:226` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -226 +226 @@
+// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 <?php if (!isset($_GET['id'])) { echo '<span class="description noscript" style="vertical-align: 25%;">'.__('Leave this field blank to automatically calculate the amount.', 'contact-manager').'</span>'; } ?></td></tr>
```

### 🔵 XSS — `message-page.php:228` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -228 +228 @@
+// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><select name="commission_status" id="commission_status" onchange="if (this.value == 'paid') { document.getElementById('commission-payment-date').style.display = ''; } else { document.getElementById('commission-payment-date').style.display = 'none'; } <?php if (!isset($_GET['id'])) { echo "this.setAttribute('data-changed', 'yes'); "; } ?>kleor_update_form(this.form);">
```

### 🔵 XSS — `message-page.php:229` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -229 +229 @@
+// FIX: esc_html( $_POST['commission_status'] )   /* or esc_attr / wp_kses_post depending on context */
 <option value=""<?php if ($_POST['commission_status'] == '') { echo ' selected="selected"'; } ?>><?php _e('None', 'contact-manager'); ?></option>
```

### 🔵 XSS — `message-page.php:230` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -230 +230 @@
+// FIX: esc_html( $_POST['commission_status'] )   /* or esc_attr / wp_kses_post depending on context */
 <option value="unpaid"<?php if ($_POST['commission_status'] == 'unpaid') { echo ' selected="selected"'; } ?>><?php _e('Unpaid', 'contact-manager'); ?></option>
```

### 🔵 XSS — `message-page.php:231` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -231 +231 @@
+// FIX: esc_html( $_POST['commission_status'] )   /* or esc_attr / wp_kses_post depending on context */
 <option value="paid"<?php if ($_POST['commission_status'] == 'paid') { echo ' selected="selected"'; } ?>><?php _e('Paid', 'contact-manager'); ?></option>
```

### 🔵 XSS — `message-page.php:232` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -232 +232 @@
+// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 </select><?php if (isset($_GET['id'])) { echo '<input type="hidden" name="old_commission_status" value="'.$_POST['commission_status'].'" />'; } ?></td></tr>
```

### 🔵 XSS — `message-page.php:233` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -233 +233 @@
+// FIX: esc_html( $_POST['commission_status'] )   /* or esc_attr / wp_kses_post depending on context */
 <tr id="commission-payment-date" style="<?php if ($_POST['commission_status'] != 'paid') { echo 'display: none; '; } ?>vertical-align: top;"><th scope="row" style="width: 20%;"><strong><label for="commission_payment_date"><?php _e('Payment date', 'contact-manager'); ?></label></strong></th>
```

### 🔵 XSS — `message-page.php:234` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -234 +234 @@
+// FIX: esc_html( $_POST['commission_payment_date'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><input class="date-pick" type="text" name="commission_payment_date" id="commission_payment_date" size="20" value="<?php echo $_POST['commission_payment_date']; ?>" onchange="<?php if (!isset($_GET['id'])) { echo "this.setAttribute('data-changed', 'yes'); "; } ?>kleor_update_form(this.form);" />
```

### 🔵 XSS — `message-page.php:235` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -235 +235 @@
+// FIX: esc_html( $_POST['commission_payment_date'] )   /* or esc_attr / wp_kses_post depending on context */
 <?php if ($_POST['commission_payment_date'] == '') { echo '<span class="description noscript"><br />'.__('Leave this field blank if the commission is not paid, or for the current date if the commission is paid.', 'contact-manager').'</span>'; } ?></td></tr>
```

### 🔵 XSS — `message-page.php:237` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -237 +237 @@
+// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><input type="submit" class="button-secondary" name="submit" value="<?php echo (isset($_GET['id']) ? __('Update', 'contact-manager') : __('Save', 'contact-manager')); ?>" /></td></tr>
```

### 🔵 XSS — `message-page.php:246` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -246 +246 @@
+// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><textarea style="padding: 0 0.25em; height: 1.75em; width: 50%;" name="referrer2" id="referrer2" rows="1" cols="50" onkeyup="<?php if (!isset($_GET['id'])) { echo "this.setAttribute('data-changed', 'yes'); "; } ?>if (this.value == '') { this.form.referrer2_emptied.value = 'yes'; } kleor_update_form(this.form);" onchange="<?php if (!isset($_GET['id'])) { echo "this.setAttribute('data-changed', 'yes'); "; } ?>if (this.value == '') { this.form.referrer2_emptied.value = 'yes'; } kleor_update_form(this.form);"><?php echo $_POST['referrer2']; ?></textarea><input type="hidden" name="referrer2_emptied" value="no" />
```

### 🔵 XSS — `message-page.php:247` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -247 +247 @@
+// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 <?php if (!isset($_GET['id'])) { echo '<span class="description noscript" style="vertical-align: 25%;">'.__('Leave this field blank for the referrer of the affiliate who referred this message.', 'contact-manager').'</span>'; } ?>
```

### 🔵 XSS — `message-page.php:248` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -248 +248 @@
+// FIX: esc_html( $ids_fields[] )   /* or esc_attr / wp_kses_post depending on context */
 <span id="referrer2-links"><?php $ids_fields[] = 'referrer2'; echo contact_manager_pages_field_links($back_office_options, 'referrer2', $_POST['referrer2']); ?></span></td></tr>
```

### 🔵 XSS — `message-page.php:250` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -250 +250 @@
-<td><textarea style="padding: 0 0.25em; height: 1.75em; width: 25%;" name="commission2_amount" id="commission2_amount" rows="1" cols="25" onchange="<?php if (!isset($_GET['id'])) { echo "this.setAttribute('data-changed', 'yes'); "; } ?>kleor_update_form(this.form);"><?php echo number_format((float) $_POST['commission2_amount'], 2, '.', ''); ?></textarea> <span style="vertical-align: 25%;"><?php echo $currency_code; ?></span> 
+// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
+<td><textarea style="padding: 0 0.25em; height: 1.75em; width: 25%;" name="commission2_amount" id="commission2_amount" rows="1" cols="25" onchange="<?php if (!isset($_GET['id'])) { echo "this.setAttribute('data-changed', 'yes'); "; } ?>kleor_update_form(this.form);"><?php echo number_format((float) $_POST['commission2_amount'], 2, '.', ''); ?></textarea> <span style="vertical-align: 25%;"><?php echo $currency_code; ?></span>
```

### 🔵 XSS — `message-page.php:251` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -251 +251 @@
+// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 <?php if (!isset($_GET['id'])) { echo '<span class="description noscript" style="vertical-align: 25%;">'.__('Leave this field blank to automatically calculate the amount.', 'contact-manager').'</span>'; } ?></td></tr>
```

### 🔵 XSS — `message-page.php:253` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -253 +253 @@
+// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><select name="commission2_status" id="commission2_status" onchange="if (this.value == 'paid') { document.getElementById('commission2-payment-date').style.display = ''; } else { document.getElementById('commission2-payment-date').style.display = 'none'; } <?php if (!isset($_GET['id'])) { echo "this.setAttribute('data-changed', 'yes'); "; } ?>kleor_update_form(this.form);">
```

### 🔵 XSS — `message-page.php:254` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -254 +254 @@
+// FIX: esc_html( $_POST['commission2_status'] )   /* or esc_attr / wp_kses_post depending on context */
 <option value=""<?php if ($_POST['commission2_status'] == '') { echo ' selected="selected"'; } ?>><?php _e('None', 'contact-manager'); ?></option>
```

### 🔵 XSS — `message-page.php:255` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -255 +255 @@
+// FIX: esc_html( $_POST['commission2_status'] )   /* or esc_attr / wp_kses_post depending on context */
 <option value="unpaid"<?php if ($_POST['commission2_status'] == 'unpaid') { echo ' selected="selected"'; } ?>><?php _e('Unpaid', 'contact-manager'); ?></option>
```

### 🔵 XSS — `message-page.php:256` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -256 +256 @@
+// FIX: esc_html( $_POST['commission2_status'] )   /* or esc_attr / wp_kses_post depending on context */
 <option value="paid"<?php if ($_POST['commission2_status'] == 'paid') { echo ' selected="selected"'; } ?>><?php _e('Paid', 'contact-manager'); ?></option>
```

### 🔵 XSS — `message-page.php:257` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -257 +257 @@
+// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 </select><?php if (isset($_GET['id'])) { echo '<input type="hidden" name="old_commission2_status" value="'.$_POST['commission2_status'].'" />'; } ?></td></tr>
```

### 🔵 XSS — `message-page.php:258` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -258 +258 @@
+// FIX: esc_html( $_POST['commission2_status'] )   /* or esc_attr / wp_kses_post depending on context */
 <tr id="commission2-payment-date" style="<?php if ($_POST['commission2_status'] != 'paid') { echo 'display: none; '; } ?>vertical-align: top;"><th scope="row" style="width: 20%;"><strong><label for="commission2_payment_date"><?php _e('Payment date', 'contact-manager'); ?></label></strong></th>
```

### 🔵 XSS — `message-page.php:259` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -259 +259 @@
+// FIX: esc_html( $_POST['commission2_payment_date'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><input class="date-pick" type="text" name="commission2_payment_date" id="commission2_payment_date" size="20" value="<?php echo $_POST['commission2_payment_date']; ?>" onchange="<?php if (!isset($_GET['id'])) { echo "this.setAttribute('data-changed', 'yes'); "; } ?>kleor_update_form(this.form);" />
```

### 🔵 XSS — `message-page.php:260` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -260 +260 @@
+// FIX: esc_html( $_POST['commission2_payment_date'] )   /* or esc_attr / wp_kses_post depending on context */
 <?php if ($_POST['commission2_payment_date'] == '') { echo '<span class="description noscript"><br />'.__('Leave this field blank if the commission is not paid, or for the current date if the commission is paid.', 'contact-manager').'</span>'; } ?></td></tr>
```

### 🔵 XSS — `message-page.php:262` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -262 +262 @@
+// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><input type="submit" class="button-secondary" name="submit" value="<?php echo (isset($_GET['id']) ? __('Update', 'contact-manager') : __('Save', 'contact-manager')); ?>" /></td></tr>
```

### 🔵 XSS — `message-page.php:301` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -301 +301 @@
+// FIX: esc_html( $_POST['message_confirmation_email_sent'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><label><input type="checkbox" name="message_confirmation_email_sent" id="message_confirmation_email_sent" value="yes"<?php if ($_POST['message_confirmation_email_sent'] == 'yes') { echo ' checked="checked"'; } ?> onchange="this.setAttribute('data-changed', 'yes');" /> <strong><?php _e('Send a message confirmation email', 'contact-manager'); ?></strong></label></td></tr>
```

### 🔵 XSS — `message-page.php:303` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -303 +303 @@
+// FIX: esc_html( $_POST['message_confirmation_email_sender'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><textarea style="padding: 0 0.25em; height: 1.75em; width: 75%;" name="message_confirmation_email_sender" id="message_confirmation_email_sender" rows="1" cols="75" onchange="this.setAttribute('data-changed', 'yes');"><?php echo $_POST['message_confirmation_email_sender']; ?></textarea></td></tr>
```

### 🔵 XSS — `message-page.php:305` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -305 +305 @@
+// FIX: esc_html( $_POST['message_confirmation_email_receiver'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><textarea style="padding: 0 0.25em; height: 1.75em; width: 75%;" name="message_confirmation_email_receiver" id="message_confirmation_email_receiver" rows="1" cols="75" onchange="this.setAttribute('data-changed', 'yes');"><?php echo $_POST['message_confirmation_email_receiver']; ?></textarea><br />
```

### 🔵 XSS — `message-page.php:308` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -308 +308 @@
+// FIX: esc_html( $_POST['message_confirmation_email_subject'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><textarea style="padding: 0 0.25em; height: 1.75em; width: 75%;" name="message_confirmation_email_subject" id="message_confirmation_email_subject" rows="1" cols="75" onchange="this.setAttribute('data-changed', 'yes');"><?php echo $_POST['message_confirmation_email_subject']; ?></textarea></td></tr>
```

### 🔵 XSS — `message-page.php:310` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -310 +310 @@
+// FIX: esc_html( $_POST['message_confirmation_email_body'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><textarea style="float: left; margin-right: 1em; width: 75%;" name="message_confirmation_email_body" id="message_confirmation_email_body" rows="15" cols="75" onchange="this.setAttribute('data-changed', 'yes');"><?php echo $_POST['message_confirmation_email_body']; ?></textarea>
```

### 🔵 XSS — `message-page.php:325` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -325 +325 @@
+// FIX: esc_html( $_POST['message_notification_email_sent'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><label><input type="checkbox" name="message_notification_email_sent" id="message_notification_email_sent" value="yes"<?php if ($_POST['message_notification_email_sent'] == 'yes') { echo ' checked="checked"'; } ?> onchange="this.setAttribute('data-changed', 'yes');" /> <strong><?php _e('Send a message notification email', 'contact-manager'); ?></strong></label></td></tr>
```

### 🔵 XSS — `message-page.php:327` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -327 +327 @@
+// FIX: esc_html( $_POST['message_notification_email_sender'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><textarea style="padding: 0 0.25em; height: 1.75em; width: 75%;" name="message_notification_email_sender" id="message_notification_email_sender" rows="1" cols="75" onchange="this.setAttribute('data-changed', 'yes');"><?php echo $_POST['message_notification_email_sender']; ?></textarea></td></tr>
```

### 🔵 XSS — `message-page.php:329` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -329 +329 @@
+// FIX: esc_html( $_POST['message_notification_email_receiver'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><textarea style="padding: 0 0.25em; height: 1.75em; width: 75%;" name="message_notification_email_receiver" id="message_notification_email_receiver" rows="1" cols="75" onchange="this.setAttribute('data-changed', 'yes');"><?php echo $_POST['message_notification_email_receiver']; ?></textarea><br />
```

### 🔵 XSS — `message-page.php:332` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -332 +332 @@
+// FIX: esc_html( $_POST['message_notification_email_subject'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><textarea style="padding: 0 0.25em; height: 1.75em; width: 75%;" name="message_notification_email_subject" id="message_notification_email_subject" rows="1" cols="75" onchange="this.setAttribute('data-changed', 'yes');"><?php echo $_POST['message_notification_email_subject']; ?></textarea></td></tr>
```

### 🔵 XSS — `message-page.php:334` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -334 +334 @@
+// FIX: esc_html( $_POST['message_notification_email_body'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><textarea style="float: left; margin-right: 1em; width: 75%;" name="message_notification_email_body" id="message_notification_email_body" rows="15" cols="75" onchange="this.setAttribute('data-changed', 'yes');"><?php echo $_POST['message_notification_email_body']; ?></textarea>
```

### 🔵 XSS — `message-page.php:350` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -350 +350 @@
+// FIX: esc_html( $_POST['sender_subscribed_to_autoresponder'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><label><input type="checkbox" name="sender_subscribed_to_autoresponder" id="sender_subscribed_to_autoresponder" value="yes"<?php if ($_POST['sender_subscribed_to_autoresponder'] == 'yes') { echo ' checked="checked"'; } ?> onchange="this.setAttribute('data-changed', 'yes');" /> <strong><?php _e('Subscribe the sender to an autoresponder list', 'contact-manager'); ?></strong></label></td></tr>
```

### 🔵 XSS — `message-page.php:355` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -355 +355 @@
+// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 echo '<option value="'.$key.'"'.($autoresponder == $key ? ' selected="selected"' : '').'>'.$key.'</option>'."\n"; } ?>
```

### 🔵 XSS — `message-page.php:358` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -358 +358 @@
+// FIX: esc_html( $_POST['sender_autoresponder_list'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><textarea style="padding: 0 0.25em; height: 1.75em; width: 50%;" name="sender_autoresponder_list" id="sender_autoresponder_list" rows="1" cols="50" onchange="this.setAttribute('data-changed', 'yes');"><?php echo $_POST['sender_autoresponder_list']; ?></textarea><br />
```

### 🔵 XSS — `message-page.php:374` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -374 +374 @@
-<td><label><input type="checkbox" name="sender_subscribed_as_a_client" id="sender_subscribed_as_a_client" value="yes"<?php if ($_POST['sender_subscribed_as_a_client'] == 'yes') { echo ' checked="checked"'; } ?> onchange="this.setAttribute('data-changed', 'yes'); kleor_update_form(this.form);" /> 
+// FIX: esc_html( $_POST['sender_subscribed_as_a_client'] )   /* or esc_attr / wp_kses_post depending on context */
+<td><label><input type="checkbox" name="sender_subscribed_as_a_client" id="sender_subscribed_as_a_client" value="yes"<?php if ($_POST['sender_subscribed_as_a_client'] == 'yes') { echo ' checked="checked"'; } ?> onchange="this.setAttribute('data-changed', 'yes'); kleor_update_form(this.form);" />
```

### 🔵 XSS — `message-page.php:381` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -381 +381 @@
+// FIX: esc_html( $_POST['sender_client_category_id'] )   /* or esc_attr / wp_kses_post depending on context */
 <option value="0"<?php if ($_POST['sender_client_category_id'] == 0) { echo ' selected="selected"'; } ?>><?php _e('None ', 'contact-manager'); ?></option>
```

### 🔵 XSS — `message-page.php:383` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -383 +383 @@
+// FIX: esc_html( $category )   /* or esc_attr / wp_kses_post depending on context */
 echo '<option value="'.$category->id.'"'.($_POST['sender_client_category_id'] == $category->id ? ' selected="selected"' : '').'>'.kleor_do_shortcode($category->name).'</option>'."\n"; } ?>
```

### 🔵 XSS — `message-page.php:387` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -387 +387 @@
+// FIX: esc_html( $back_office_options )   /* or esc_attr / wp_kses_post depending on context */
 echo '<span id="sender-client-category-id-links">'.contact_manager_pages_field_links($back_office_options, 'sender_client_category_id', $_POST['sender_client_category_id']).'</span>'; } ?></td></tr>
```

### 🔵 XSS — `message-page.php:391` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -391 +391 @@
+// FIX: esc_html( $_POST['sender_client_status'] )   /* or esc_attr / wp_kses_post depending on context */
 <option value="active"<?php if ($_POST['sender_client_status'] == 'active') { echo ' selected="selected"'; } ?>><?php _e('Active', 'contact-manager'); ?></option>
```

### 🔵 XSS — `message-page.php:392` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -392 +392 @@
+// FIX: esc_html( $_POST['sender_client_status'] )   /* or esc_attr / wp_kses_post depending on context */
 <option value="inactive"<?php if ($_POST['sender_client_status'] == 'inactive') { echo ' selected="selected"'; } ?>><?php _e('Inactive', 'contact-manager'); ?></option>
```

### 🔵 XSS — `message-page.php:396` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -396 +396 @@
+// FIX: esc_html( $_POST['commerce_registration_confirmation_email_sent'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><label><input type="checkbox" name="commerce_registration_confirmation_email_sent" id="commerce_registration_confirmation_email_sent" value="yes"<?php if ($_POST['commerce_registration_confirmation_email_sent'] == 'yes') { echo ' checked="checked"'; } ?> onchange="this.setAttribute('data-changed', 'yes');" /> <?php _e('Send a registration confirmation email', 'contact-manager'); ?></label><br />
```

### 🔵 XSS — `message-page.php:399` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -399 +399 @@
+// FIX: esc_html( $_POST['commerce_registration_notification_email_sent'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><label><input type="checkbox" name="commerce_registration_notification_email_sent" id="commerce_registration_notification_email_sent" value="yes"<?php if ($_POST['commerce_registration_notification_email_sent'] == 'yes') { echo ' checked="checked"'; } ?> onchange="this.setAttribute('data-changed', 'yes');" /> <?php _e('Send a registration notification email', 'contact-manager'); ?></label><br />
```

### 🔵 XSS — `message-page.php:415` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -415 +415 @@
-<td><label><input type="checkbox" name="sender_subscribed_to_affiliate_program" id="sender_subscribed_to_affiliate_program" value="yes"<?php if ($_POST['sender_subscribed_to_affiliate_program'] == 'yes') { echo ' checked="checked"'; } ?> onchange="this.setAttribute('data-changed', 'yes'); kleor_update_form(this.form);" /> 
+// FIX: esc_html( $_POST['sender_subscribed_to_affiliate_program'] )   /* or esc_attr / wp_kses_post depending on context */
+<td><label><input type="checkbox" name="sender_subscribed_to_affiliate_program" id="sender_subscribed_to_affiliate_program" value="yes"<?php if ($_POST['sender_subscribed_to_affiliate_program'] == 'yes') { echo ' checked="checked"'; } ?> onchange="this.setAttribute('data-changed', 'yes'); kleor_update_form(this.form);" />
```

### 🔵 XSS — `message-page.php:422` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -422 +422 @@
+// FIX: esc_html( $_POST['sender_affiliate_category_id'] )   /* or esc_attr / wp_kses_post depending on context */
 <option value="0"<?php if ($_POST['sender_affiliate_category_id'] == 0) { echo ' selected="selected"'; } ?>><?php _e('None ', 'contact-manager'); ?></option>
```

### 🔵 XSS — `message-page.php:424` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -424 +424 @@
+// FIX: esc_html( $category )   /* or esc_attr / wp_kses_post depending on context */
 echo '<option value="'.$category->id.'"'.($_POST['sender_affiliate_category_id'] == $category->id ? ' selected="selected"' : '').'>'.kleor_do_shortcode($category->name).'</option>'."\n"; } ?>
```

### 🔵 XSS — `message-page.php:428` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -428 +428 @@
+// FIX: esc_html( $back_office_options )   /* or esc_attr / wp_kses_post depending on context */
 echo '<span id="sender-affiliate-category-id-links">'.contact_manager_pages_field_links($back_office_options, 'sender_affiliate_category_id', $_POST['sender_affiliate_category_id']).'</span>'; } ?></td></tr>
```

### 🔵 XSS — `message-page.php:432` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -432 +432 @@
+// FIX: esc_html( $_POST['sender_affiliate_status'] )   /* or esc_attr / wp_kses_post depending on context */
 <option value="active"<?php if ($_POST['sender_affiliate_status'] == 'active') { echo ' selected="selected"'; } ?>><?php _e('Active', 'contact-manager'); ?></option>
```

### 🔵 XSS — `message-page.php:433` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -433 +433 @@
+// FIX: esc_html( $_POST['sender_affiliate_status'] )   /* or esc_attr / wp_kses_post depending on context */
 <option value="inactive"<?php if ($_POST['sender_affiliate_status'] == 'inactive') { echo ' selected="selected"'; } ?>><?php _e('Inactive', 'contact-manager'); ?></option>
```

### 🔵 XSS — `message-page.php:437` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -437 +437 @@
+// FIX: esc_html( $_POST['affiliation_registration_confirmation_email_sent'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><label><input type="checkbox" name="affiliation_registration_confirmation_email_sent" id="affiliation_registration_confirmation_email_sent" value="yes"<?php if ($_POST['affiliation_registration_confirmation_email_sent'] == 'yes') { echo ' checked="checked"'; } ?> onchange="this.setAttribute('data-changed', 'yes');" /> <?php _e('Send a registration confirmation email', 'contact-manager'); ?></label><br />
```

### 🔵 XSS — `message-page.php:440` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -440 +440 @@
+// FIX: esc_html( $_POST['affiliation_registration_notification_email_sent'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><label><input type="checkbox" name="affiliation_registration_notification_email_sent" id="affiliation_registration_notification_email_sent" value="yes"<?php if ($_POST['affiliation_registration_notification_email_sent'] == 'yes') { echo ' checked="checked"'; } ?> onchange="this.setAttribute('data-changed', 'yes');" /> <?php _e('Send a registration notification email', 'contact-manager'); ?></label><br />
```

### 🔵 XSS — `message-page.php:456` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -456 +456 @@
-<td><label><input type="checkbox" name="sender_subscribed_to_members_areas" id="sender_subscribed_to_members_areas" value="yes"<?php if ($_POST['sender_subscribed_to_members_areas'] == 'yes') { echo ' checked="checked"'; } ?> onchange="this.setAttribute('data-changed', 'yes'); kleor_update_form(this.form);" /> 
+// FIX: esc_html( $_POST['sender_subscribed_to_members_areas'] )   /* or esc_attr / wp_kses_post depending on context */
+<td><label><input type="checkbox" name="sender_subscribed_to_members_areas" id="sender_subscribed_to_members_areas" value="yes"<?php if ($_POST['sender_subscribed_to_members_areas'] == 'yes') { echo ' checked="checked"'; } ?> onchange="this.setAttribute('data-changed', 'yes'); kleor_update_form(this.form);" />
```

### 🔵 XSS — `message-page.php:459` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -459 +459 @@
+// FIX: esc_html( $_POST['sender_members_areas'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><textarea style="padding: 0 0.25em; height: 1.75em; width: 50%;" name="sender_members_areas" id="sender_members_areas" rows="1" cols="50" onkeyup="this.setAttribute('data-changed', 'yes'); kleor_update_links(this.form); kleor_update_form(this.form);" onchange="this.setAttribute('data-changed', 'yes'); kleor_update_links(this.form); kleor_update_form(this.form);"><?php echo $_POST['sender_members_areas']; ?></textarea>
```

### 🔵 XSS — `message-page.php:462` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -462 +462 @@
+// FIX: esc_html( $_POST['sender_members_areas'] )   /* or esc_attr / wp_kses_post depending on context */
 echo '<span class="description" style="vertical-align: 25%;" id="sender-members-areas-description">'.contact_manager_pages_field_description('sender_members_areas', $_POST['sender_members_areas']).'</span>';
```

### 🔵 XSS — `message-page.php:463` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -463 +463 @@
+// FIX: esc_html( $links )   /* or esc_attr / wp_kses_post depending on context */
 $links = contact_manager_pages_field_links($back_office_options, 'sender_members_areas', $_POST['sender_members_areas']); echo '<span id="sender-members-areas-links">'.$links.'</span>';
```

### 🔵 XSS — `message-page.php:467` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -467 +467 @@
+// FIX: esc_html( $_POST['sender_members_areas_modifications'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><textarea style="float: left; margin-right: 1em; width: 50%;" name="sender_members_areas_modifications" id="sender_members_areas_modifications" rows="2" cols="50" onchange="this.setAttribute('data-changed', 'yes'); kleor_update_form(this.form);"><?php echo $_POST['sender_members_areas_modifications']; ?></textarea>
```

### 🔵 XSS — `message-page.php:475` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -475 +475 @@
+// FIX: esc_html( $_POST['sender_member_category_id'] )   /* or esc_attr / wp_kses_post depending on context */
 <option value="0"<?php if ($_POST['sender_member_category_id'] == 0) { echo ' selected="selected"'; } ?>><?php _e('None ', 'contact-manager'); ?></option>
```

### 🔵 XSS — `message-page.php:477` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -477 +477 @@
+// FIX: esc_html( $category )   /* or esc_attr / wp_kses_post depending on context */
 echo '<option value="'.$category->id.'"'.($_POST['sender_member_category_id'] == $category->id ? ' selected="selected"' : '').'>'.kleor_do_shortcode($category->name).'</option>'."\n"; } ?>
```

### 🔵 XSS — `message-page.php:481` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -481 +481 @@
+// FIX: esc_html( $back_office_options )   /* or esc_attr / wp_kses_post depending on context */
 echo '<span id="sender-member-category-id-links">'.contact_manager_pages_field_links($back_office_options, 'sender_member_category_id', $_POST['sender_member_category_id']).'</span>'; } ?></td></tr>
```

### 🔵 XSS — `message-page.php:485` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -485 +485 @@
+// FIX: esc_html( $_POST['sender_member_status'] )   /* or esc_attr / wp_kses_post depending on context */
 <option value="active"<?php if ($_POST['sender_member_status'] == 'active') { echo ' selected="selected"'; } ?>><?php _e('Active', 'contact-manager'); ?></option>
```

### 🔵 XSS — `message-page.php:486` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -486 +486 @@
+// FIX: esc_html( $_POST['sender_member_status'] )   /* or esc_attr / wp_kses_post depending on context */
 <option value="inactive"<?php if ($_POST['sender_member_status'] == 'inactive') { echo ' selected="selected"'; } ?>><?php _e('Inactive', 'contact-manager'); ?></option>
```

### 🔵 XSS — `message-page.php:490` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -490 +490 @@
+// FIX: esc_html( $_POST['membership_registration_confirmation_email_sent'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><label><input type="checkbox" name="membership_registration_confirmation_email_sent" id="membership_registration_confirmation_email_sent" value="yes"<?php if ($_POST['membership_registration_confirmation_email_sent'] == 'yes') { echo ' checked="checked"'; } ?> onchange="this.setAttribute('data-changed', 'yes');" /> <?php _e('Send a registration confirmation email', 'contact-manager'); ?></label><br />
```

### 🔵 XSS — `message-page.php:493` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -493 +493 @@
+// FIX: esc_html( $_POST['membership_registration_notification_email_sent'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><label><input type="checkbox" name="membership_registration_notification_email_sent" id="membership_registration_notification_email_sent" value="yes"<?php if ($_POST['membership_registration_notification_email_sent'] == 'yes') { echo ' checked="checked"'; } ?> onchange="this.setAttribute('data-changed', 'yes');" /> <?php _e('Send a registration notification email', 'contact-manager'); ?></label><br />
```

### 🔵 XSS — `message-page.php:507` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -507 +507 @@
-<td><label><input type="checkbox" name="sender_subscribed_as_a_user" id="sender_subscribed_as_a_user" value="yes"<?php if ($_POST['sender_subscribed_as_a_user'] == 'yes') { echo ' checked="checked"'; } ?> onchange="this.setAttribute('data-changed', 'yes');" /> 
+// FIX: esc_html( $_POST['sender_subscribed_as_a_user'] )   /* or esc_attr / wp_kses_post depending on context */
+<td><label><input type="checkbox" name="sender_subscribed_as_a_user" id="sender_subscribed_as_a_user" value="yes"<?php if ($_POST['sender_subscribed_as_a_user'] == 'yes') { echo ' checked="checked"'; } ?> onchange="this.setAttribute('data-changed', 'yes');" />
```

### 🔵 XSS — `message-page.php:512` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -512 +512 @@
+// FIX: esc_html( $role )   /* or esc_attr / wp_kses_post depending on context */
 echo '<option value="'.$role.'"'.($_POST['sender_user_role'] == $role ? ' selected="selected"' : '').'>'.$name.'</option>'."\n"; } ?>
```

### 🔵 XSS — `message-page.php:527` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -527 +527 @@
+// FIX: esc_html( $_POST['message_custom_instructions_executed'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><label><input type="checkbox" name="message_custom_instructions_executed" id="message_custom_instructions_executed" value="yes"<?php if ($_POST['message_custom_instructions_executed'] == 'yes') { echo ' checked="checked"'; } ?> onchange="this.setAttribute('data-changed', 'yes');" /> <strong><?php _e('Execute custom instructions', 'contact-manager'); ?></strong></label> <span class="description"><a <?php echo $documentations_links_markup; ?> href="https://www.kleor.com/contact-manager/#custom-instructions"><?php _e('More informations', 'contact-manager'); ?></a></span></td></tr>
```

### 🔵 XSS — `message-page.php:529` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -529 +529 @@
+// FIX: esc_html( $_POST['message_custom_instructions'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><textarea style="float: left; margin-right: 1em; width: 75%;" name="message_custom_instructions" id="message_custom_instructions" rows="10" cols="75" onchange="this.setAttribute('data-changed', 'yes');" <?php if (current_user_can('edit_plugins')) { echo 'placeholder="'.__('You can enter a PHP code or the path (relative to the directory in which your wp-config.php file is located) of a PHP file on your website. In the latter case, it\'s the PHP code of this file that will be executed.', 'contact-manager').'"'; } else { echo 'disabled="disabled" title="'.__('You don\'t have the capability required (edit_plugins) to change this code.', 'contact-manager').'"'; } ?>><?php echo $_POST['message_custom_instructions']; ?></textarea>
```

### 🔵 XSS — `message-page.php:545` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -545 +545 @@
+// FIX: esc_html( $_POST['update_fields'] )   /* or esc_attr / wp_kses_post depending on context */
 <?php if (isset($_POST['update_fields'])) { echo "window.location = '#add-message-modules';"; }
```

### 🔵 XSS — `options-page.php:125` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/options-page.php
+++ b/options-page.php
@@ -125 +125 @@
+// FIX: esc_html( $_GET['action'] )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div class="updated-notice"><p><strong>'.($_GET['action'] == 'reset' ? __('Options reset.', 'contact-manager') : __('Options and tables deleted.', 'contact-manager')).'</strong></p></div>
```

### 🔵 XSS — `options-page.php:172` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/options-page.php
+++ b/options-page.php
@@ -172 +172 @@
+// FIX: esc_html( $_POST['submit'] )   /* or esc_attr / wp_kses_post depending on context */
 <?php if (isset($_POST['submit'])) { echo '<div class="updated-notice"><p><strong>'.__('Settings saved.', 'contact-manager').'</strong></p></div>'; } ?>
```

### 🔵 SQLI — `statistics-page.php:72` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Both engines agree input reaches wpdb->get_row, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/statistics-page.php
+++ b/statistics-page.php
@@ -72 +72 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
 $row = $wpdb->get_row("SELECT count(*) as total FROM ".$wpdb->prefix."contact_manager_messages WHERE $date_criteria $selection_criteria $filter_criteria", OBJECT);
```

### 🔵 SQLI — `statistics-page.php:74` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Both engines agree input reaches wpdb->get_row, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/statistics-page.php
+++ b/statistics-page.php
@@ -74 +74 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
 $row = $wpdb->get_row("SELECT count(*) as total FROM ".$wpdb->prefix."contact_manager_forms WHERE $date_criteria $selection_criteria $filter_criteria", OBJECT);
```

### 🔵 SQLI — `statistics-page.php:76` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Both engines agree input reaches wpdb->get_row, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/statistics-page.php
+++ b/statistics-page.php
@@ -76 +76 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
 $row = $wpdb->get_row("SELECT count(*) as total FROM ".$wpdb->prefix."contact_manager_forms_categories WHERE $date_criteria $selection_criteria $filter_criteria", OBJECT);
```

### 🔵 SQLI — `statistics-page.php:174` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Both engines agree input reaches wpdb->get_results, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/statistics-page.php
+++ b/statistics-page.php
@@ -174 +174 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $items )   /* never interpolate raw */
 $items = $wpdb->get_results("SELECT * FROM $table_name WHERE $date_criteria $selection_criteria $filter_criteria ORDER BY date DESC", OBJECT);
```

### 🔵 SQLI — `table-page.php:45` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Both engines agree input reaches wpdb->query, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/table-page.php
+++ b/table-page.php
@@ -45 +45 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->query("DELETE FROM ".$wpdb->prefix."contact_manager_".$table_slug." WHERE id IN ('".implode("','", $ids)."')"); } } } ?>
```

### 🔵 XSS — `table-page.php:56` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/table-page.php
+++ b/table-page.php
@@ -56 +56 @@
+// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 <form method="post" name="<?php echo $_GET['page']; ?>" action="<?php echo esc_attr($_SERVER['REQUEST_URI']); ?>">
```

### 🔵 SQLI — `table-page.php:169` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Both engines agree input reaches wpdb->get_row, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/table-page.php
+++ b/table-page.php
@@ -169 +169 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $query )   /* never interpolate raw */
 $query = $wpdb->get_row("SELECT count(*) as total FROM $table_name WHERE $date_criteria $selection_criteria $search_criteria", OBJECT);
```

### 🔵 SQLI — `table-page.php:186` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Both engines agree input reaches wpdb->get_results, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/table-page.php
+++ b/table-page.php
@@ -186 +186 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $sorting_method )   /* never interpolate raw */
 if ($sorting_method == 'basic') { $items = $wpdb->get_results("SELECT * FROM $table_name WHERE $date_criteria $selection_criteria $search_criteria ORDER BY ".$_GET['orderby']." ".strtoupper($_GET['order'])." LIMIT $start, $limit", OBJECT); }
```

### 🔵 SQLI — `table-page.php:188` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Both engines agree input reaches wpdb->get_results, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/table-page.php
+++ b/table-page.php
@@ -188 +188 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $items )   /* never interpolate raw */
 $items = $wpdb->get_results("SELECT * FROM $table_name WHERE $date_criteria $selection_criteria $search_criteria", OBJECT);
```

### 🔵 XSS — `table-page.php:240` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/table-page.php
+++ b/table-page.php
@@ -240 +240 @@
+// FIX: esc_html( $displayed_columns )   /* or esc_attr / wp_kses_post depending on context */
 else { echo '<tr class="no-items"><td class="colspanchange" colspan="'.count($displayed_columns).'">'.contact_manager_no_items($table_slug).'</td></tr>'; } ?>
```

### 🔵 XSS — `table-page.php:254` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/table-page.php
+++ b/table-page.php
@@ -254 +254 @@
+// FIX: esc_html( $columns_list_displayed )   /* or esc_attr / wp_kses_post depending on context */
 <div id="columns-list" style="background-color: #eef4fa;<?php if ($columns_list_displayed == 'no') { echo ' display: none;'; } ?> margin: 1em 0; padding: 1em; width: 50em; max-width: 80vw;" ondragover="event.preventDefault();">
```

### 🔵 XSS — `table-page.php:297` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/table-page.php
+++ b/table-page.php
@@ -297 +297 @@
+// FIX: esc_html( $paging_input_bottom )   /* or esc_attr / wp_kses_post depending on context */
 document.getElementById('paging-input-bottom').innerHTML = '<?php echo $paging_input_bottom; ?>';
```

### 🔵 SQLI — `tables-functions.php:169` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/tables-functions.php
+++ b/tables-functions.php
@@ -169 +169 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $data )   /* never interpolate raw */
 if (strstr($data, '@')) { $result = false; } else { global $wpdb; $result = $wpdb->get_row("SELECT id FROM ".$wpdb->prefix."affiliation_manager_affiliates WHERE login = '".$data."'", OBJECT); }
```

### ⚪ XSS — `admin-pages-functions.php:23` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin-pages-functions.php
+++ b/admin-pages-functions.php
@@ -23 +23 @@
+// FIX: esc_html( $context )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div id="kleor-assistant'.($context == '' ? '' : '-'.$context).'"'.($context == 'submit' ? ' style="display: none;"' : '').'>'.(empty($assistant[$context]) ? $default : $assistant[$context]).'</div>'; }
```

### ⚪ XSS — `admin-pages-functions.php:288` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin-pages-functions.php
+++ b/admin-pages-functions.php
@@ -288 +288 @@
+// FIX: esc_html( $first )   /* or esc_attr / wp_kses_post depending on context */
 echo '<li>'.($first ? '' : '&nbsp;| ').'<a href="admin.php?page='.$slug.'"'.($_GET['page'] == $slug ? ' class="current"' : '').'>'.$admin_pages[$item]['menu_title'].'</a></li>';
```

### ⚪ XSS — `admin-pages-functions.php:303` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin-pages-functions.php
+++ b/admin-pages-functions.php
@@ -303 +303 @@
+// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 <?php if ((strstr($_GET['page'], 'back-office')) && ($page_slug != 'back_office')) { echo '<tr style="vertical-align: top;"><th scope="row" style="width: 20%;"></th>
```

### ⚪ XSS — `admin-pages-functions.php:306` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin-pages-functions.php
+++ b/admin-pages-functions.php
@@ -306 +306 @@
+// FIX: esc_html( $page_slug )   /* or esc_attr / wp_kses_post depending on context */
 <td><label><input type="checkbox" name="<?php echo $page_slug; ?>_page_summary_displayed" id="<?php echo $page_slug; ?>_page_summary_displayed" value="yes"<?php if ($back_office_options[$page_slug.'_page_summary_displayed'] == 'yes') { echo ' checked="checked"'; } ?> /> <?php _e('Display the summary', 'contact-manager'); ?></label></td></tr>
```

### ⚪ XSS — `admin-pages-functions.php:321` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin-pages-functions.php
+++ b/admin-pages-functions.php
@@ -321 +321 @@
+// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 else { echo '<span'.(((!isset($_GET['id'])) || ($page_slug != 'message') || (!in_array($key, $add_message_modules))) ? '' : ' style="display: none;"').'><label'.$title.'><input type="checkbox" name="'.$name.'" id="'.$name.'" value="yes"'.(in_array($key, $page_undisplayed_modules) ? '' : ' checked="checked"').' /> '.$value['name'].'</label> '.$link.'<br /></span>'; }
```

### ⚪ XSS — `admin-pages-functions.php:348` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin-pages-functions.php
+++ b/admin-pages-functions.php
@@ -348 +348 @@
+// FIX: esc_html( $i )   /* or esc_attr / wp_kses_post depending on context */
 $i = $i + 1; echo '<tr style="vertical-align: top;"><th scope="row" style="width: 4%;"><strong><label for="'.$page_slug.'_page_custom_field_name'.$i.'">'.__('Name', 'contact-manager').'</label></strong></th>
```

### ⚪ XSS — `admin-pages-functions.php:355` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin-pages-functions.php
+++ b/admin-pages-functions.php
@@ -355 +355 @@
+// FIX: esc_html( $i )   /* or esc_attr / wp_kses_post depending on context */
 $i = $i + 1; echo '<tr style="vertical-align: top;"><th scope="row" style="width: 4%;"><strong><label for="'.$page_slug.'_page_custom_field_name'.$i.'">'.__('Name', 'contact-manager').'</label></strong></th>
```

### ⚪ XSS — `admin-pages-functions.php:490` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin-pages-functions.php
+++ b/admin-pages-functions.php
@@ -490 +490 @@
+// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 echo '<option value="'.$key.'"'.($searchby == $key ? ' selected="selected"' : '').'>'.$value.'</option>'."\n"; } ?>
```

### ⚪ LFI — `admin.php:3` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin.php
+++ b/admin.php
@@ -3 +3 @@
+// FIX: use an allowlist; validate_file($_GET['page']) and restrict to a known base dir
 if ((isset($_GET['page'])) && (strstr($_GET['page'], 'contact-manager'))) { include_once contact_path('admin-pages-functions.php'); }
```

### ⚪ LFI — `contact-manager.php:136` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/contact-manager.php
+++ b/contact-manager.php
@@ -136 +136 @@
+// FIX: use an allowlist; validate_file($_GET['action']) and restrict to a known base dir
 if ((isset($_GET['action'])) && ($_GET['action'] == 'preview')) { include contact_path('includes/preview.php'); }
```

### ⚪ XSS — `form-page.php:108` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -108 +108 @@
+// FIX: esc_html( $is_category )   /* or esc_attr / wp_kses_post depending on context */
 <tr style="vertical-align: top;"><th scope="row" style="width: 20%;"><strong><label for="category_id"><?php echo ($is_category ? __('Parent category', 'contact-manager') : __('Category', 'contact-manager')); ?></label></strong></th>
```

### ⚪ XSS — `form-page.php:110` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -110 +110 @@
+// FIX: esc_html( $_POST['category_id'] )   /* or esc_attr / wp_kses_post depending on context */
 <option value="0"<?php if ($_POST['category_id'] == 0) { echo ' selected="selected"'; } ?>><?php _e('None ', 'contact-manager'); ?></option>
```

### ⚪ XSS — `form-page.php:113` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -113 +113 @@
+// FIX: esc_html( $category )   /* or esc_attr / wp_kses_post depending on context */
 echo '<option value="'.$category->id.'"'.($_POST['category_id'] == $category->id ? ' selected="selected"' : '').'>'.kleor_do_shortcode($category->name).'</option>'."\n"; } } ?>
```

### ⚪ XSS — `form-page.php:118` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -118 +118 @@
+// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 <tr style="vertical-align: top;"><th scope="row" style="width: 20%;<?php if ((!isset($_GET['id'])) && (isset($_POST['submit'])) && ($_POST['name'] == '')) { echo ' color: #c00000;'; } ?>" id="name-th"><strong><label for="name"><?php _e('Name', 'contact-manager'); ?></label></strong> *</th>
```

### ⚪ XSS — `form-page.php:128` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -128 +128 @@
+// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 <tr style="vertical-align: top;"><th scope="row" style="width: 20%;"></th><td><input type="submit" class="button-secondary" name="submit" value="<?php echo (isset($_GET['id']) ? __('Update', 'contact-manager') : __('Save', 'contact-manager')); ?>" /></td></tr>
```

### ⚪ XSS — `form-page.php:151` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -151 +151 @@
+// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 <tr style="vertical-align: top;"><th scope="row" style="width: 20%;"></th><td><input type="submit" class="button-secondary" name="submit" value="<?php echo (isset($_GET['id']) ? __('Update', 'contact-manager') : __('Save', 'contact-manager')); ?>" /></td></tr>
```

### ⚪ XSS — `form-page.php:161` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -161 +161 @@
-<td><textarea style="padding: 0 0.25em; height: 1.75em; width: 75%;" name="gift_download_url" id="gift_download_url" rows="1" cols="75" onkeyup="kleor_update_links(this.form);" onchange="kleor_update_links(this.form);"><?php echo $_POST['gift_download_url']; ?></textarea> 
+// FIX: esc_html( $_POST['gift_download_url'] )   /* or esc_attr / wp_kses_post depending on context */
+<td><textarea style="padding: 0 0.25em; height: 1.75em; width: 75%;" name="gift_download_url" id="gift_download_url" rows="1" cols="75" onkeyup="kleor_update_links(this.form);" onchange="kleor_update_links(this.form);"><?php echo $_POST['gift_download_url']; ?></textarea>
```

### ⚪ XSS — `form-page.php:767` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -767 +767 @@
+// FIX: esc_html( $is_category )   /* or esc_attr / wp_kses_post depending on context */
 if (xhr.readyState == 4) { window.open("<?php echo HOME_URL; ?>/?plugin=contact-manager&action=preview&field="+field<?php if ((!$is_category) && (isset($_GET['id']))) { echo '+"&id='.$_GET['id'].'"'; } ?>, "_blank"); } };
```

### ⚪ XSS — `form-page.php:808` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -808 +808 @@
+// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 kleor_update_links(document.forms["<?php echo $_GET['page']; ?>"]); });
```

### ⚪ SQLI — `index.php:50` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -50 +50 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $GLOBALS[$type.'_data'] )   /* never interpolate raw */
 $GLOBALS[$type.'_data'] = (array) $wpdb->get_row("SELECT * FROM ".$wpdb->prefix."contact_manager_messages WHERE id = $id", OBJECT);
```

### ⚪ HEADER_INJECTION — `index.php:66` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -66 +66 @@
+// FIX: strip CR/LF and sanitize before header( $_GET['key'] )
 header("Content-disposition: attachment; filename=message-".$_GET['key'].".csv");
```

### ⚪ XSS — `libraries/formatting-functions.php:4` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/libraries/formatting-functions.php
+++ b/libraries/formatting-functions.php
@@ -4 +4 @@
+// FIX: esc_html( $error )   /* or esc_attr / wp_kses_post depending on context */
 if (($error) && (!headers_sent())) { header('Location: '.$url); exit(); } }
```

### ⚪ OPEN_REDIRECT — `libraries/formatting-functions.php:4` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/libraries/formatting-functions.php
+++ b/libraries/formatting-functions.php
@@ -4 +4 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $error, home_url() ) )
 if (($error) && (!headers_sent())) { header('Location: '.$url); exit(); } }
```

### ⚪ HEADER_INJECTION — `libraries/formatting-functions.php:4` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/libraries/formatting-functions.php
+++ b/libraries/formatting-functions.php
@@ -4 +4 @@
+// FIX: strip CR/LF and sanitize before header( $error )
 if (($error) && (!headers_sent())) { header('Location: '.$url); exit(); } }
```

### ⚪ XSS — `libraries/formatting-functions.php:128` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/libraries/formatting-functions.php
+++ b/libraries/formatting-functions.php
@@ -128 +128 @@
+// FIX: esc_html( $protocol )   /* or esc_attr / wp_kses_post depending on context */
 if (strings[0].indexOf(".") >= 0) { string = "<?php echo $protocol; ?>://"+string; }
```

### ⚪ XSS — `message-page.php:618` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -618 +618 @@
+// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 if ((!isset($_GET['id'])) && ($_POST['form_id'] > 0)) { echo 'kleor_update_form(document.forms["'.$_GET['page'].'"]);'; } ?>
```

### ⚪ DESERIALIZE — `tables-functions.php:143` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/tables-functions.php
+++ b/tables-functions.php
@@ -143 +143 @@
+// FIX: json_decode($item_custom_fields) OR unserialize($item_custom_fields, ['allowed_classes' => false])
 $item_custom_fields = (array) unserialize($data);
```

## Cross-verified false positives

### ⚫ XSS — `back-office-page.php:88` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/back-office-page.php
+++ b/back-office-page.php
@@ -88 +88 @@
+// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 <form method="post" name="<?php echo esc_attr($_GET['page']); ?>" action="<?php echo esc_attr($_SERVER['REQUEST_URI']); ?>">
```

### ⚫ XSS — `back-office-page.php:180` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/back-office-page.php
+++ b/back-office-page.php
@@ -180 +180 @@
+// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 <td ondragover="event.preventDefault();"><input type="hidden" name="submit" value="true" /><input style="margin-bottom: 0.5em;" type="submit" class="button-secondary" name="reset_links" formaction="<?php echo esc_attr($_SERVER['REQUEST_URI']); ?>#top" value="<?php _e('Reset the links', 'contact-manager'); ?>" />
```

### ⚫ XSS — `back-office-page.php:210` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/back-office-page.php
+++ b/back-office-page.php
@@ -210 +210 @@
+// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 <td ondragover="event.preventDefault();"><input type="hidden" name="submit" value="true" /><input style="margin-bottom: 0.5em;" type="submit" class="button-secondary" name="reset_menu_items" formaction="<?php echo esc_attr($_SERVER['REQUEST_URI']); ?>#menu" value="<?php _e('Reset the pages', 'contact-manager'); ?>" />
```

### ⚫ XSS — `form-page.php:30` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -30 +30 @@
+// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 <form method="post" name="<?php echo esc_attr($_GET['page']); ?>" action="<?php echo esc_attr($_SERVER['REQUEST_URI']); ?>">
```

### ⚫ XSS — `form-page.php:80` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -80 +80 @@
+// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 <form method="post" name="<?php echo esc_attr($_GET['page']); ?>" id="<?php echo esc_attr($_GET['page']); ?>" action="<?php echo esc_attr($_SERVER['REQUEST_URI']); ?>" onsubmit="return kleor_validate_form(this);">
```

### ⚫ XSS — `form-page.php:95` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -95 +95 @@
+// FIX: esc_html( $_POST['category_id'] )   /* or esc_attr / wp_kses_post depending on context */
 kleor_update_category_top_description(<?php echo (int) $_POST['category_id']; ?>);
```

### ⚫ XSS — `form-page.php:162` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -162 +162 @@
+// FIX: esc_html( $urls_fields[] )   /* or esc_attr / wp_kses_post depending on context */
 <span style="vertical-align: 25%;"><span id="gift-download-url-link"><?php $urls_fields[] = 'gift_download_url'; $url = htmlspecialchars(contact_form_data(array(0 => 'gift_download_url', 'part' => 1, $attribute => (isset($_GET['id']) ? $_GET['id'] : 0)))); if ($url != '') { echo '<a '.$urls_fields_links_markup.' href="'.$url.'">'.__('Link', 'contact-manager').'</a>'; } ?></span>
```

### ⚫ XSS — `form-page.php:182` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -182 +182 @@
+// FIX: esc_html( $_POST['displays_count'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><textarea style="padding: 0 0.25em; height: 1.75em; width: 25%;" name="displays_count" id="displays_count" rows="1" cols="25" onchange="kleor_update_form(this.form);"><?php echo (int) $_POST['displays_count']; ?></textarea></td></tr>
```

### ⚫ XSS — `form-page.php:184` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/form-page.php
+++ b/form-page.php
@@ -184 +184 @@
+// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><textarea style="padding: 0 0.25em; height: 1.75em; width: 25%;" name="messages_count" id="messages_count" rows="1" cols="25" <?php if (isset($_GET['id'])) { echo 'onkeyup="kleor_update_links(this.form);" '; } ?>onchange="<?php if (isset($_GET['id'])) { echo 'kleor_update_links(this.form); '; } ?>kleor_update_form(this.form);"><?php echo (int) $_POST['messages_count']; ?></textarea>
```

### ⚫ XSS — `message-page.php:45` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -45 +45 @@
+// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 <form method="post" name="<?php echo esc_attr($_GET['page']); ?>" action="<?php echo esc_attr($_SERVER['REQUEST_URI']); ?>">
```

### ⚫ XSS — `message-page.php:96` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -96 +96 @@
+// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 <form method="post" name="<?php echo esc_attr($_GET['page']); ?>" id="<?php echo esc_attr($_GET['page']); ?>" action="<?php echo esc_attr($_SERVER['REQUEST_URI']); ?>">
```

### ⚫ XSS — `message-page.php:153` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -153 +153 @@
+// FIX: esc_html( $url )   /* or esc_attr / wp_kses_post depending on context */
 <span id="website-name-link"><?php $url = htmlspecialchars(message_data(array(0 => 'website_url', 'part' => 1, 'id' => (isset($_GET['id']) ? $_GET['id'] : 0)))); if ($url != '') { ?><a style="vertical-align: 25%;" <?php echo $urls_fields_links_markup; ?> href="<?php echo $url; ?>"><?php _e('Link', 'contact-manager'); ?></a><?php } ?></span></td></tr>
```

### ⚫ XSS — `message-page.php:156` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -156 +156 @@
+// FIX: esc_html( $urls_fields[] )   /* or esc_attr / wp_kses_post depending on context */
 <span id="website-url-link"><?php $urls_fields[] = 'website_url'; $url = htmlspecialchars(message_data(array(0 => 'website_url', 'part' => 1, 'id' => (isset($_GET['id']) ? $_GET['id'] : 0)))); if ($url != '') { ?><a style="vertical-align: 25%;" <?php echo $urls_fields_links_markup; ?> href="<?php echo $url; ?>"><?php _e('Link', 'contact-manager'); ?></a><?php } ?></span></td></tr>
```

### ⚫ XSS — `message-page.php:178` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -178 +178 @@
+// FIX: esc_html( $urls_fields[] )   /* or esc_attr / wp_kses_post depending on context */
 <span id="referring-url-link"><?php $urls_fields[] = 'referring_url'; $url = htmlspecialchars(message_data(array(0 => 'referring_url', 'part' => 1, 'id' => (isset($_GET['id']) ? $_GET['id'] : 0)))); if ($url != '') { ?><a style="vertical-align: 25%;" <?php echo $urls_fields_links_markup; ?> href="<?php echo $url; ?>"><?php _e('Link', 'contact-manager'); ?></a><?php } ?></span></td></tr>
```

### ⚫ XSS — `message-page.php:290` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/message-page.php
+++ b/message-page.php
@@ -290 +290 @@
+// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 <input type="submit" class="button-primary" name="update_fields" formaction="<?php echo esc_attr($_SERVER['REQUEST_URI']); ?>#add-message-modules" value="<?php _e('Complete the fields below with the informations about the sender, the message and the form', 'contact-manager'); ?>" /></p><?php } ?>
```

### ⚫ XSS — `options-page.php:36` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/options-page.php
+++ b/options-page.php
@@ -36 +36 @@
+// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 <form method="post" name="<?php echo esc_attr($_GET['page']); ?>" id="<?php echo esc_attr($_GET['page']); ?>" action="<?php echo esc_attr($_SERVER['REQUEST_URI']); ?>" onsubmit="return kleor_validate_form(this, true);">
```

### ⚫ XSS — `options-page.php:69` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/options-page.php
+++ b/options-page.php
@@ -69 +69 @@
+// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 this_form = document.forms['<?php echo esc_attr($_GET['page']); ?>'];
```

### ⚫ XSS — `options-page.php:130` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/options-page.php
+++ b/options-page.php
@@ -130 +130 @@
+// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 <form method="post" name="<?php echo esc_attr($_GET['page']); ?>" action="<?php echo esc_attr($_SERVER['REQUEST_URI']); ?>">
```

### ⚫ XSS — `options-page.php:173` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/options-page.php
+++ b/options-page.php
@@ -173 +173 @@
+// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 <form method="post" name="<?php echo esc_attr($_GET['page']); ?>" action="<?php echo esc_attr($_SERVER['REQUEST_URI']); ?>" onsubmit="return kleor_validate_form(this);">
```

### ⚫ XSS — `statistics-page.php:88` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/statistics-page.php
+++ b/statistics-page.php
@@ -88 +88 @@
+// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 <form method="post" name="<?php echo esc_attr($_GET['page']); ?>" action="<?php echo esc_attr($_SERVER['REQUEST_URI']); ?>">
```

### ⚫ XSS — `table-page.php:199` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/table-page.php
+++ b/table-page.php
@@ -199 +199 @@
+// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 <form method="post" name="<?php echo esc_attr($_GET['page']); ?>" action="<?php echo esc_attr($_SERVER['REQUEST_URI']); ?>">
```

---

```
======================================
Round Summary

Target:          contact-manager
Version:         9.1.1
Finding:         ssrf via wp_remote
Status:          likely_true_positive
Candidates:      373  FalsePositives(x-verified): 21
Root Cause:      $body = wp_remote_retrieve_body(wp_remote_get('https://www.kleor.com/assistant.p
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
