# Vulnerability Scan Report — `product-catalog-feed` v2.2.0

- Generated: 2026-08-19 01:55:46Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ab1820ad3f116e8bbd605538cfbcbee5f139c02a567c455a52b75ecde10e83fb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 3 |
| 🔶 axis_review | 15 |
| 🟢 likely_true_positive_dataflow | 9 |
| 🔵 inconclusive_authgated | 2 |
| ⚪ needs_review | 3 |
| ⚫ likely_false_positive | 7 |

## Findings (candidates / confirmed)

### 🟠 HEADER_INJECTION — `inc/admin.php:140` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/inc/admin.php
+++ b/inc/admin.php
@@ -140 +140 @@
+    // FIX: strip CR/LF and sanitize before header( $settings_page )
     if(!WPWOOF_DEBUG) header("Location:".$settings_page);
```

### 🟡 XSS — `inc/feed-list-table.php:597` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/feed-list-table.php
+++ b/inc/feed-list-table.php
@@ -597 +597 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 printf( "<option %s value='%s'>%s</option>\n",
```

### 🟡 SQLI — `product-catalog-feed.php:388` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/product-catalog-feed.php
+++ b/product-catalog-feed.php
@@ -388 +388 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
 $res     = $wpdb->get_results( $sql, 'ARRAY_A' );
```

### 🟡 SQLI — `product-catalog-feed.php:542` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/product-catalog-feed.php
+++ b/product-catalog-feed.php
@@ -542 +542 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
 $res = $wpdb->get_results($sql, 'ARRAY_A');
```

### 🟢 SQLI — `inc/admin.php:67` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $option_id)]: taint reaches wpdb->get_var

**Suggested fix (diff):**

```diff
--- a/inc/admin.php
+++ b/inc/admin.php
@@ -67 +67 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 $result = $wpdb->get_var($query);
```

### 🟢 DESERIALIZE — `inc/admin.php:68` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $option_id)]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/inc/admin.php
+++ b/inc/admin.php
@@ -68 +68 @@
+// FIX: json_decode($result) OR unserialize($result, ['allowed_classes' => false])
 $result = unserialize($result);
```

### 🟢 XSS — `inc/admin.php:94` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $data)]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/inc/admin.php
+++ b/inc/admin.php
@@ -94 +94 @@
+// FIX: esc_html( $data['feed_type'] )   /* or esc_attr / wp_kses_post depending on context */
 if(!isset($data['feed_type'])) exit();
```

### 🟢 OPTIONS_WRITE — `inc/admin.php:100` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $data)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/inc/admin.php
+++ b/inc/admin.php
@@ -100 +100 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 if( update_option('wpwoof_feedlist_' . $feedname, $data) ){
```

### 🟢 XSS — `inc/admin.php:256` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $options)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/admin.php
+++ b/inc/admin.php
@@ -256 +256 @@
+// FIX: esc_html( $term )   /* or esc_attr / wp_kses_post depending on context */
 <li><input type="checkbox" value="<?php echo $term->term_id; ?>" name="feed_category[]" id="feed_category_<?php echo $term->term_id; ?>" class="feed_category" <?php checked( $term->term_id, $cat_id, true); ?>><label for="<?php echo 'feed_category_' . $term->term_id; ?>"><?php echo $term->name; ?> &nbsp; &nbsp; (<?php echo $term->count; ?>)</label></li>
```

### 🟢 SQLI — `view/admin/feed-manage-list.php:286` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $id)]: taint reaches wpdb->get_row

**Suggested fix (diff):**

```diff
--- a/view/admin/feed-manage-list.php
+++ b/view/admin/feed-manage-list.php
@@ -286 +286 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $mylink )   /* never interpolate raw */
 $mylink = $wpdb->get_row("SELECT * FROM {$wpdb->prefix}options WHERE option_id = $id");
```

### 🟢 DESERIALIZE — `view/admin/feed-manage-list.php:289` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $id)]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/view/admin/feed-manage-list.php
+++ b/view/admin/feed-manage-list.php
@@ -289 +289 @@
+// FIX: json_decode($feedInfo) OR unserialize($feedInfo, ['allowed_classes' => false])
 $feedInfo = unserialize(get_option($option_name));
```

### 🟢 PATH_TRAVERSAL — `view/admin/feed-manage-list.php:297` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $id)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/view/admin/feed-manage-list.php
+++ b/view/admin/feed-manage-list.php
@@ -297 +297 @@
+// FIX: sanitize_file_name( basename( $file ) ) + base-dir containment check
 unlink($file);
```

### 🟢 FILE_DELETE — `view/admin/feed-manage-list.php:297` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [interprocedural (param $id)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/view/admin/feed-manage-list.php
+++ b/view/admin/feed-manage-list.php
@@ -297 +297 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 unlink($file);
```

### 🔵 OPTIONS_WRITE — `product-catalog-feed.php:361` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/product-catalog-feed.php
+++ b/product-catalog-feed.php
@@ -361 +361 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			if ( update_option( 'wpwoof_feedlist_' . $feed_name, $values ) ) {
```

### 🔵 OPTIONS_WRITE — `product-catalog-feed.php:565` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/product-catalog-feed.php
+++ b/product-catalog-feed.php
@@ -565 +565 @@
+                // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                 update_option('wpwoof_permissions_role',$_POST['roles']);
```

### ⚪ OPTIONS_WRITE — `product-catalog-feed.php:66` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/product-catalog-feed.php
+++ b/product-catalog-feed.php
@@ -66 +66 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 if(isset($_GET['WPWOOF_DEBUG']))  update_option('WPWOOF_DEBUG', boolval ($_GET['WPWOOF_DEBUG']));
```

### ⚪ XSS — `view/admin/admin-settings.php:34` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/view/admin/admin-settings.php
+++ b/view/admin/admin-settings.php
@@ -34 +34 @@
+                // FIX: esc_html( $is_edit )   /* or esc_attr / wp_kses_post depending on context */
                 <div class="wpwoof-content wpwoof-settings-panel second"<?php if( $is_edit ) echo ' style="display: block;"'; ?>>
```

### ⚪ XSS — `view/inc/store_action.php:4` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/view/inc/store_action.php
+++ b/view/inc/store_action.php
@@ -4 +4 @@
+            // FIX: esc_html( $_REQUEST['edit'] )   /* or esc_attr / wp_kses_post depending on context */
             <input  <?php if( !isset($_REQUEST['edit']) || empty($_REQUEST['edit']) ) echo 'style="width:60%; display: inline-block;" '; ?> type="button"  name="wpwoof_addfeed_submit" class="CLSwpwoofSubmit wpwoof-button wpwoof-button-orange1" value="<?php echo $wpwoof_add_button; ?>" />
```

### 🔶 SQL_INJECTION — `product-catalog-feed.php:542` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $sql reaches an unprepared query from REST-PARAM in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `product-catalog-feed.php:388` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $res reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `view/admin/feed-manage-list.php:253` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $r reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `view/admin/feed-manage-list.php:254` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $r reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `view/admin/admin-settings.php:20` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=wpwoof_message)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `view/admin/admin-settings.php:22` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=wpwoof_message)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `view/inc/settings.php:329` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `view/admin/admin-settings.php:34` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=ADMIN,FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `view/inc/store_action.php:4` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `product-catalog-feed.php:414` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=wpwoof_schedule, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `product-catalog-feed.php:965` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=_id, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `product-catalog-feed.php:966` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `product-catalog-feed.php:272` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `file write / delete`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler set_wpwoof_disable_status is [ANY-LOGGED-IN? | HIGH] with guard=wpwoof_settings and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `product-catalog-feed.php:339` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler wpwoof_addfeed_submit is [ANY-LOGGED-IN? | HIGH] with guard=wpwoof_settings and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `product-catalog-feed.php:407` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler set_wpwoof_schedule is [ANY-LOGGED-IN? | HIGH] with guard=wpwoof_settings and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `inc/admin.php:140` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches header_location with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/inc/admin.php
+++ b/inc/admin.php
@@ -140 +140 @@
+    // FIX: wp_safe_redirect( wp_validate_redirect( $settings_page, home_url() ) )
     if(!WPWOOF_DEBUG) header("Location:".$settings_page);
```

### ⚫ XSS — `inc/feed-list-table.php:352` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/feed-list-table.php
+++ b/inc/feed-list-table.php
@@ -352 +352 @@
+			// FIX: esc_html( $_REQUEST['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="orderby" value="' . esc_attr( $_REQUEST['orderby'] ) . '" />';
```

### ⚫ XSS — `inc/feed-list-table.php:354` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/feed-list-table.php
+++ b/inc/feed-list-table.php
@@ -354 +354 @@
+			// FIX: esc_html( $_REQUEST['order'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="order" value="' . esc_attr( $_REQUEST['order'] ) . '" />';
```

### ⚫ XSS — `inc/feed-list-table.php:356` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/feed-list-table.php
+++ b/inc/feed-list-table.php
@@ -356 +356 @@
+			// FIX: esc_html( $_REQUEST['post_mime_type'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="post_mime_type" value="' . esc_attr( $_REQUEST['post_mime_type'] ) . '" />';
```

### ⚫ XSS — `inc/feed-list-table.php:358` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/feed-list-table.php
+++ b/inc/feed-list-table.php
@@ -358 +358 @@
+			// FIX: esc_html( $_REQUEST['detached'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="detached" value="' . esc_attr( $_REQUEST['detached'] ) . '" />';
```

### ⚫ XSS — `view/admin/add-feed.php:47` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/view/admin/add-feed.php
+++ b/view/admin/add-feed.php
@@ -47 +47 @@
+            // FIX: esc_html( $_REQUEST['edit'] )   /* or esc_attr / wp_kses_post depending on context */
             <input type="hidden" name="edit_feed" value="<?php echo esc_attr($_REQUEST['edit']); ?>">
```

### ⚫ XSS — `view/admin/manage-feed.php:59` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/view/admin/manage-feed.php
+++ b/view/admin/manage-feed.php
@@ -59 +59 @@
+	// FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
 	<input type="hidden" name="page" value="<?php echo esc_attr($_REQUEST['page']) ?>"/>
```

---

```
======================================
Round Summary

Target:          product-catalog-feed
Version:         2.2.0
Finding:         header_injection via header
Status:          likely_true_positive
Candidates:      33  FalsePositives(x-verified): 7
Root Cause:      if(!WPWOOF_DEBUG) header("Location:".$settings_page);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
