# Vulnerability Scan Report — `patreon-connect` v1.9.17

- Generated: 2026-07-27 07:14:44Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `548e5744261cd9790c17bddbfbd9224b32a55b052a8665b185be7d6c24c9dd85`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 7 |
| 🟡 likely_true_positive_semgrep | 3 |
| 🟢 likely_true_positive_dataflow | 11 |
| 🔵 inconclusive_authgated | 4 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `classes/patreon_options.php:783` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/patreon_options.php
+++ b/classes/patreon_options.php
@@ -783 +783 @@
+        // FIX: esc_html( $heading )   /* or esc_attr / wp_kses_post depending on context */
         echo '<div id="patreon_setup_content"><h1 style="margin-top: 0px;">'.$heading.'</h1><div id="patreon_setup_message">'.$content.'</div></div>';
```

### 🟠 XSS — `classes/patreon_wordpress.php:1917` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/classes/patreon_wordpress.php
+++ b/classes/patreon_wordpress.php
@@ -1917 +1917 @@
+            // FIX: esc_html( $setup_message )   /* or esc_attr / wp_kses_post depending on context */
             echo '<div id="patreon_setup_content"><h1 style="margin-top: 0px;">Let\'s connect your site to Patreon!</h1><div id="patreon_setup_message">'.$setup_message.'</div>'.$requirement_notices.'<form style="display:block;" method="get" action="'.$api_endpoint.'register-client-creation"><p class="submit" style="margin-top: 10px;"><input type="submit" name="submit" id="submit" class="button button-large button-primary" value="Let\'s start!"></p>'.$config_input.'<input type="hidden" name="client_id" value="'.PATREON_PLUGIN_CLIENT_ID.'" /><input type="hidden" name="redirect_uri" value="'.site_url().'/patreon-authorization/" /><input type="hidden" name="state" value="'.urlencode(base64_encode(json_encode($state))).'" /><input type="hidden" name="scopes" value="w:identity.clients" /><input type="hidden" name="response_type" value="code" /></form></div>';
```

### 🟠 XSS — `classes/patreon_wordpress.php:1932` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/classes/patreon_wordpress.php
+++ b/classes/patreon_wordpress.php
@@ -1932 +1932 @@
+            // FIX: esc_html( $setup_message )   /* or esc_attr / wp_kses_post depending on context */
             echo '<div id="patreon_setup_content"><h1 style="margin-top: 5px;">Patreon WordPress is set up and ready to go!</h1><div id="patreon_setup_message">'.$setup_message.'</div>';
```

### 🟠 XSS — `classes/patreon_wordpress.php:1956` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/classes/patreon_wordpress.php
+++ b/classes/patreon_wordpress.php
@@ -1956 +1956 @@
+            // FIX: esc_html( $setup_message )   /* or esc_attr / wp_kses_post depending on context */
             echo '<div id="patreon_setup_content"><h1 style="margin-top: 0px;">Do you want to sync your posts?</h1><div id="patreon_setup_message">'.$setup_message.'</div><form style="display:inline-block;margin-right: 10px;" method="post" action="'.admin_url('admin.php?page=patreon_wordpress_setup_wizard&setup_stage=post_sync_1').'"><p class="submit" style="margin-top: 10px;"><input type="submit" class="button button-large button-primary" value="Yes, lets go!" /></p></form><form style="display:inline-block;" method="post" action="'.admin_url('admin.php?page=patreon_wordpress_setup_wizard&setup_stage=final').'"><p class="submit" style="margin-top: 10px;"><input type="submit" class="button button-large button-primary" value="Maybe later" /></p></form></div>';
```

### 🟠 XSS — `classes/patreon_wordpress.php:2018` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/classes/patreon_wordpress.php
+++ b/classes/patreon_wordpress.php
@@ -2018 +2018 @@
+            // FIX: esc_html( $api_version_warning )   /* or esc_attr / wp_kses_post depending on context */
             echo '<div id="patreon_setup_content"><h1 style="margin-top: 0px;">How should posts be synced?</h1><div id="patreon_setup_message">'.$api_version_warning.$invalid_client_credential_error.$setup_message.'<div class="patreon_post_sync_choice"><div class="patreon_post_sync_choice_title">Sync posts to this category</div>'.PATREON_POST_SYNC_5.'<div style="display:block;margin-top:10px;width: 200px;"><select name="patreon_sync_post_type" id="patreon_sync_post_type" style="display: inline-block; margin-right: 5px; margin-bottom: 10px; font-size: 20px; width: 250px;">'.$post_type_select.'</select><select  name="patreon_sync_post_category" id="patreon_sync_post_category" style="display: inline-block; margin-right: 5px; margin-bottom: 10px; font-size: 20px; width: 250px;">'.$taxonomy_select.'</select><select name="patreon_sync_post_term" id="patreon_sync_post_term" style="display: inline-block; margin-right: 5px; margin-bottom: 10px; font-size: 20px; width: 250px;">'.$term_select.'</select><button id="patreon_wordpress_save_post_sync_category"  patreon_wordpress_nonce_save_post_sync_options="'.$patreon_wordpress_nonce_save_post_sync_options.'" class="button button-primary button-large" style="display: inline-block; margin-right: 5px; margin-bottom: 10px; font-size: 20px; width: 250px;" pw_input_target="#patreon_wordpress_post_import_category_status" target="">Save</button><div id="patreon_wordpress_post_import_category_status" style="color: #<?php echo $post_sync_category_status_color ?>;"></div></div><div class="patreon_post_sync_choice"><div class="patreon_post_sync_choice_title">Author for imported posts</div>'.PATREON_POST_SYNC_6.'<div style="display:block;margin-top:10px;"><select id="patreon-post-author-for-synced-posts" patreon_wordpress_nonce_save_post_sync_options="'.$patreon_wordpress_nonce_save_post_sync_options.'" name="patreon-post-author-for-synced-posts" pw_input_target="#patreon-post-author-for-synced-posts-info" style="font-size:20px; display:inline-block;">'.$user_select.'</select><div id="patreon-post-author-for-synced-posts-info" style="clear:both;display:block;width:auto;"></div></div></div><div class="patreon_post_sync_choice"><div class="patreon_post_sync_choice_title">Update local posts from the ones at Patreon</div>'.PATREON_POST_SYNC_2.'<div style="display:block;margin-top:10px;width: 200px;"><select id="patreon-update-posts" patreon_wordpress_nonce_save_post_sync_options="'.$patreon_wordpress_nonce_save_post_sync_options.'" name="patreon-update-posts" pw_input_target="#patreon-update-posts-info" style="font-size:20px; display:inline-block;"><option value="">Select</option><option value="yes" '.$update_posts_selected.'>Yes</option><option value="no"'.$update_posts_unselected.'>No</option></select><div id="patreon-update-posts-info" style=:clear:both;display:block;width:auto;""></div></div></div><div class="patreon_post_sync_choice"><div class="patreon_post_sync_choice_title">Delete local post when Patreon post is deleted</div>'.PATREON_POST_SYNC_3.'<div style="display:block;margin-top:10px;width: 200px;"><select name="patreon-remove-deleted-posts" id="patreon-remove-deleted-posts" patreon_wordpress_nonce_save_post_sync_options="'.$patreon_wordpress_nonce_save_post_sync_options.'" pw_input_target="#patreon-remove-deleted-posts-info" style="font-size:20px;"><option value="">Select</option><option value="yes" '.$delete_posts_selected.'>Yes</option><option value="no" '.$delete_posts_unselected.'>No</option></select><div id="patreon-remove-deleted-posts-info" style="clear:both;display:block;width:auto;"></div></div></div></div><form style="display:inline-block;margin-right:10px;" method="post" action="'.admin_url('admin.php?page=patreon_wordpress_setup_wizard&setup_stage=post_sync_2').'"><p class="submit" style="margin-top: 10px;"><input type="submit" name="submit" id="submit" class="button button-large button-primary" value="Done!"></p><input type="hidden" name="patreon_wordpress_nonce_save_post_sync_options" value="'.$patreon_wordpress_nonce_save_post_sync_options.'" /></form></div>';
```

### 🟠 XSS — `classes/patreon_wordpress.php:2804` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/patreon_wordpress.php
+++ b/classes/patreon_wordpress.php
@@ -2804 +2804 @@
+// FIX: esc_html( $select )   /* or esc_attr / wp_kses_post depending on context */
 echo $select;
```

### 🟠 XSS — `classes/patreon_wordpress.php:2902` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/patreon_wordpress.php
+++ b/classes/patreon_wordpress.php
@@ -2902 +2902 @@
+// FIX: esc_html( $select )   /* or esc_attr / wp_kses_post depending on context */
 echo $select;
```

### 🟡 XSS — `classes/patreon_protect.php:664` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/patreon_protect.php
+++ b/classes/patreon_protect.php
@@ -664 +664 @@
+// FIX: esc_html( $args )   /* or esc_attr / wp_kses_post depending on context */
 echo self::make_image_lock_interface($args);
```

### 🟡 XSS — `classes/patreon_protect.php:719` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/patreon_protect.php
+++ b/classes/patreon_protect.php
@@ -719 +719 @@
+// FIX: esc_html( $args )   /* or esc_attr / wp_kses_post depending on context */
 echo self::make_image_lock_interface($args);
```

### 🟡 XSS — `classes/patreon_wordpress.php:2844` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/patreon_wordpress.php
+++ b/classes/patreon_wordpress.php
@@ -2844 +2844 @@
+// FIX: esc_html( $select )   /* or esc_attr / wp_kses_post depending on context */
 echo $select;
```

### 🟢 SQLI — `classes/patreon_content_sync.php:261` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [second-order stored->read]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/classes/patreon_content_sync.php
+++ b/classes/patreon_content_sync.php
@@ -261 +261 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $inserted_attachment )   /* never interpolate raw */
 $inserted_attachment = $wpdb->get_results('SELECT ID FROM '.$wpdb->posts." WHERE post_name = '".$images[$key]['name']."'");
```

### 🟢 XSS — `classes/patreon_metabox.php:82` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/patreon_metabox.php
+++ b/classes/patreon_metabox.php
@@ -82 +82 @@
+// FIX: esc_html( $disabled )   /* or esc_attr / wp_kses_post depending on context */
 <div id="patreon_level_select_wrapper" class="selector-row"><div class="selector-col"><select id="patreon_level_select" name="patreon-level"<?php echo $disabled; ?> pw_post_id="<?php echo $object->ID; ?>"><option value="<?php echo get_post_meta($object->ID, 'patreon-level', true); ?>"><?php echo Patreon_Wordpress::make_tiers_select($post); ?></option></select></div><div class="refresh-col"><img id="patreon_level_refresh" src="<?php echo PATREON_PLUGIN_ASSETS; ?>/img/refresh_tiers_18.png" style="width: 18px; height: 18px;" patreon_wordpress_nonce_populate_tier_dropdown="<?php echo wp_create_nonce('patreon_wordpress_nonce_populate_tier_dropdown'); ?>" /></div></div>
```

### 🟢 XSS — `classes/patreon_metabox.php:114` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/patreon_metabox.php
+++ b/classes/patreon_metabox.php
@@ -114 +114 @@
+// FIX: esc_html( $object )   /* or esc_attr / wp_kses_post depending on context */
 <strong>&#36; </strong><input type="text" id="patreon-level-exact" name="patreon-level-exact" value="<?php echo get_post_meta($object->ID, 'patreon-level', true); ?>" <?php echo $readonly; ?>>
```

### 🟢 XSS — `classes/patreon_metabox.php:148` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/patreon_metabox.php
+++ b/classes/patreon_metabox.php
@@ -148 +148 @@
+// FIX: esc_html( $object )   /* or esc_attr / wp_kses_post depending on context */
 <strong>&#36; </strong><input type="text" id="patreon-total-patronage-level" name="patreon-total-patronage-level" value="<?php echo get_post_meta($object->ID, 'patreon-total-patronage-level', true); ?>" <?php echo $readonly; ?>>
```

### 🟢 XSS — `classes/patreon_protect.php:315` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $attachment_id/$image/$patreon_level)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/patreon_protect.php
+++ b/classes/patreon_protect.php
@@ -315 +315 @@
+// FIX: esc_html( $cached_filename )   /* or esc_attr / wp_kses_post depending on context */
 echo file_get_contents(PATREON_PLUGIN_LOCKED_IMAGE_CACHE_DIR.'/'.$cached_filename);
```

### 🟢 LFI — `classes/patreon_protect.php:315` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $attachment_id/$image/$patreon_level)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/classes/patreon_protect.php
+++ b/classes/patreon_protect.php
@@ -315 +315 @@
+// FIX: use an allowlist; validate_file($cached_filename) and restrict to a known base dir
 echo file_get_contents(PATREON_PLUGIN_LOCKED_IMAGE_CACHE_DIR.'/'.$cached_filename);
```

### 🟢 XSS — `classes/patreon_protect.php:572` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $attachment_id/$image/$patreon_level)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/patreon_protect.php
+++ b/classes/patreon_protect.php
@@ -572 +572 @@
+// FIX: esc_html( $cached_filename )   /* or esc_attr / wp_kses_post depending on context */
 echo file_get_contents(PATREON_PLUGIN_LOCKED_IMAGE_CACHE_DIR.'/'.$cached_filename);
```

### 🟢 LFI — `classes/patreon_protect.php:572` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $attachment_id/$image/$patreon_level)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/classes/patreon_protect.php
+++ b/classes/patreon_protect.php
@@ -572 +572 @@
+// FIX: use an allowlist; validate_file($cached_filename) and restrict to a known base dir
 echo file_get_contents(PATREON_PLUGIN_LOCKED_IMAGE_CACHE_DIR.'/'.$cached_filename);
```

### 🟢 OPEN_REDIRECT — `classes/patreon_routing.php:133` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [second-order stored->read]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/classes/patreon_routing.php
+++ b/classes/patreon_routing.php
@@ -133 +133 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $flow_link, home_url() ) )
 wp_redirect($flow_link);
```

### 🟢 OPEN_REDIRECT — `classes/patreon_routing.php:232` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [second-order stored->read]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/classes/patreon_routing.php
+++ b/classes/patreon_routing.php
@@ -232 +232 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $flow_link, home_url() ) )
 wp_redirect($flow_link);
```

### 🟢 FILE_UPLOAD — `classes/patreon_wordpress.php:3007` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `media_handle_sideload`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches media_handle_sideload

**Suggested fix (diff):**

```diff
--- a/classes/patreon_wordpress.php
+++ b/classes/patreon_wordpress.php
@@ -3007 +3007 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $attachment_id = media_handle_sideload($file_array); // the actual image processing, that is, move to upload directory, generate thumbnails and image sizes and writing into the database happens here
```

### 🔵 XSS — `classes/patreon_wordpress.php:2050` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/patreon_wordpress.php
+++ b/classes/patreon_wordpress.php
@@ -2050 +2050 @@
+            // FIX: esc_html( $setup_message )   /* or esc_attr / wp_kses_post depending on context */
             echo '<div id="patreon_setup_content"><h1 style="margin-top: 0px;">Post sync set up!</h1><div id="patreon_setup_message">'.$setup_message.'</div><form style="display:inline-block;margin-right:10px;" method="post" action="'.admin_url('admin.php?page=patreon_wordpress_setup_wizard&setup_stage=final').'"><p class="submit" style="margin-top: 10px;"><input type="submit" name="submit" id="submit" class="button button-large button-primary" value="Got it!"></p></form></div>';
```

### 🔵 XSS — `classes/patreon_wordpress.php:2091` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/patreon_wordpress.php
+++ b/classes/patreon_wordpress.php
@@ -2091 +2091 @@
+            // FIX: esc_html( $setup_message )   /* or esc_attr / wp_kses_post depending on context */
             echo '<div id="patreon_setup_content"><h1 style="margin-top: 0px;">Reconnecting your site to Patreon</h1><div id="patreon_setup_message">'.$setup_message.'</div>'.$requirement_notices.'<form style="display:block;" method="get" action="'.$api_endpoint.'register-client-creation"><p class="submit" style="margin-top: 10px;"><input type="submit" name="submit" id="submit" class="button button-large button-primary" value="Let\'s start!"></p>'.$config_input.'<input type="hidden" name="client_id" value="'.PATREON_PLUGIN_CLIENT_ID.'" /><input type="hidden" name="redirect_uri" value="'.site_url().'/patreon-authorization/" /><input type="hidden" name="state" value="'.urlencode(base64_encode(json_encode($state))).'" /><input type="hidden" name="scopes" value="w:identity.clients" /><input type="hidden" name="response_type" value="code" /></form></div>';
```

### 🔵 XSS — `classes/patreon_wordpress.php:2106` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/patreon_wordpress.php
+++ b/classes/patreon_wordpress.php
@@ -2106 +2106 @@
+            // FIX: esc_html( $setup_message )   /* or esc_attr / wp_kses_post depending on context */
             echo '<div id="patreon_setup_content"><h1 style="margin-top: 5px;">Your site is now reconnected!</h1><div id="patreon_setup_message">'.$setup_message.'</div>';
```

### 🔵 XSS — `classes/patreon_wordpress.php:2287` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 3 engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/patreon_wordpress.php
+++ b/classes/patreon_wordpress.php
@@ -2287 +2287 @@
+        // FIX: esc_html( $post )   /* or esc_attr / wp_kses_post depending on context */
         echo Patreon_Wordpress::make_tiers_select($post);
```

## Cross-verified false positives

### ⚫ LFI — `classes/patreon_routing.php:272` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [second-order stored->read]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/classes/patreon_routing.php
+++ b/classes/patreon_routing.php
@@ -272 +272 @@
+                // FIX: use an allowlist; validate_file($raw_post_data) and restrict to a known base dir
                 $raw_post_data = file_get_contents('php://input');
```

---

```
======================================
Round Summary

Target:          patreon-connect
Version:         1.9.17
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      25  FalsePositives(x-verified): 1
Root Cause:      echo '<div id="patreon_setup_content"><h1 style="margin-top: 0px;">'.$heading.'<
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
