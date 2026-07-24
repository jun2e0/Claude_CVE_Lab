# Vulnerability Scan Report — `wpematico` v2.8.22

- Generated: 2026-07-24 01:58:00Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e8d772d1f1802d58b438bedb75d55442b4c0c4d248928e67b6297dd85bf79d64`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 50 |
| ⚫ likely_false_positive | 14 |

## Findings (candidates / confirmed)

### 🟢 SSRF — `app/wpematico_functions.php:1807` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $url)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/app/wpematico_functions.php
+++ b/app/wpematico_functions.php
@@ -1807 +1807 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_request($url, $args);
```

### 🔵 XSS — `app/campaign_edit.php:194` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches die/exit, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/app/campaign_edit.php
+++ b/app/campaign_edit.php
@@ -194 +194 @@
+		// FIX: esc_html( $_POST['campaign_ID'] )   /* or esc_attr / wp_kses_post depending on context */
 		if(!isset($_POST['campaign_ID'])) die('ERROR: ID no encontrado.');
```

### 🔵 XSS — `app/campaign_preview_item.php:314` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/app/campaign_preview_item.php
+++ b/app/campaign_preview_item.php
@@ -314 +314 @@
+			// FIX: esc_html( $feed )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" id="feed" name="feed" value="<?php echo $feed; ?>"/>
```

### 🔵 XSS — `app/debug_page.php:1917` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/app/debug_page.php
+++ b/app/debug_page.php
@@ -1917 +1917 @@
+	// FIX: esc_html( $_POST['wpematico-sysinfo'] )   /* or esc_attr / wp_kses_post depending on context */
 	echo wp_strip_all_tags($_POST['wpematico-sysinfo']);
```

### 🔵 XSS — `app/settings_page.php:271` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/app/settings_page.php
+++ b/app/settings_page.php
@@ -271 +271 @@
+											// FIX: esc_html( $cfg['disablecheckfeeds'] )   /* or esc_attr / wp_kses_post depending on context */
 											<label><input class="checkbox" value="1" type="checkbox" <?php checked($cfg['disablecheckfeeds'], true); ?> name="disablecheckfeeds" id="disablecheckfeeds" /> <?php _e('Disable Check Feeds before Save', 'wpematico'); ?></label><span class="dashicons dashicons-warning help_tip" title="<?php echo $helptip['disablecheckfeeds']; ?>"></span>
```

### 🔵 XSS — `app/settings_page.php:273` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/app/settings_page.php
+++ b/app/settings_page.php
@@ -273 +273 @@
+											// FIX: esc_html( $cfg['enabledelhash'] )   /* or esc_attr / wp_kses_post depending on context */
 											<label><input class="checkbox" value="1" type="checkbox" <?php checked($cfg['enabledelhash'], true); ?> name="enabledelhash" id="enabledelhash" /><b>&nbsp;<?php _e('Enable "Del Hash"', 'wpematico'); ?></b></label> <span class="dashicons dashicons-warning help_tip" title="<?php echo $helptip['enabledelhash']; ?>"></span>
```

### 🔵 XSS — `app/settings_page.php:275` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/app/settings_page.php
+++ b/app/settings_page.php
@@ -275 +275 @@
+											// FIX: esc_html( $cfg['enableseelog'] )   /* or esc_attr / wp_kses_post depending on context */
 											<label><input class="checkbox" value="1" type="checkbox" <?php checked($cfg['enableseelog'], true); ?> name="enableseelog" id="enableseelog" /><b>&nbsp;<?php _e('Enable "See last log"', 'wpematico'); ?></b></label> <span class="dashicons dashicons-warning help_tip" title="<?php echo $helptip['enableseelog']; ?>"></span>
```

### 🔵 XSS — `app/settings_page.php:277` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/app/settings_page.php
+++ b/app/settings_page.php
@@ -277 +277 @@
+											// FIX: esc_html( $cfg['enable_xml_upload'] )   /* or esc_attr / wp_kses_post depending on context */
 											<input class="checkbox" value="1" type="checkbox" <?php checked($cfg['enable_xml_upload'], true); ?> name="enable_xml_upload" id="enable_xml_upload" /><b>&nbsp;<?php _e('Enable "Upload of XMLs"', 'wpematico'); ?></b> <span class="dashicons dashicons-warning help_tip" title="<?php echo $helptip['enable_xml_upload']; ?>"></span>
```

### 🔵 XSS — `app/settings_page.php:279` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/app/settings_page.php
+++ b/app/settings_page.php
@@ -279 +279 @@
+											// FIX: esc_html( $cfg['disable_credits'] )   /* or esc_attr / wp_kses_post depending on context */
 											<input class="checkbox" value="1" type="checkbox" <?php checked($cfg['disable_credits'], true); ?> name="disable_credits" id="disable_credits" /><b>&nbsp;<?php _e('Disable "WPeMatico Credits"', 'wpematico'); ?></b> <span class="dashicons dashicons-warning help_tip" title="<?php echo $helptip['disable_credits']; ?>"></span>
```

### 🔵 XSS — `app/settings_page.php:280` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/app/settings_page.php
+++ b/app/settings_page.php
@@ -280 +280 @@
+											// FIX: esc_html( $cfg['disable_credits'] )   /* or esc_attr / wp_kses_post depending on context */
 											<span id="discredits" style="<?php echo ($cfg['disable_credits']) ? '' : 'display:none;' ?>"><br /><?php
```

### 🔵 XSS — `app/settings_page.php:286` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/app/settings_page.php
+++ b/app/settings_page.php
@@ -286 +286 @@
+											// FIX: esc_html( $cfg['disable_categories_description'] )   /* or esc_attr / wp_kses_post depending on context */
 											<input class="checkbox" value="1" type="checkbox" <?php checked($cfg['disable_categories_description'], true); ?> name="disable_categories_description" id="disable_categories_description" /><b>&nbsp;<?php _e('Disable "Auto-Category description"', 'wpematico'); ?></b> <span class="dashicons dashicons-warning help_tip" title="<?php echo $helptip['disable_categories_description']; ?>"></span>
```

### 🔵 XSS — `app/settings_page.php:288` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/app/settings_page.php
+++ b/app/settings_page.php
@@ -288 +288 @@
+											// FIX: esc_html( $cfg['disable_extensions_feed_page'] )   /* or esc_attr / wp_kses_post depending on context */
 											<input class="checkbox" value="1" type="checkbox" <?php checked($cfg['disable_extensions_feed_page'], true); echo $disable_extensions_feed ?> name="disable_extensions_feed_page" id="disable_extensions_feed_page" /><b>&nbsp;<?php _e('Disable Extensions feed Page', 'wpematico'); ?></b> <span class="dashicons dashicons-warning help_tip" title="<?php echo $helptip['disable_extensions_feed_page']; ?>"></span>
```

### 🔵 XSS — `app/settings_page.php:290` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/app/settings_page.php
+++ b/app/settings_page.php
@@ -290 +290 @@
+											// FIX: esc_html( $cfg['entity_decode_html'] )   /* or esc_attr / wp_kses_post depending on context */
 											<input class="checkbox" value="1" type="checkbox" <?php checked($cfg['entity_decode_html'], true); ?> name="entity_decode_html" id="entity_decode_html" /><b>&nbsp;<?php _e('HTML entity decode on publish.', 'wpematico'); ?></b> <span class="dashicons dashicons-warning help_tip" title="<?php echo $helptip['entity_decode_html']; ?>"></span>
```

### 🔵 XSS — `app/settings_page.php:402` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/app/settings_page.php
+++ b/app/settings_page.php
@@ -402 +402 @@
+											// FIX: esc_html( $cfg['imgcache'] )   /* or esc_attr / wp_kses_post depending on context */
 											<input class="checkbox" value="1" type="checkbox" <?php checked($cfg['imgcache'], true); ?> name="imgcache" id="imgcache" />&nbsp;<b><label for="imgcache"><?php _e('Store images locally.', 'wpematico'); ?></label></b><span class="dashicons dashicons-warning help_tip" title="<?php echo $helptip['imgcache']; ?>"></span>
```

### 🔵 XSS — `app/settings_page.php:403` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/app/settings_page.php
+++ b/app/settings_page.php
@@ -403 +403 @@
+											// FIX: esc_html( $cfg['imgcache'] )   /* or esc_attr / wp_kses_post depending on context */
 											<div id="nolinkimg" style="padding-left:20px; <?php if(!$cfg['imgcache']) echo 'display:none;'; ?>">
```

### 🔵 XSS — `app/settings_page.php:404` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/app/settings_page.php
+++ b/app/settings_page.php
@@ -404 +404 @@
+												// FIX: esc_html( $cfg['imgattach'] )   /* or esc_attr / wp_kses_post depending on context */
 												<input class="checkbox" value="1" type="checkbox" <?php checked($cfg['imgattach'], true); ?> name="imgattach" id="imgattach" /><b>&nbsp;<label for="imgattach"><?php _e('Attach Images to posts.', 'wpematico'); ?></label></b><span class="dashicons dashicons-warning help_tip" title="<?php echo $helptip['imgattach']; ?>"></span>
```

### 🔵 XSS — `app/settings_page.php:407` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/app/settings_page.php
+++ b/app/settings_page.php
@@ -407 +407 @@
+													// FIX: esc_html( $cfg['save_attr_images'] )   /* or esc_attr / wp_kses_post depending on context */
 													<input class="checkbox"  value="1" type="checkbox" <?php checked($cfg['save_attr_images'], true); ?> name="save_attr_images" id="save_attr_images" /><b>&nbsp;<label for="save_attr_images"><?php _e('Save Image attributes on WP Media.', 'wpematico'); ?></label></b><span class="dashicons dashicons-warning help_tip" title="<?php echo $helptip['save_attr_images']; ?>"></span>
```

### 🔵 XSS — `app/settings_page.php:409` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/app/settings_page.php
+++ b/app/settings_page.php
@@ -409 +409 @@
+												// FIX: esc_html( $cfg['gralnolinkimg'] )   /* or esc_attr / wp_kses_post depending on context */
 												<input name="gralnolinkimg" id="gralnolinkimg" class="checkbox" value="1" type="checkbox" <?php checked($cfg['gralnolinkimg'], true); ?> />&nbsp;<label for="gralnolinkimg"><?php _e('Remove link to source images', 'wpematico'); ?></label><span class="dashicons dashicons-warning help_tip" title="<?php echo $helptip['gralnolinkimg']; ?>"></span>
```

### 🔵 XSS — `app/settings_page.php:414` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/app/settings_page.php
+++ b/app/settings_page.php
@@ -414 +414 @@
+											// FIX: esc_html( $cfg['featuredimg'] )   /* or esc_attr / wp_kses_post depending on context */
 											<input class="checkbox" value="1" type="checkbox" <?php checked($cfg['featuredimg'], true); ?> name="featuredimg" id="featuredimg" /><b>&nbsp;<label for="featuredimg"><?php _e('Set first image in content as Featured Image.', 'wpematico'); ?></label></b><span class="dashicons dashicons-warning help_tip" title="<?php echo $helptip['featuredimg']; ?>"></span>
```

### 🔵 XSS — `app/settings_page.php:416` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/app/settings_page.php
+++ b/app/settings_page.php
@@ -416 +416 @@
+											// FIX: esc_html( $cfg['rmfeaturedimg'] )   /* or esc_attr / wp_kses_post depending on context */
 											<input class="checkbox" value="1" type="checkbox" <?php checked($cfg['rmfeaturedimg'], true); ?> name="rmfeaturedimg" id="rmfeaturedimg" /><b>&nbsp;<label for="rmfeaturedimg"><?php _e('Remove Featured Image from content.', 'wpematico'); ?></label></b> <span class="dashicons dashicons-warning help_tip" title="<?php echo $helptip['rmfeaturedimg']; ?>"></span>
```

### 🔵 XSS — `app/settings_page.php:418` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/app/settings_page.php
+++ b/app/settings_page.php
@@ -418 +418 @@
+											// FIX: esc_html( $cfg['imgcache'] )   /* or esc_attr / wp_kses_post depending on context */
 											<div id="custom_uploads" style="<?php if(!$cfg['imgcache'] && !$cfg['featuredimg']) echo 'display:none;'; ?>">
```

### 🔵 XSS — `app/settings_page.php:419` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/app/settings_page.php
+++ b/app/settings_page.php
@@ -419 +419 @@
+												// FIX: esc_html( $cfg['customupload'] )   /* or esc_attr / wp_kses_post depending on context */
 												<input class="checkbox" value="1" type="checkbox" <?php checked($cfg['customupload'], true); ?> name="customupload" id="customupload" /><b>&nbsp;<label for="customupload"><?php _e('Use custom upload.', 'wpematico'); ?></label></b><span class="dashicons dashicons-warning help_tip" title="<?php echo $helptip['customupload']; ?>"></span>
```

### 🔵 XSS — `app/settings_page.php:434` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/app/settings_page.php
+++ b/app/settings_page.php
@@ -434 +434 @@
+													// FIX: esc_html( $cfg['enablemimetypes'] )   /* or esc_attr / wp_kses_post depending on context */
 													<input class="checkbox" value="1" type="checkbox" <?php checked($cfg['enablemimetypes'], true); ?> name="enablemimetypes" id="enablemimetypes" /><b>&nbsp;<label for="enablemimetypes"><?php _e('Enable add mime types.', 'wpematico'); ?></label></b><span class="dashicons dashicons-warning help_tip" title="<?php echo $helptip['enablemimetypes']; ?>"></span>
```

### 🔵 XSS — `app/settings_page.php:439` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/app/settings_page.php
+++ b/app/settings_page.php
@@ -439 +439 @@
+												// FIX: esc_html( $cfg['fifu'] )   /* or esc_attr / wp_kses_post depending on context */
 												<p><input class="checkbox" value="1" type="checkbox" <?php checked($cfg['fifu'], (!$fifu_activated) ? ((!$cfg['fifu']) ? true : false ) : true ); ?> name="fifu" id="fifu"  <?php echo (!$fifu_activated ? 'disabled' : '') ?>/><b>&nbsp;<label for="fifu"><?php _e('Use Featured Image from URL.', 'wpematico'); ?></label></b><span class="dashicons dashicons-warning help_tip" title="<?php echo $helptip['fifu'].' '. __('See more info in Help tab above.','wpematico'); ?>"></span>
```

### 🔵 XSS — `app/settings_page.php:449` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/app/settings_page.php
+++ b/app/settings_page.php
@@ -449 +449 @@
+												// FIX: esc_html( $cfg['fifu'] )   /* or esc_attr / wp_kses_post depending on context */
 												<div id="fifu_extra_options" style="padding-left: 20px;<?php if(!$cfg['fifu']) echo 'display:none;'; ?>""><input class="checkbox" value="1" type="checkbox" <?php checked($cfg['fifu-video'], (!$fifu_activated) ? ((!$cfg['fifu-video']) ? true : false ) : true ); ?> name="fifu-video" id="fifu-video"/><b>&nbsp;<label for="fifu-video"><?php _e('Use video link as featured if available.', 'wpematico'); ?></label></b><span class="dashicons dashicons-warning help_tip" title="<?php echo $helptip['fifu'].' '. __('See more info in Help tab above.','wpematico'); ?>"></span></div>
```

### 🔵 XSS — `app/settings_page.php:462` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/app/settings_page.php
+++ b/app/settings_page.php
@@ -462 +462 @@
+											// FIX: esc_html( $cfg['video_cache'] )   /* or esc_attr / wp_kses_post depending on context */
 											<input class="checkbox" value="1" type="checkbox" <?php checked($cfg['video_cache'], true); ?> name="video_cache" id="video_cache" />&nbsp;<b><label for="video_cache"><?php _e('Store videos locally.', 'wpematico'); ?></label></b><span class="dashicons dashicons-warning help_tip" title="<?php echo $helptip['video_cache']; ?>"></span>
```

### 🔵 XSS — `app/settings_page.php:463` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/app/settings_page.php
+++ b/app/settings_page.php
@@ -463 +463 @@
+											// FIX: esc_html( $cfg['video_cache'] )   /* or esc_attr / wp_kses_post depending on context */
 											<div id="nolink_video" style="padding-left:20px; <?php if(!$cfg['video_cache']) echo 'display:none;'; ?>">
```

### 🔵 XSS — `app/settings_page.php:464` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/app/settings_page.php
+++ b/app/settings_page.php
@@ -464 +464 @@
+												// FIX: esc_html( $cfg['video_attach'] )   /* or esc_attr / wp_kses_post depending on context */
 												<input class="checkbox" value="1" type="checkbox" <?php checked($cfg['video_attach'], true); ?> name="video_attach" id="video_attach" /><b>&nbsp;<label for="video_attach"><?php _e('Attach Videos to posts.', 'wpematico'); ?></label></b><span class="dashicons dashicons-warning help_tip" title="<?php echo $helptip['video_attach']; ?>"></span>
```

### 🔵 XSS — `app/settings_page.php:466` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/app/settings_page.php
+++ b/app/settings_page.php
@@ -466 +466 @@
+												// FIX: esc_html( $cfg['gralnolink_video'] )   /* or esc_attr / wp_kses_post depending on context */
 												<input name="gralnolink_video" id="gralnolink_video" class="checkbox" value="1" type="checkbox" <?php checked($cfg['gralnolink_video'], true); ?> /><label for="gralnolink_video"><?php _e('Remove link to source videos', 'wpematico'); ?></label><span class="dashicons dashicons-warning help_tip" title="<?php echo $helptip['gralnolink_video']; ?>"></span>
```

### 🔵 XSS — `app/settings_page.php:469` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/app/settings_page.php
+++ b/app/settings_page.php
@@ -469 +469 @@
+											// FIX: esc_html( $cfg['video_cache'] )   /* or esc_attr / wp_kses_post depending on context */
 											<div id="custom_uploads_videos" style="<?php if(!$cfg['video_cache']) echo 'display:none;'; ?>">
```

### 🔵 XSS — `app/settings_page.php:470` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/app/settings_page.php
+++ b/app/settings_page.php
@@ -470 +470 @@
+												// FIX: esc_html( $cfg['customupload_videos'] )   /* or esc_attr / wp_kses_post depending on context */
 												<input class="checkbox" value="1" type="checkbox" <?php checked($cfg['customupload_videos'], true); ?> name="customupload_videos" id="customupload_videos" /><b>&nbsp;<label for="customupload_videos"><?php _e('Use custom upload.', 'wpematico'); ?></label></b><span class="dashicons dashicons-warning help_tip" title="<?php echo $helptip['customupload_videos']; ?>"></span>
```

### 🔵 XSS — `app/settings_page.php:497` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/app/settings_page.php
+++ b/app/settings_page.php
@@ -497 +497 @@
+											// FIX: esc_html( $cfg['audio_cache'] )   /* or esc_attr / wp_kses_post depending on context */
 											<input class="checkbox" value="1" type="checkbox" <?php checked($cfg['audio_cache'], true); ?> name="audio_cache" id="audio_cache" />&nbsp;<b><label for="audio_cache"><?php _e('Store audios locally.', 'wpematico'); ?></label></b><span class="dashicons dashicons-warning help_tip" title="<?php echo $helptip['audio_cache']; ?>"></span>
```

### 🔵 XSS — `app/settings_page.php:498` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/app/settings_page.php
+++ b/app/settings_page.php
@@ -498 +498 @@
+											// FIX: esc_html( $cfg['audio_cache'] )   /* or esc_attr / wp_kses_post depending on context */
 											<div id="nolink_audio" style="padding-left:20px; <?php if(!$cfg['audio_cache']) echo 'display:none;'; ?>">
```

### 🔵 XSS — `app/settings_page.php:499` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/app/settings_page.php
+++ b/app/settings_page.php
@@ -499 +499 @@
+												// FIX: esc_html( $cfg['audio_attach'] )   /* or esc_attr / wp_kses_post depending on context */
 												<input class="checkbox" value="1" type="checkbox" <?php checked($cfg['audio_attach'], true); ?> name="audio_attach" id="audio_attach" /><b>&nbsp;<label for="audio_attach"><?php _e('Attach Audios to posts.', 'wpematico'); ?></label></b><span class="dashicons dashicons-warning help_tip" title="<?php echo $helptip['audio_attach']; ?>"></span>
```

### 🔵 XSS — `app/settings_page.php:501` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/app/settings_page.php
+++ b/app/settings_page.php
@@ -501 +501 @@
+												// FIX: esc_html( $cfg['gralnolink_audio'] )   /* or esc_attr / wp_kses_post depending on context */
 												<input name="gralnolink_audio" id="gralnolink_audio" class="checkbox" value="1" type="checkbox" <?php checked($cfg['gralnolink_audio'], true); ?> /><label for="gralnolink_audio"><?php _e('Remove link to source audios', 'wpematico'); ?></label><span class="dashicons dashicons-warning help_tip" title="<?php echo $helptip['gralnolink_audio']; ?>"></span>
```

### 🔵 XSS — `app/settings_page.php:504` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/app/settings_page.php
+++ b/app/settings_page.php
@@ -504 +504 @@
+											// FIX: esc_html( $cfg['audio_cache'] )   /* or esc_attr / wp_kses_post depending on context */
 											<div id="custom_uploads_audios" style="<?php if(!$cfg['audio_cache']) echo 'display:none;'; ?>">
```

### 🔵 XSS — `app/settings_page.php:505` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/app/settings_page.php
+++ b/app/settings_page.php
@@ -505 +505 @@
+												// FIX: esc_html( $cfg['customupload_audios'] )   /* or esc_attr / wp_kses_post depending on context */
 												<input class="checkbox" value="1" type="checkbox" <?php checked($cfg['customupload_audios'], true); ?> name="customupload_audios" id="customupload_audios" /><b>&nbsp;<label for="customupload_audios"><?php _e('Use custom upload.', 'wpematico'); ?></label></b><span class="dashicons dashicons-warning help_tip" title="<?php echo $helptip['customupload_audios']; ?>"></span>
```

### 🔵 XSS — `app/settings_page.php:593` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/app/settings_page.php
+++ b/app/settings_page.php
@@ -593 +593 @@
+											// FIX: esc_html( $cfg['set_stupidly_fast'] )   /* or esc_attr / wp_kses_post depending on context */
 											<label><input class="checkbox" value="1" type="checkbox" <?php checked($cfg['set_stupidly_fast'], true); ?> name="set_stupidly_fast" id="set_stupidly_fast"  onclick="jQuery('#simpie').show();"  /> <?php _e('Set Simplepie "stupidly fast"', 'wpematico'); ?></label>  <span class="dashicons dashicons-warning help_tip" title="<?php echo $helptip['stupidly_fast']; ?>"></span>
```

### 🔵 XSS — `app/settings_page.php:595` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/app/settings_page.php
+++ b/app/settings_page.php
@@ -595 +595 @@
+											// FIX: esc_html( $cfg['set_stupidly_fast'] )   /* or esc_attr / wp_kses_post depending on context */
 											<div id="simpie" style="margin-left: 25px;<?php if($cfg['set_stupidly_fast']) echo 'display:none;'; ?>">
```

### 🔵 XSS — `app/settings_page.php:619` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/app/settings_page.php
+++ b/app/settings_page.php
@@ -619 +619 @@
+											// FIX: esc_html( $cfg['woutfilter'] )   /* or esc_attr / wp_kses_post depending on context */
 											<input class="checkbox" value="1" type="checkbox" <?php checked($cfg['woutfilter'], true); ?> name="woutfilter" id="woutfilter" /> <?php echo '<b><i>' . __('Allow option on campaign to skip the content filters', 'wpematico') . '</b></i>'; ?><br />
```

### 🔵 XSS — `app/settings_page.php:632` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/app/settings_page.php
+++ b/app/settings_page.php
@@ -632 +632 @@
+											// FIX: esc_html( $cfg['allowduplicates'] )   /* or esc_attr / wp_kses_post depending on context */
 											<input class="checkbox" value="1" type="checkbox" <?php checked($cfg['allowduplicates'], true); ?> name="allowduplicates" id="allowduplicates" /><b>&nbsp;<?php echo '<label for="allowduplicates">' . __('Deactivate duplicate controls.', 'wpematico') . '</label>'; ?></b>  <span class="dashicons dashicons-warning help_tip" title="<?php echo $helptip['allowduplicates']; ?>"></span>
```

### 🔵 XSS — `app/settings_page.php:634` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/app/settings_page.php
+++ b/app/settings_page.php
@@ -634 +634 @@
+											// FIX: esc_html( $cfg['allowduplicates'] )   /* or esc_attr / wp_kses_post depending on context */
 											<div id="enadup" style="padding-left:20px; <?php if(!$cfg['allowduplicates']) echo 'display:none;'; ?>">
```

### 🔵 XSS — `app/settings_page.php:636` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/app/settings_page.php
+++ b/app/settings_page.php
@@ -636 +636 @@
+												// FIX: esc_html( $cfg['allowduptitle'] )   /* or esc_attr / wp_kses_post depending on context */
 												<input class="checkbox" value="1" type="checkbox" <?php checked($cfg['allowduptitle'], true); ?> name="allowduptitle" id="allowduptitle" /><b>&nbsp;<?php echo '<label for="allowduptitle">' . __('Allow duplicates titles.', 'wpematico') . '</label>'; ?></b><br />
```

### 🔵 XSS — `app/settings_page.php:637` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/app/settings_page.php
+++ b/app/settings_page.php
@@ -637 +637 @@
+												// FIX: esc_html( $cfg['allowduphash'] )   /* or esc_attr / wp_kses_post depending on context */
 												<input class="checkbox" value="1" type="checkbox" <?php checked($cfg['allowduphash'], true); ?> name="allowduphash" id="allowduphash" /><b>&nbsp;<?php echo '<label for="allowduphash">' . __('Allow duplicates hashes. (Not Recommended)', 'wpematico') . '</label>'; ?></b>
```

### 🔵 XSS — `app/settings_page.php:639` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/app/settings_page.php
+++ b/app/settings_page.php
@@ -639 +639 @@
+											// FIX: esc_html( $cfg['disableccf'] )   /* or esc_attr / wp_kses_post depending on context */
 											<div id="div_add_extra_duplicate_filter_meta_source" <?php if($cfg['disableccf'] || $cfg['allowduptitle']) echo 'style="display:none;"' ?>>
```

### 🔵 XSS — `app/settings_page.php:735` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/app/settings_page.php
+++ b/app/settings_page.php
@@ -735 +735 @@
+												// FIX: esc_html( $cfg['campaign_in_postslist'] )   /* or esc_attr / wp_kses_post depending on context */
 												<span id="column_campaign_pos_field" class="insidesec" style="padding-left:20px; <?php if(!$cfg['campaign_in_postslist']) echo 'display:none;'; ?>">
```

### 🔵 XSS — `app/settings_page.php:753` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/app/settings_page.php
+++ b/app/settings_page.php
@@ -753 +753 @@
+												// FIX: esc_html( $cfg['emptytrashbutton'] )   /* or esc_attr / wp_kses_post depending on context */
 												<div id="hlptrash" style="padding-left:20px; <?php if(!$cfg['emptytrashbutton']) echo 'display:none;'; ?>">
```

### 🔵 XSS — `app/settings_page.php:783` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/app/settings_page.php
+++ b/app/settings_page.php
@@ -783 +783 @@
+												// FIX: esc_html( $cfg['disabledashboard'] )   /* or esc_attr / wp_kses_post depending on context */
 												<label><input class="checkbox" value="1" type="checkbox" <?php checked($cfg['disabledashboard'], true); ?> name="disabledashboard" id="disabledashboard" /> <?php _e('Disable "WP Dashboard Widget"', 'wpematico'); ?></label><span class="dashicons dashicons-warning help_tip" title="<?php echo $helptip['disabledashboard']; ?>"></span>
```

### 🔵 XSS — `app/settings_page.php:785` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/app/settings_page.php
+++ b/app/settings_page.php
@@ -785 +785 @@
+													// FIX: esc_html( $cfg['disabledashboard'] )   /* or esc_attr / wp_kses_post depending on context */
 													<label id="roleslabel" <?php if($cfg['disabledashboard']) echo 'style="display:none;"'; ?>><?php _e('User roles to show Dashboard widget:', 'wpematico'); ?></label>
```

### 🔵 XSS — `app/settings_page.php:786` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/app/settings_page.php
+++ b/app/settings_page.php
@@ -786 +786 @@
+													// FIX: esc_html( $cfg['disabledashboard'] )   /* or esc_attr / wp_kses_post depending on context */
 													<div id="roles" <?php if($cfg['disabledashboard']) echo 'style="display:none;"'; ?>>
```

### 🔵 LFI — `app/wpematico_functions.php:1889` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/app/wpematico_functions.php
+++ b/app/wpematico_functions.php
@@ -1889 +1889 @@
+				// FIX: use an allowlist; validate_file($settings) and restrict to a known base dir
 				$settings = file_get_contents($_FILES['txtsettings']['tmp_name']);
```

## Cross-verified false positives

### ⚫ XSS — `app/campaigns_list.php:1217` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 engines agree input reaches print_r, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/app/campaigns_list.php
+++ b/app/campaigns_list.php
@@ -1217 +1217 @@
+				// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 				wp_die('No verify nonce' /* .print_r($_POST,1) */);
```

### ⚫ XSS — `app/campaign_preview_item.php:319` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/campaign_preview_item.php
+++ b/app/campaign_preview_item.php
@@ -319 +319 @@
+						// FIX: esc_html( $_REQUEST['return_url'] )   /* or esc_attr / wp_kses_post depending on context */
 						<a href="<?php echo esc_url($_REQUEST['return_url']); ?>" class="button">Back</a>
```

### ⚫ XSS — `app/campaign_preview_item.php:321` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/campaign_preview_item.php
+++ b/app/campaign_preview_item.php
@@ -321 +321 @@
+					// FIX: esc_html( $item_hash )   /* or esc_attr / wp_kses_post depending on context */
 					<button type="button" data-itemhash="<?php echo $item_hash; ?>" data-feed="<?php echo $feed; ?>" class="item_fetch cpanelbutton dashicons dashicons-welcome-add-page" title="<?php esc_attr_e('Fetch Now', 'wpematico'); ?>"></button>
```

### ⚫ XSS — `app/settings_page.php:307` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/settings_page.php
+++ b/app/settings_page.php
@@ -307 +307 @@
+											// FIX: esc_html( $cfg['mailsndemail'] )   /* or esc_attr / wp_kses_post depending on context */
 											<label><b><?php _e('Sender Email:', 'wpematico'); ?></b><br /><input name="mailsndemail" id="mailsndemail" type="text" value="<?php echo esc_attr($cfg['mailsndemail']); ?>" class="large-text" /><span id="mailmsg"></span></label>
```

### ⚫ XSS — `app/settings_page.php:308` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/settings_page.php
+++ b/app/settings_page.php
@@ -308 +308 @@
+											// FIX: esc_html( $cfg['mailsndname'] )   /* or esc_attr / wp_kses_post depending on context */
 											<label><b><?php _e('Sender Name:', 'wpematico'); ?></b><br /><input name="mailsndname" type="text" value="<?php echo esc_attr($cfg['mailsndname']); ?>" class="large-text" /></label>
```

### ⚫ XSS — `app/settings_page.php:309` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/settings_page.php
+++ b/app/settings_page.php
@@ -309 +309 @@
+											// FIX: esc_html( $cfg['mailmethod'] )   /* or esc_attr / wp_kses_post depending on context */
 											<input type="hidden" name="mailmethod" value="<?php echo esc_attr($cfg['mailmethod']); // "mailmethod"="mail" or "mailmethod"="SMTP"                         ?>">
```

### ⚫ XSS — `app/settings_page.php:310` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/settings_page.php
+++ b/app/settings_page.php
@@ -310 +310 @@
+											// FIX: esc_html( $cfg['mailmethod'] )   /* or esc_attr / wp_kses_post depending on context */
 											<label id="mailsendmail" <?php if($cfg['mailmethod'] != 'Sendmail') echo 'style="display:none;"'; ?>><b><?php _e('Sendmail Path:', 'wpematico'); ?></b><br /><input name="mailsendmail" type="text" value="<?php echo esc_attr($cfg['mailsendmail']); ?>" class="large-text" /><br /></label>
```

### ⚫ XSS — `app/settings_page.php:411` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/settings_page.php
+++ b/app/settings_page.php
@@ -411 +411 @@
+												// FIX: esc_html( $cfg['image_srcset'] )   /* or esc_attr / wp_kses_post depending on context */
 												<input name="image_srcset" id="image_srcset" class="checkbox" value="1" type="checkbox" <?php checked($cfg['image_srcset'], true); ?> /><b>&nbsp;<label for="image_srcset"><?php esc_attr_e('Use srcset attribute instead of src of <img> tag.', 'wpematico'); ?></label></b><span class="dashicons dashicons-warning help_tip" title="<?php echo $helptip['image_srcset']; ?>"></span>
```

### ⚫ XSS — `app/settings_page.php:599` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/settings_page.php
+++ b/app/settings_page.php
@@ -599 +599 @@
+												// FIX: esc_html( $cfg['simplepie_strip_htmltags'] )   /* or esc_attr / wp_kses_post depending on context */
 												<textarea style="width:500px;" <?php disabled($cfg['simplepie_strip_htmltags'], false, true); ?> name="strip_htmltags" id="strip_htmltags" ><?php echo esc_textarea($cfg['strip_htmltags']); ?></textarea>
```

### ⚫ XSS — `app/settings_page.php:604` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/settings_page.php
+++ b/app/settings_page.php
@@ -604 +604 @@
+												// FIX: esc_html( $cfg['simplepie_strip_attributes'] )   /* or esc_attr / wp_kses_post depending on context */
 												<textarea style="width:500px;" <?php disabled($cfg['simplepie_strip_attributes'], false, true); ?> name="strip_htmlattr" id="strip_htmlattr" ><?php echo esc_textarea($cfg['strip_htmlattr']); ?></textarea>
```

### ⚫ XSS — `app/settings_page.php:624` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/settings_page.php
+++ b/app/settings_page.php
@@ -624 +624 @@
+											// FIX: esc_html( $cfg['campaign_timeout'] )   /* or esc_attr / wp_kses_post depending on context */
 											<p><b><?php _e('Timeout running campaign:', 'wpematico'); ?></b> <input name="campaign_timeout" type="number" min="0" value="<?php echo esc_attr($cfg['campaign_timeout']); ?>" class="small-text" /> <?php _e('Seconds.', 'wpematico'); ?>
```

### ⚫ XSS — `app/settings_page.php:629` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/settings_page.php
+++ b/app/settings_page.php
@@ -629 +629 @@
+											// FIX: esc_html( $cfg['throttle'] )   /* or esc_attr / wp_kses_post depending on context */
 											<label for="throttle"><b><?php _e('Add a throttle/delay in seconds after every post.', 'wpematico'); ?></b></label> <input name="throttle" id="throttle" class="small-text" min="0" type="number" value="<?php echo esc_attr($cfg['throttle']); ?>" /> <span class="dashicons dashicons-warning help_tip" title="<?php echo $helptip['throttle']; ?>"></span>
```

### ⚫ XSS — `app/settings_page.php:696` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/settings_page.php
+++ b/app/settings_page.php
@@ -696 +696 @@
-													<input name="cron_code" title="<?php _e('See text.', 'wpematico'); ?>" id="cron_code" type="text" value="<?php echo esc_attr($cfg['cron_code']); ?>" class="standard-text" /> 
+													// FIX: esc_html( $cfg['cron_code'] )   /* or esc_attr / wp_kses_post depending on context */
+													<input name="cron_code" title="<?php _e('See text.', 'wpematico'); ?>" id="cron_code" type="text" value="<?php echo esc_attr($cfg['cron_code']); ?>" class="standard-text" />
```

### ⚫ XSS — `app/settings_page.php:738` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/settings_page.php
+++ b/app/settings_page.php
@@ -738 +738 @@
-														<input name="column_campaign_pos" id="column_campaign_pos" class="small-text" min="0" type="number" value="<?php echo esc_attr($cfg['column_campaign_pos']); ?>" /> 
+														// FIX: esc_html( $cfg['column_campaign_pos'] )   /* or esc_attr / wp_kses_post depending on context */
+														<input name="column_campaign_pos" id="column_campaign_pos" class="small-text" min="0" type="number" value="<?php echo esc_attr($cfg['column_campaign_pos']); ?>" />
```

---

```
======================================
Round Summary

Target:          wpematico
Version:         2.8.22
Finding:         ssrf via wp_remote
Status:          likely_true_positive_dataflow
Candidates:      51  FalsePositives(x-verified): 14
Root Cause:      $response = wp_remote_request($url, $args);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
