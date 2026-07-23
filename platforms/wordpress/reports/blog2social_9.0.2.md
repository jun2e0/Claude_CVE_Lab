# Vulnerability Scan Report — `blog2social` v9.0.2

- Generated: 2026-07-23 04:33:22Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `bdd449c2b2d473fde05a29b691cca09a4e56f227fe9372ab82a86356660c099e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 3 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 62 |

## Findings (candidates / confirmed)

### 🟠 DESERIALIZE — `includes/Loader.php:1419` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches unserialize with no sanitizer/guard on the path. Dataflow: DESERIALIZE candidate via dataflow [interprocedural (param $data)]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/includes/Loader.php
+++ b/includes/Loader.php
@@ -1419 +1419 @@
+            // FIX: json_decode($_GET['page']) OR unserialize($_GET['page'], ['allowed_classes' => false])
             if (isset($_GET['page']) && !empty($_GET['page']) && in_array(sanitize_text_field(wp_unslash($_GET['page'])), unserialize(B2S_PLUGIN_PAGE_SLUG))) {
```

### 🟢 SSRF — `includes/B2S/Api/Get.php:23` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $url)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/B2S/Api/Get.php
+++ b/includes/B2S/Api/Get.php
@@ -23 +23 @@
+// FIX: wp_http_validate_url( $url ) + host allowlist before the request
 return wp_remote_retrieve_body(wp_remote_get($url, $args));
```

### 🟢 SSRF — `includes/PRG/Api/Get.php:25` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $url)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/PRG/Api/Get.php
+++ b/includes/PRG/Api/Get.php
@@ -25 +25 @@
+// FIX: wp_http_validate_url( $url ) + host allowlist before the request
 return wp_remote_retrieve_body(wp_remote_get($url, $args));
```

### 🔵 LFI — `includes/Ajax/Post.php:3406` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/Ajax/Post.php
+++ b/includes/Ajax/Post.php
@@ -3406 +3406 @@
+                        // FIX: use an allowlist; validate_file($include) and restrict to a known base dir
                         $include = isset($_POST['b2s-re-post-categories-state']) && (int) $_POST['b2s-re-post-categories-state'] === 1;
```

### 🔵 LFI — `includes/Ajax/Post.php:3437` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/Ajax/Post.php
+++ b/includes/Ajax/Post.php
@@ -3437 +3437 @@
+                        // FIX: use an allowlist; validate_file($include) and restrict to a known base dir
                         $include = isset($_POST['b2s-re-post-tags-state']) && (int) $_POST['b2s-re-post-tags-state'] === 1;
```

### 🔵 XSS — `views/b2s/post.calendar.php:158` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/views/b2s/post.calendar.php
+++ b/views/b2s/post.calendar.php
@@ -158 +158 @@
+// FIX: esc_html( $_GET['rfd'] )   /* or esc_attr / wp_kses_post depending on context */
 <input type="hidden" id="b2s_rfd" value="<?php echo (isset($_GET['rfd'])) ? 1 : 0; ?>">
```

### ⚪ XSS — `views/b2s/html/header.php:368` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/b2s/html/header.php
+++ b/views/b2s/html/header.php
@@ -368 +368 @@
+// FIX: esc_html( $_GET['b2s-settings-user-success'] )   /* or esc_attr / wp_kses_post depending on context */
 <div class="panel panel-group b2s-header-notice b2s-network-auth-info b2s-left-border-success b2s-settings-user-success" style="display:<?php echo (isset($_GET['b2s-settings-user-success']) ? 'block' : 'none'); ?>;">
```

### ⚪ DESERIALIZE — `views/b2s/html/header.php:519` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/b2s/html/header.php
+++ b/views/b2s/html/header.php
@@ -519 +519 @@
+// FIX: json_decode($_GET['page']) OR unserialize($_GET['page'], ['allowed_classes' => false])
 if (isset($_GET['page']) && !empty($_GET['page']) && !in_array($_GET['page'], unserialize(B2S_PLUGIN_REMOVE_PAGE_TITLE))) {
```

## Cross-verified false positives

### ⚫ DESERIALIZE — `includes/Ajax/Post.php:2927` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches unserialize, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/Ajax/Post.php
+++ b/includes/Ajax/Post.php
@@ -2927 +2927 @@
+                    // FIX: json_decode($_POST['networkId']) OR unserialize($_POST['networkId'], ['allowed_classes' => false])
                     if (in_array((int) $_POST['networkId'], unserialize(B2S_PLUGIN_ALLOW_ADD_LINK))) {
```

### ⚫ DESERIALIZE — `includes/Ajax/Post.php:3102` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches unserialize, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/Ajax/Post.php
+++ b/includes/Ajax/Post.php
@@ -3102 +3102 @@
+        // FIX: json_decode($_POST['networkId']) OR unserialize($_POST['networkId'], ['allowed_classes' => false])
         if (isset($_POST['networkId']) && (int) $_POST['networkId'] > 0 && isset($_POST['networkType']) && isset(unserialize(B2S_PLUGIN_NETWORK_SETTINGS_TEMPLATE_DEFAULT)[(int) $_POST['networkId']])) {
```

### ⚫ DESERIALIZE — `includes/Ajax/Post.php:3103` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches unserialize, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/Ajax/Post.php
+++ b/includes/Ajax/Post.php
@@ -3103 +3103 @@
+            // FIX: json_decode($default) OR unserialize($default, ['allowed_classes' => false])
             $default = unserialize(B2S_PLUGIN_NETWORK_SETTINGS_TEMPLATE_DEFAULT)[(int) $_POST['networkId']];
```

### ⚫ XSS — `includes/Ajax/Get.php:122` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Ajax/Get.php
+++ b/includes/Ajax/Get.php
@@ -122 +122 @@
+                        // FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
                         echo json_encode(array('result' => true, 'ogdata' => json_encode($data), 'preview' => $preview, 'scrapeError' => $scrapeError, 'settings' => $curation->getShippingDetails($result->data->mandant, $result->data->auth, isset($_POST['isVideo']) && filter_var(wp_unslash($_POST['isVideo']), FILTER_VALIDATE_BOOLEAN))));
```

### ⚫ XSS — `includes/Ajax/Get.php:219` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Ajax/Get.php
+++ b/includes/Ajax/Get.php
@@ -219 +219 @@
+                // FIX: esc_html( $result )   /* or esc_attr / wp_kses_post depending on context */
                 echo json_encode(array('result' => true, 'content' => B2S_Form::getNetworkBoardAndGroupHtml($result->data, (int) $_POST['networkId'])));
```

### ⚫ XSS — `includes/Ajax/Get.php:264` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Ajax/Get.php
+++ b/includes/Ajax/Get.php
@@ -264 +264 @@
+                // FIX: esc_html( $content )   /* or esc_attr / wp_kses_post depending on context */
                 echo json_encode(array('result' => true, 'text' => trim(sanitize_textarea_field($content)), 'networkAuthId' => (int) $_POST['networkAuthId'], 'networkId' => $networkId));
```

### ⚫ XSS — `includes/Ajax/Get.php:285` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Ajax/Get.php
+++ b/includes/Ajax/Get.php
@@ -285 +285 @@
+                    // FIX: esc_html( $_POST['networkAuthId'] )   /* or esc_attr / wp_kses_post depending on context */
                     echo json_encode(array('result' => false, 'reason' => 'tos_xing_group_exists', 'networkAuthId' => (int) $_POST['networkAuthId']));
```

### ⚫ XSS — `includes/Ajax/Get.php:304` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Ajax/Get.php
+++ b/includes/Ajax/Get.php
@@ -304 +304 @@
+                    // FIX: esc_html( $isValid['content'] )   /* or esc_attr / wp_kses_post depending on context */
                     echo json_encode(array('result' => false, 'reason' => 'invalid_video', 'content' => (isset($isValid['content']) ? $isValid['content'] : ''), 'networkId' => (int) $_POST['networkId'], 'networkAuthId' => (int) $_POST['networkAuthId']));
```

### ⚫ SQLI — `includes/Ajax/Get.php:346` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Ajax/Get.php
+++ b/includes/Ajax/Get.php
@@ -346 +346 @@
+                    // FIX: $wpdb->prepare( "... WHERE col = %s", $sqlResult )   /* never interpolate raw */
                     $sqlResult = $wpdb->get_row($wpdb->prepare("SELECT data FROM `{$wpdb->prefix}b2s_posts_drafts` WHERE `blog_user_id` = %d AND `post_id` = %d AND `save_origin` = %d", (int) B2S_PLUGIN_BLOG_USER_ID, (int) $_POST['postId'], 0));
```

### ⚫ XSS — `includes/Ajax/Get.php:375` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Ajax/Get.php
+++ b/includes/Ajax/Get.php
@@ -375 +375 @@
+            // FIX: esc_html( $_POST['networkAuthId'] )   /* or esc_attr / wp_kses_post depending on context */
             echo json_encode(array('result' => true, 'networkAuthId' => (int) $_POST['networkAuthId'], 'networkType' => $networkType, 'networkId' => (int) $_POST['networkId'], 'content' => $item->getItemHtml((object) $itemData, true, $b2sDraftData, $forceReloadFromTemplateChange), 'draft' => !empty($b2sDraftData), 'draftActions' => $b2sDraftData));
```

### ⚫ XSS — `includes/Ajax/Get.php:399` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Ajax/Get.php
+++ b/includes/Ajax/Get.php
@@ -399 +399 @@
+                // FIX: esc_html( $_POST['postId'] )   /* or esc_attr / wp_kses_post depending on context */
                 echo json_encode(array('result' => true, 'postId' => (int) $_POST['postId'], 'content' => $result));
```

### ⚫ XSS — `includes/Ajax/Get.php:420` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Ajax/Get.php
+++ b/includes/Ajax/Get.php
@@ -420 +420 @@
+                // FIX: esc_html( $_POST['attachment_id'] )   /* or esc_attr / wp_kses_post depending on context */
                 echo json_encode(array('result' => true, 'attachment_id' => (int) $_POST['attachment_id'], 'content' => $result));
```

### ⚫ XSS — `includes/Ajax/Get.php:443` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Ajax/Get.php
+++ b/includes/Ajax/Get.php
@@ -443 +443 @@
+                // FIX: esc_html( $_POST['postId'] )   /* or esc_attr / wp_kses_post depending on context */
                 echo json_encode(array('result' => true, 'postId' => (int) $_POST['postId'], 'content' => $result));
```

### ⚫ XSS — `includes/Ajax/Get.php:509` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Ajax/Get.php
+++ b/includes/Ajax/Get.php
@@ -509 +509 @@
+                // FIX: esc_html( $_POST['postId'] )   /* or esc_attr / wp_kses_post depending on context */
                 echo json_encode(array('result' => true, 'postId' => (int) $_POST['postId'], 'content' => $result));
```

### ⚫ SQLI — `includes/Ajax/Get.php:527` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_col`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Ajax/Get.php
+++ b/includes/Ajax/Get.php
@@ -527 +527 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $networkDetailsIdSelect )   /* never interpolate raw */
             $networkDetailsIdSelect = $wpdb->get_col($wpdb->prepare("SELECT postNetworkDetails.id FROM {$wpdb->prefix}b2s_posts_network_details AS postNetworkDetails WHERE postNetworkDetails.network_auth_id = %s", sanitize_text_field(wp_unslash($_POST['networkAuthId']))));
```

### ⚫ SQLI — `includes/Ajax/Get.php:536` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Ajax/Get.php
+++ b/includes/Ajax/Get.php
@@ -536 +536 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $mandantCount )   /* never interpolate raw */
             $mandantCount = $wpdb->get_var($wpdb->prepare("SELECT COUNT(mandant_id)FROM {$wpdb->prefix}b2s_user_network_settings  WHERE mandant_id =%d AND blog_user_id=%d ", (int) $_POST['mandandId'], B2S_PLUGIN_BLOG_USER_ID));
```

### ⚫ XSS — `includes/Ajax/Get.php:554` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Ajax/Get.php
+++ b/includes/Ajax/Get.php
@@ -554 +554 @@
+            // FIX: esc_html( $_POST['networkAuthId'] )   /* or esc_attr / wp_kses_post depending on context */
             echo json_encode(array('result' => true, 'networkAuthId' => (int) $_POST['networkAuthId'], 'content' => $navbar->getItemHtml((object) $data, array(), $isVideo)));
```

### ⚫ XSS — `includes/Ajax/Get.php:639` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Ajax/Get.php
+++ b/includes/Ajax/Get.php
@@ -639 +639 @@
+            // FIX: esc_html( $_POST['networkId'] )   /* or esc_attr / wp_kses_post depending on context */
             echo json_encode(array('result' => true, 'networkId' => (int) $_POST['networkId'], 'networkAuthId' => (int) $_POST['networkAuthId'], 'title' => isset($metaInfo['title']) ? (function_exists('htmlspecialchars_decode') ? htmlspecialchars_decode($metaInfo['title']) : $metaInfo['title']) : '', 'description' => isset($metaInfo['description']) ? (function_exists('htmlspecialchars_decode') ? htmlspecialchars_decode($metaInfo['description']) : $metaInfo['description']) : '', 'image' => isset($metaInfo['image']) ? $metaInfo['image'] : ''));
```

### ⚫ SQLI — `includes/Ajax/Get.php:924` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Ajax/Get.php
+++ b/includes/Ajax/Get.php
@@ -924 +924 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $draftEntry )   /* never interpolate raw */
                 $draftEntry = $wpdb->get_var($wpdb->prepare("SELECT `id` FROM `{$wpdb->prefix}b2s_posts_drafts` WHERE `blog_user_id` = %d AND `post_id` = %d AND `save_origin` = %d", B2S_PLUGIN_BLOG_USER_ID, (int) $_GET['postId'], 0));
```

### ⚫ XSS — `includes/Ajax/Get.php:1093` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Ajax/Get.php
+++ b/includes/Ajax/Get.php
@@ -1093 +1093 @@
+                // FIX: esc_html( $_POST['postId'] )   /* or esc_attr / wp_kses_post depending on context */
                 echo json_encode(array('result' => true, 'postId' => (int) $_POST['postId'], 'content' => $result));
```

### ⚫ LFI — `includes/Ajax/Post.php:143` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Ajax/Post.php
+++ b/includes/Ajax/Post.php
@@ -143 +143 @@
+                    // FIX: use an allowlist; validate_file($upload) and restrict to a known base dir
                     $upload = wp_upload_bits(sanitize_text_field($_FILES["file"]["name"]), null, file_get_contents(sanitize_text_field($_FILES["file"]["tmp_name"])));
```

### ⚫ SQLI — `includes/Ajax/Post.php:765` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Ajax/Post.php
+++ b/includes/Ajax/Post.php
@@ -765 +765 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $userEntry )   /* never interpolate raw */
                 $userEntry = $wpdb->get_var($wpdb->prepare("SELECT `id` FROM `{$wpdb->prefix}b2s_user_contact` WHERE `blog_user_id` = %d", (int) $_POST['blog_user_id']));
```

### ⚫ SQLI — `includes/Ajax/Post.php:976` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Ajax/Post.php
+++ b/includes/Ajax/Post.php
@@ -976 +976 @@
+                    // FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
                     $res = $wpdb->get_results($wpdb->prepare("SELECT * FROM {$wpdb->prefix}b2s_posts LEFT JOIN {$wpdb->prefix}b2s_posts_sched_details ON {$wpdb->prefix}b2s_posts.sched_details_id = {$wpdb->prefix}b2s_posts_sched_details.id LEFT JOIN {$wpdb->prefix}b2s_posts_network_details ON {$wpdb->prefix}b2s_posts.network_details_id = {$wpdb->prefix}b2s_posts_network_details.id WHERE {$wpdb->prefix}b2s_posts.sched_details_id > 0 AND {$wpdb->prefix}b2s_posts.post_id = %d AND {$wpdb->prefix}b2s_posts_network_details.network_id IN (" . implode(',', json_decode(B2S_PLUGIN_NETWORK_META_TAGS, true)['og']) . ") AND sched_date_utc > %s", $post['post_id'], gmdate('Y-m-d H:i:s')));
```

### ⚫ XSS — `includes/Ajax/Post.php:1419` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Ajax/Post.php
+++ b/includes/Ajax/Post.php
@@ -1419 +1419 @@
+                // FIX: esc_html( $_POST['short_url'] )   /* or esc_attr / wp_kses_post depending on context */
                 echo json_encode(array('result' => true, 'content' => (((int) $_POST['short_url'] >= 1) ? 0 : 1)));
```

### ⚫ XSS — `includes/Ajax/Post.php:1423` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Ajax/Post.php
+++ b/includes/Ajax/Post.php
@@ -1423 +1423 @@
+            // FIX: esc_html( $_POST['short_url'] )   /* or esc_attr / wp_kses_post depending on context */
             echo json_encode(array('result' => true, 'content' => (isset($_POST['short_url']) ? (int) $_POST['short_url'] : 0)));
```

### ⚫ XSS — `includes/Ajax/Post.php:1447` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Ajax/Post.php
+++ b/includes/Ajax/Post.php
@@ -1447 +1447 @@
+            // FIX: esc_html( $_POST['allow_shortcode'] )   /* or esc_attr / wp_kses_post depending on context */
             echo json_encode(array('result' => true, 'content' => (((int) $_POST['allow_shortcode'] == 1) ? 0 : 1)));
```

### ⚫ XSS — `includes/Ajax/Post.php:1458` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Ajax/Post.php
+++ b/includes/Ajax/Post.php
@@ -1458 +1458 @@
+                // FIX: esc_html( $_POST['use_permalinks'] )   /* or esc_attr / wp_kses_post depending on context */
                 echo json_encode(array('result' => true, 'content' => (((int) $_POST['use_permalinks'] == 1) ? 0 : 1)));
```

### ⚫ XSS — `includes/Ajax/Post.php:1491` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Ajax/Post.php
+++ b/includes/Ajax/Post.php
@@ -1491 +1491 @@
+            // FIX: esc_html( $_POST['legacy_mode'] )   /* or esc_attr / wp_kses_post depending on context */
             echo json_encode(array('result' => true, 'content' => (((int) $_POST['legacy_mode'] == 1) ? 0 : 1)));
```

### ⚫ XSS — `includes/Ajax/Post.php:1554` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Ajax/Post.php
+++ b/includes/Ajax/Post.php
@@ -1554 +1554 @@
+        // FIX: esc_html( $echo )   /* or esc_attr / wp_kses_post depending on context */
         $echo = isset($_POST['b2s-auto-post-echo-setting']) ? (int) $_POST['b2s-auto-post-echo-setting'] : 0;
```

### ⚫ XSS — `includes/Ajax/Post.php:1555` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Ajax/Post.php
+++ b/includes/Ajax/Post.php
@@ -1555 +1555 @@
+        // FIX: esc_html( $echoSetting )   /* or esc_attr / wp_kses_post depending on context */
         $echoSetting = isset($_POST['b2s-auto-post-echo-dropdown']) ? (int) $_POST['b2s-auto-post-echo-dropdown'] : 0;
```

### ⚫ XSS — `includes/Ajax/Post.php:1736` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Ajax/Post.php
+++ b/includes/Ajax/Post.php
@@ -1736 +1736 @@
+                // FIX: esc_html( $_POST['mandantId'] )   /* or esc_attr / wp_kses_post depending on context */
                 echo json_encode(array('result' => true, 'mandantId' => (int) $_POST['mandantId']));
```

### ⚫ SQLI — `includes/Ajax/Post.php:1757` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Ajax/Post.php
+++ b/includes/Ajax/Post.php
@@ -1757 +1757 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
                 $res = $wpdb->get_results($wpdb->prepare("SELECT b.id, b.post_id, b.post_for_approve, b.post_for_relay FROM {$wpdb->prefix}b2s_posts b LEFT JOIN {$wpdb->prefix}b2s_posts_network_details d ON (d.id = b.network_details_id) WHERE d.network_auth_id= %d AND b.hide = %d AND b.publish_date =%s", ((isset($_POST['assignNetworkAuthId']) && (int) $_POST['assignNetworkAuthId'] > 0) ? (int) $_POST['assignNetworkAuthId'] : (int) $_POST['networkAuthId']), 0, '0000-00-00 00:00:00'));
```

### ⚫ XSS — `includes/Ajax/Post.php:1821` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Ajax/Post.php
+++ b/includes/Ajax/Post.php
@@ -1821 +1821 @@
+                // FIX: esc_html( $_POST['networkId'] )   /* or esc_attr / wp_kses_post depending on context */
                 echo json_encode(array('result' => true, 'networkId' => (int) $_POST['networkId'], 'networkAuthId' => ((isset($_POST['assignNetworkAuthId']) && sanitize_text_field(wp_unslash($_POST['assignNetworkAuthId'])) != "all" && (int) $_POST['assignNetworkAuthId'] > 0) ? (int) $_POST['assignNetworkAuthId'] : (int) $_POST['networkAuthId'])));
```

### ⚫ XSS — `includes/Ajax/Post.php:2103` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Ajax/Post.php
+++ b/includes/Ajax/Post.php
@@ -2103 +2103 @@
+                // FIX: esc_html( $_POST['postId'] )   /* or esc_attr / wp_kses_post depending on context */
                 echo json_encode(array('result' => true, 'postId' => (int) $_POST['postId']));
```

### ⚫ SQLI — `includes/Ajax/Post.php:2197` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_col`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Ajax/Post.php
+++ b/includes/Ajax/Post.php
@@ -2197 +2197 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $networkDetailsIdSelect )   /* never interpolate raw */
             $networkDetailsIdSelect = $wpdb->get_col($wpdb->prepare("SELECT postNetworkDetails.id FROM {$wpdb->prefix}b2s_posts_network_details AS postNetworkDetails WHERE postNetworkDetails.network_auth_id = %s", sanitize_text_field(wp_unslash($_POST['networkAuthId']))));
```

### ⚫ SQLI — `includes/Ajax/Post.php:2208` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Ajax/Post.php
+++ b/includes/Ajax/Post.php
@@ -2208 +2208 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $mandantCount )   /* never interpolate raw */
             $mandantCount = $wpdb->get_var($wpdb->prepare("SELECT COUNT(mandant_id)FROM {$wpdb->prefix}b2s_user_network_settings  WHERE mandant_id =%d AND blog_user_id=%d ", (int) $_POST['mandandId'], B2S_PLUGIN_BLOG_USER_ID));
```

### ⚫ SQLI — `includes/Ajax/Post.php:2522` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Ajax/Post.php
+++ b/includes/Ajax/Post.php
@@ -2522 +2522 @@
+                        // FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
                         $res = $wpdb->get_results($wpdb->prepare("SELECT * FROM {$wpdb->prefix}b2s_posts LEFT JOIN {$wpdb->prefix}b2s_posts_sched_details ON {$wpdb->prefix}b2s_posts.sched_details_id = {$wpdb->prefix}b2s_posts_sched_details.id LEFT JOIN {$wpdb->prefix}b2s_posts_network_details ON {$wpdb->prefix}b2s_posts.network_details_id = {$wpdb->prefix}b2s_posts_network_details.id WHERE {$wpdb->prefix}b2s_posts.sched_details_id > 0 AND {$wpdb->prefix}b2s_posts.post_id = %d AND {$wpdb->prefix}b2s_posts_network_details.network_id IN (" . implode(',', json_decode(B2S_PLUGIN_NETWORK_META_TAGS, true)['og']) . ") AND sched_date_utc > %s", $post['post_id'], gmdate('Y-m-d H:i:s')));
```

### ⚫ SQLI — `includes/Ajax/Post.php:2731` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Ajax/Post.php
+++ b/includes/Ajax/Post.php
@@ -2731 +2731 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $networkAuthIdExist )   /* never interpolate raw */
                 $networkAuthIdExist = $wpdb->get_row($wpdb->prepare("SELECT * FROM `{$wpdb->prefix}b2s_user_network_settings` WHERE `blog_user_id` = %d AND `network_auth_id` = %d", (int) B2S_PLUGIN_BLOG_USER_ID, (int) $_POST['networkAuthId']));
```

### ⚫ SQLI — `includes/Ajax/Post.php:2733` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Ajax/Post.php
+++ b/includes/Ajax/Post.php
@@ -2733 +2733 @@
+                    // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
                     $wpdb->query($wpdb->prepare("UPDATE `{$wpdb->prefix}b2s_user_network_settings` SET `mandant_id` = %d WHERE `blog_user_id` = %d AND `network_auth_id` = %d;", (int) $_POST['mandantId'], (int) B2S_PLUGIN_BLOG_USER_ID, (int) $_POST['networkAuthId']));
```

### ⚫ SQLI — `includes/Ajax/Post.php:2830` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Ajax/Post.php
+++ b/includes/Ajax/Post.php
@@ -2830 +2830 @@
+                    // FIX: $wpdb->prepare( "... WHERE col = %s", $rawOriginalData )   /* never interpolate raw */
                     $rawOriginalData = $wpdb->get_row($wpdb->prepare("SELECT data FROM `{$wpdb->prefix}b2s_posts_network_details` WHERE `network_auth_id` = %d", (int) $_POST['networkAuthId']));
```

### ⚫ SQLI — `includes/Ajax/Post.php:3134` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Ajax/Post.php
+++ b/includes/Ajax/Post.php
@@ -3134 +3134 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $draftEntry )   /* never interpolate raw */
                 $draftEntry = $wpdb->get_var($wpdb->prepare("SELECT `id` FROM `{$wpdb->prefix}b2s_posts_drafts` WHERE `blog_user_id` = %d AND `post_id` = %d  AND `save_origin` = 0", B2S_PLUGIN_BLOG_USER_ID, (int) $_POST['post_id']));
```

### ⚫ SQLI — `includes/Ajax/Post.php:3182` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Ajax/Post.php
+++ b/includes/Ajax/Post.php
@@ -3182 +3182 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $favoriteEntry )   /* never interpolate raw */
                 $favoriteEntry = $wpdb->get_var($wpdb->prepare("SELECT `id` FROM `{$wpdb->prefix}b2s_posts_favorites` WHERE `blog_user_id` = %d AND `post_id` = %d", B2S_PLUGIN_BLOG_USER_ID, (int) $_POST['postId']));
```

### ⚫ XSS — `includes/Ajax/Post.php:3877` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Ajax/Post.php
+++ b/includes/Ajax/Post.php
@@ -3877 +3877 @@
+                    // FIX: esc_html( $result )   /* or esc_attr / wp_kses_post depending on context */
                     echo json_encode(array("result" => true, "app_id" => $result->app_id, 'app_name' => $appName, 'network_id' => (int) $_POST['network_id'],
```

### ⚫ XSS — `includes/Ajax/Post.php:3913` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Ajax/Post.php
+++ b/includes/Ajax/Post.php
@@ -3913 +3913 @@
+                // FIX: esc_html( $_POST['app_id'] )   /* or esc_attr / wp_kses_post depending on context */
                 echo json_encode(array("result" => true, 'app_id' => (int) $_POST['app_id'], 'app_name' => $app_name));
```

### ⚫ XSS — `includes/Ajax/Post.php:4334` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Ajax/Post.php
+++ b/includes/Ajax/Post.php
@@ -4334 +4334 @@
+            // FIX: esc_html( $_POST['network_id'] )   /* or esc_attr / wp_kses_post depending on context */
             echo json_encode(array('result' => false, 'error' => array((int) $_POST['network_id'])));
```

### ⚫ SQLI — `includes/Loader.php:1020` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Loader.php
+++ b/includes/Loader.php
@@ -1020 +1020 @@
+                                                        // FIX: $wpdb->prepare( "... WHERE col = %s", $schedDataResult )   /* never interpolate raw */
                                                         $schedDataResult = $wpdb->get_results($wpdb->prepare("SELECT b.id as b2sPostId,d.network_id as networkId,d.network_type as networkType,d.network_auth_id as networkAuthId,d.network_display_name as networkUserName FROM {$wpdb->prefix}b2s_posts b LEFT JOIN {$wpdb->prefix}b2s_posts_network_details d ON (d.id = b.network_details_id) WHERE b.post_id = %d AND b.sched_type = %d AND b.publish_date = %s AND b.hide = %d", (int) $_POST['post_ID'], 3, "0000-00-00 00:00:00", 0));
```

### ⚫ SQLI — `includes/Loader.php:1180` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Loader.php
+++ b/includes/Loader.php
@@ -1180 +1180 @@
+                                // FIX: $wpdb->prepare( "... WHERE col = %s", $schedDataResult )   /* never interpolate raw */
                                 $schedDataResult = $wpdb->get_results($wpdb->prepare("SELECT b.sched_date_utc, b.id as b2sPostId,d.network_id as networkId,d.network_type as networkType,d.network_auth_id as networkAuthId,d.network_display_name as networkUserName FROM {$wpdb->prefix}b2s_posts b LEFT JOIN {$wpdb->prefix}b2s_posts_network_details d ON (d.id = b.network_details_id) WHERE b.post_id = %d AND b.publish_date = %s AND b.hide = %d", (int) $_POST['post_ID'], "0000-00-00 00:00:00", 0));
```

### ⚫ XSS — `views/b2s/autopost.php:165` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/b2s/autopost.php
+++ b/views/b2s/autopost.php
@@ -165 +165 @@
+// FIX: esc_html( $_GET['show'] )   /* or esc_attr / wp_kses_post depending on context */
 <input type="hidden" id="b2sShowSection" value="<?php echo (isset($_GET['show']) ? esc_attr(sanitize_text_field(wp_unslash($_GET['show']))) : ''); ?>">
```

### ⚫ XSS — `views/b2s/html/header.php:523` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/b2s/html/header.php
+++ b/views/b2s/html/header.php
@@ -523 +523 @@
+            // FIX: esc_html( $getPages[sanitize_text_field(wp_unslash($_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
             echo wp_kses($getPages[sanitize_text_field(wp_unslash($_GET['page']))], array('span' => array('class' => array()), 'a' => array('href' => array(), 'target' => array(), 'class' => array()), 'button' => array('class' => array())));
```

### ⚫ XSS — `views/b2s/post.calendar.php:159` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/b2s/post.calendar.php
+++ b/views/b2s/post.calendar.php
@@ -159 +159 @@
+// FIX: esc_html( $_GET['b2s_id'] )   /* or esc_attr / wp_kses_post depending on context */
 <input type="hidden" id="b2s_rfd_b2s_id" value="<?php echo (isset($_GET['b2s_id'])) ? esc_attr(sanitize_text_field(wp_unslash($_GET['b2s_id']))) : ""; ?>">
```

### ⚫ XSS — `views/b2s/settings.php:255` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/b2s/settings.php
+++ b/views/b2s/settings.php
@@ -255 +255 @@
+// FIX: esc_html( $_GET['show'] )   /* or esc_attr / wp_kses_post depending on context */
 <input type="hidden" id="b2sShowSection" value="<?php echo (isset($_GET['show']) ? esc_attr(sanitize_text_field(wp_unslash($_GET['show']))) : ''); ?>">
```

### ⚫ SQLI — `views/b2s/ship.php:48` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/b2s/ship.php
+++ b/views/b2s/ship.php
@@ -48 +48 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $sqlResult )   /* never interpolate raw */
         $sqlResult = $wpdb->get_row($wpdb->prepare("SELECT data, last_save_date, id FROM `{$wpdb->prefix}b2s_posts_drafts` WHERE `blog_user_id` = %d AND `post_id` = %d AND `save_origin` = %d", (int) B2S_PLUGIN_BLOG_USER_ID, (int) $_GET['postId'], 0));
```

### ⚫ XSS — `views/b2s/ship.php:468` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/b2s/ship.php
+++ b/views/b2s/ship.php
@@ -468 +468 @@
+                                            // FIX: esc_html( $_GET['postId'] )   /* or esc_attr / wp_kses_post depending on context */
                                             <input type='hidden' id='post_id' name="post_id" value='<?php echo (int) esc_attr(sanitize_text_field(wp_unslash($_GET['postId']))); ?>'>
```

### ⚫ XSS — `views/b2s/ship.php:482` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/b2s/ship.php
+++ b/views/b2s/ship.php
@@ -482 +482 @@
+                                            // FIX: esc_html( $_GET['b2sPostType'] )   /* or esc_attr / wp_kses_post depending on context */
                                             <input type="hidden" name="b2s_post_type" value="<?php echo (isset($_GET['b2sPostType']) && sanitize_text_field(wp_unslash($_GET['b2sPostType'])) == 'ex') ? 'ex' : ''; ?>">
```

### ⚫ XSS — `views/b2s/ship.php:483` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/b2s/ship.php
+++ b/views/b2s/ship.php
@@ -483 +483 @@
+                                            // FIX: esc_html( $exPostFormat )   /* or esc_attr / wp_kses_post depending on context */
                                             <input type="hidden" name="b2s_ex_post_format" value="<?php echo esc_attr($exPostFormat); ?>">
```

### ⚫ XSS — `views/b2s/ship.php:681` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/b2s/ship.php
+++ b/views/b2s/ship.php
@@ -681 +681 @@
+                                                    // FIX: esc_html( $image )   /* or esc_attr / wp_kses_post depending on context */
                                                     echo wp_kses($image->getItemHtml($postData->ID, $postData->post_content, $postUrl, $userLang), array(
```

### ⚫ XSS — `views/b2s/ship.php:1096` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/b2s/ship.php
+++ b/views/b2s/ship.php
@@ -1096 +1096 @@
+                            // FIX: esc_html( $_GET['b2sPostType'] )   /* or esc_attr / wp_kses_post depending on context */
                             <input type="hidden" id="b2sPostType" value="<?php echo (isset($_GET['b2sPostType']) && sanitize_text_field(wp_unslash($_GET['b2sPostType'])) == 'ex') ? 'ex' : ''; ?>">
```

### ⚫ XSS — `views/b2s/ship.php:1097` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/b2s/ship.php
+++ b/views/b2s/ship.php
@@ -1097 +1097 @@
+                            // FIX: esc_html( $_GET['b2sPostType'] )   /* or esc_attr / wp_kses_post depending on context */
                             <input type="hidden" id="b2sDefault_url" name="default_url" value="<?php echo esc_attr((isset($_GET['b2sPostType']) && sanitize_text_field(wp_unslash($_GET['b2sPostType'])) == 'ex') ? (($exPostFormat == 0) ? $postData->guid : '') : (get_permalink($postData->ID) !== false ? get_permalink($postData->ID) : $postData->guid)); ?>">
```

### ⚫ XSS — `views/b2s/ship.php:1107` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/b2s/ship.php
+++ b/views/b2s/ship.php
@@ -1107 +1107 @@
+                            // FIX: esc_html( $_GET['network_auth_id'] )   /* or esc_attr / wp_kses_post depending on context */
                             <input type="hidden" id="b2sSelectedNetworkAuthId" value="<?php echo (isset($_GET['network_auth_id']) && (int) $_GET['network_auth_id'] > 0) ? (int) esc_attr(sanitize_text_field(wp_unslash($_GET['network_auth_id']))) : ''; ?>">
```

### ⚫ XSS — `views/b2s/ship.php:1108` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/b2s/ship.php
+++ b/views/b2s/ship.php
@@ -1108 +1108 @@
+                            // FIX: esc_html( $_GET['multi_network_auth_id'] )   /* or esc_attr / wp_kses_post depending on context */
                             <input type="hidden" id="b2sMultiSelectedNetworkAuthId" value="<?php echo (isset($_GET['multi_network_auth_id']) && !empty($_GET['multi_network_auth_id'])) ? esc_attr(sanitize_text_field(wp_unslash($_GET['multi_network_auth_id']))) : ''; ?>">
```

### ⚫ XSS — `views/b2s/ship.php:1117` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/b2s/ship.php
+++ b/views/b2s/ship.php
@@ -1117 +1117 @@
+                            // FIX: esc_html( $exPostFormat )   /* or esc_attr / wp_kses_post depending on context */
                             <input type="hidden" id="b2sExPostFormat" value="<?php echo esc_attr($exPostFormat); ?>">
```

### ⚫ XSS — `views/prg/login.php:31` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/prg/login.php
+++ b/views/prg/login.php
@@ -31 +31 @@
+                    // FIX: esc_html( $_GET['postId'] )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="hidden" name="postId" id="postId" value="<?php echo esc_attr( isset($_GET['postId']) ? (int) $_GET['postId'] : 0); ?>">
```

---

```
======================================
Round Summary

Target:          blog2social
Version:         9.0.2
Finding:         deserialize via unserialize
Status:          likely_true_positive
Candidates:      8  FalsePositives(x-verified): 62
Root Cause:      if (isset($_GET['page']) && !empty($_GET['page']) && in_array(sanitize_text_fiel
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
