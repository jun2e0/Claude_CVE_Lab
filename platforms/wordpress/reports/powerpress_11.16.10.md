# Vulnerability Scan Report — `powerpress` v11.16.10

- Generated: 2026-07-23 04:34:56Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e4588451c09dec54acdf79e7d833a458a886d461c09a0581f317e1aac7e9cb77`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 6 |
| 🟢 likely_true_positive_dataflow | 8 |
| 🔵 inconclusive_authgated | 12 |
| 🟣 authz_review | 2 |
| ⚪ needs_review | 28 |
| ⚫ likely_false_positive | 45 |

## Findings (candidates / confirmed)

### 🟠 HEADER_INJECTION — `powerpress-network.php:329` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [second-order stored->read]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/powerpress-network.php
+++ b/powerpress-network.php
@@ -329 +329 @@
+            // FIX: strip CR/LF and sanitize before header( $createUrl )
             header('location: ' . $createUrl . 'wp-admin/post.php?post=' . $postID . '&action=edit');
```

### 🟠 XSS — `powerpressadmin-defaults.php:22` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-defaults.php
+++ b/powerpressadmin-defaults.php
@@ -22 +22 @@
+		// FIX: esc_html( $Step )   /* or esc_attr / wp_kses_post depending on context */
 		<li class="pp-step-1<?php echo ($Step >= 0? ' pp-step-active':''); ?>"><h3 class="<?php echo ($Step >= 1? 'pp-step-h-completed':''); ?>"><?php echo __('Fill out the settings on this page', 'powerpress'); ?></h3></li>
```

### 🟠 XSS — `powerpressadmin-defaults.php:24` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-defaults.php
+++ b/powerpressadmin-defaults.php
@@ -24 +24 @@
+		// FIX: esc_html( $Step )   /* or esc_attr / wp_kses_post depending on context */
 		<li class="pp-step-1<?php echo ($Step >= 0? ' pp-step-active':''); ?>"><a href=""><h3 class="<?php echo ($Step >= 1? 'pp-step-h-completed':''); ?>"><?php echo __('Fill out the podcast settings', 'powerpress'); ?></a></h3></li>
```

### 🟠 XSS — `powerpressadmin-defaults.php:26` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-defaults.php
+++ b/powerpressadmin-defaults.php
@@ -26 +26 @@
+		// FIX: esc_html( $Step )   /* or esc_attr / wp_kses_post depending on context */
 		<li class="pp-step-2<?php echo ($Step >= 1? ' pp-step-active':''); ?>">
```

### 🟠 XSS — `powerpressadmin-defaults.php:27` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-defaults.php
+++ b/powerpressadmin-defaults.php
@@ -27 +27 @@
+			// FIX: esc_html( $Step )   /* or esc_attr / wp_kses_post depending on context */
 			<h3 class="<?php echo ($Step >= 2? 'pp-step-h-completed':''); ?>"><a href="<?php echo admin_url( 'post-new.php' ); ?>"><?php echo __('Create a blog post with an episode', 'powerpress'); ?></a></h3>
```

### 🟠 LFI — `powerpressadmin-rss-import.php:1978` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-rss-import.php
+++ b/powerpressadmin-rss-import.php
@@ -1978 +1978 @@
+		// FIX: use an allowlist; validate_file($this) and restrict to a known base dir
 		$this->m_content = file_get_contents($_FILES['podcast_feed_file']['tmp_name']);
```

### 🟢 XSS — `powerpress-metamarks.php:67` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/powerpress-metamarks.php
+++ b/powerpress-metamarks.php
@@ -67 +67 @@
+// FIX: esc_html( $html )   /* or esc_attr / wp_kses_post depending on context */
 echo $html;
```

### 🟢 XSS — `powerpressadmin-metabox.php:138` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $EnclosureLength/$EnclosureURL)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-metabox.php
+++ b/powerpressadmin-metabox.php
@@ -138 +138 @@
+// FIX: esc_html( $EnclosureURL )   /* or esc_attr / wp_kses_post depending on context */
 value="<?php echo !empty($EnclosureURL) ? '1' : '0'; ?>" />
```

### 🟢 SSRF — `powerpressadmin-mt.php:174` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-mt.php
+++ b/powerpressadmin-mt.php
@@ -174 +174 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_head( htmlspecialchars($url), array('httpversion' => 1.1) );
```

### 🟢 XSS — `powerpressadmin.php:4580` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/powerpressadmin.php
+++ b/powerpressadmin.php
@@ -4580 +4580 @@
+// FIX: esc_html( $MediaInfo['length'] )   /* or esc_attr / wp_kses_post depending on context */
 echo "{$MediaInfo['length']}\n";
```

### 🟢 XSS — `powerpressadmin.php:4585` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/powerpressadmin.php
+++ b/powerpressadmin.php
@@ -4585 +4585 @@
+// FIX: esc_html( $MediaInfo['duration'] )   /* or esc_attr / wp_kses_post depending on context */
 echo powerpress_readable_duration($MediaInfo['duration'], true) . "\n";
```

### 🟢 XSS — `powerpressadmin.php:4591` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/powerpressadmin.php
+++ b/powerpressadmin.php
@@ -4591 +4591 @@
+// FIX: esc_html( $MediaInfo['warnings'] )   /* or esc_attr / wp_kses_post depending on context */
 echo $MediaInfo['warnings'];
```

### 🟢 LFI — `powerpressadmin.php:6852` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $Settings)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/powerpressadmin.php
+++ b/powerpressadmin.php
@@ -6852 +6852 @@
+// FIX: use an allowlist; validate_file($Settings['subscribe_no_important_styling']) and restrict to a known base dir
 $Settings['subscribe_no_important_styling'] = 'include';
```

### 🟢 XSS — `views/episode-box.php:265` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/views/episode-box.php
+++ b/views/episode-box.php
@@ -265 +265 @@
+// FIX: esc_html( $EnclosureURL )   /* or esc_attr / wp_kses_post depending on context */
 if ($EnclosureURL) echo "<div class=\"ep-box-line\"></div>";
```

### 🔵 HEADER_INJECTION — `powerpress-network.php:445` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/powerpress-network.php
+++ b/powerpress-network.php
@@ -445 +445 @@
+							// FIX: strip CR/LF and sanitize before header( $auth )
 							header('location:' . $auth->getApiUrl() . 'oauth2/authorize?response_type=code&client_id=' . $result['temp_client_id'] . '&redirect_uri=' . $createUrl . 'wp-admin/admin.php?page=network-plugin&state='.$state );
```

### 🔵 XSS — `powerpressadmin-jquery.php:1251` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-jquery.php
+++ b/powerpressadmin-jquery.php
@@ -1251 +1251 @@
+                            // FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
                             echo "\t<option value=\"$value\"". ($Settings['blubrry_program_keyword']==$value?' selected':''). ">$desc</option>\n";
```

### 🔵 XSS — `powerpressadmin-jquery.php:1257` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-jquery.php
+++ b/powerpressadmin-jquery.php
@@ -1257 +1257 @@
+                    // FIX: esc_html( $Settings['network_mode'] )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="checkbox" id="blubrry_network_mode" value="1" name="Settings[network_mode]" <?php echo $Settings['network_mode'] == '1' ? 'checked' : ''; ?> />
```

### 🔵 XSS — `powerpressadmin-jquery.php:2250` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-jquery.php
+++ b/powerpressadmin-jquery.php
@@ -2250 +2250 @@
+            // FIX: esc_html( $results )   /* or esc_attr / wp_kses_post depending on context */
             echo $results;
```

### 🔵 XSS — `powerpressadmin-jquery.php:2279` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-jquery.php
+++ b/powerpressadmin-jquery.php
@@ -2279 +2279 @@
+            // FIX: esc_html( $results )   /* or esc_attr / wp_kses_post depending on context */
             echo $results;
```

### 🔵 XSS — `powerpressadmin-rss-import.php:234` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-rss-import.php
+++ b/powerpressadmin-rss-import.php
@@ -234 +234 @@
+                        // FIX: esc_html( $_GET['from'] )   /* or esc_attr / wp_kses_post depending on context */
                         <label><input type="checkbox" name="import_overwrite_program_info" value="1" <?php echo isset($_GET['from']) ? 'checked': '' ?> > <?php echo __('Import program information', 'powerpress'); ?></label>
```

### 🔵 XSS — `powerpressadmin-rss-import.php:237` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-rss-import.php
+++ b/powerpressadmin-rss-import.php
@@ -237 +237 @@
+                        // FIX: esc_html( $_GET['from'] )   /* or esc_attr / wp_kses_post depending on context */
                         <label><input type="checkbox" name="import_itunes_image" value="1" <?php echo isset($_GET['from']) ? 'checked': '' ?>> <?php echo __('Import Program artwork', 'powerpress'); ?></label>
```

### 🔵 XSS — `powerpressadmin-rss-import.php:282` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-rss-import.php
+++ b/powerpressadmin-rss-import.php
@@ -282 +282 @@
+                                        // FIX: esc_html( $feed_slug )   /* or esc_attr / wp_kses_post depending on context */
                                         echo "\t<option value=\"$feed_slug\">$feed_title ($feed_slug)</option>\n";
```

### 🔵 XSS — `powerpressadmin.php:3184` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin.php
+++ b/powerpressadmin.php
@@ -3184 +3184 @@
+                             	    // FIX: esc_html( $error )   /* or esc_attr / wp_kses_post depending on context */
                              	    $error = __('Error: invalid chapter image filetype ' . $ext . ' ' . $fileName . ' ' . print_r($existingIms, true), 'powerpress');
```

### 🔵 XSS — `powerpressadmin.php:4570` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin.php
+++ b/powerpressadmin.php
@@ -4570 +4570 @@
+            // FIX: esc_html( $media_url )   /* or esc_attr / wp_kses_post depending on context */
             echo '<br />'. sprintf('Test: %s', "<a href=\"" . esc_attr($media_url) . "\" target=\"_blank\">" . htmlspecialchars($media_url) . "</a>");
```

### 🔵 XSS — `shortcodes/views/forms.php:113` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/shortcodes/views/forms.php
+++ b/shortcodes/views/forms.php
@@ -113 +113 @@
+                        // FIX: esc_html( $error )   /* or esc_attr / wp_kses_post depending on context */
                         <?php if (!empty($error) && ($_POST['terms'] ?? '') === 'agree') echo 'checked'; ?> />
```

### 🔵 XSS — `views/onboarding/blubrry_signin.php:90` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/views/onboarding/blubrry_signin.php
+++ b/views/onboarding/blubrry_signin.php
@@ -90 +90 @@
+                        // FIX: esc_html( $auth )   /* or esc_attr / wp_kses_post depending on context */
                         powerpress_page_message_add_error(__('Error issuing client:', 'powerpress') . ' ' . $auth->GetLastError() . $auth->getDebugInfo() . print_r($resultClient, true));
```

### ⚪ XSS — `admin/base.php:26` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/base.php
+++ b/admin/base.php
@@ -26 +26 @@
+        // FIX: esc_html( $tab )   /* or esc_attr / wp_kses_post depending on context */
         <button class="<?php echo $tab == 'programs' ? 'tabActive' : 'tabInactive' ?>" id="programsTab" data-ppn-action="showPPNTab" data-tab="programs">Shows</button>
```

### ⚪ XSS — `admin/base.php:27` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/base.php
+++ b/admin/base.php
@@ -27 +27 @@
+        // FIX: esc_html( $tab )   /* or esc_attr / wp_kses_post depending on context */
         <button class="<?php echo $tab == 'groups' ? 'tabActive' : 'tabInactive' ?>" id="groupsTab" data-ppn-action="showPPNTab" data-tab="groups">Groups</button>
```

### ⚪ XSS — `admin/base.php:28` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/base.php
+++ b/admin/base.php
@@ -28 +28 @@
+        // FIX: esc_html( $tab )   /* or esc_attr / wp_kses_post depending on context */
         <button class="<?php echo $tab == 'requests' ? 'tabActive' : 'tabInactive' ?>" id="requestsTab" data-ppn-action="showPPNTab" data-tab="requests">Requests</button>
```

### ⚪ XSS — `admin/base.php:31` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/base.php
+++ b/admin/base.php
@@ -31 +31 @@
+    // FIX: esc_html( $tab )   /* or esc_attr / wp_kses_post depending on context */
     <div class="tabContent" style="<?php echo $tab == 'programs' ? 'display:block' : 'display:none' ?>" id="programs">
```

### ⚪ XSS — `admin/base.php:34` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/base.php
+++ b/admin/base.php
@@ -34 +34 @@
+    // FIX: esc_html( $tab )   /* or esc_attr / wp_kses_post depending on context */
     <div class="tabContent" style="<?php echo $tab == 'groups' ? 'display:block' : 'display:none' ?>" id="groups">
```

### ⚪ XSS — `admin/base.php:37` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/base.php
+++ b/admin/base.php
@@ -37 +37 @@
+    // FIX: esc_html( $tab )   /* or esc_attr / wp_kses_post depending on context */
     <div class="tabContent" style="<?php echo $tab == 'requests' ? 'display:block' : 'display:none' ?>" id="requests">
```

### ⚪ XSS — `powerpress-network.php:860` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/powerpress-network.php
+++ b/powerpress-network.php
@@ -860 +860 @@
+                // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
                 echo $this->getHTML('networks.php', $props, $networkInfo, $accountInfo);
```

### ⚪ XSS — `powerpress-network.php:866` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/powerpress-network.php
+++ b/powerpress-network.php
@@ -866 +866 @@
+                // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
                 echo $this->getHTML('base.php', $props, $networkInfo, $accountInfo, $shows_html, $groups_html, $requests_html);
```

### ⚪ XSS — `powerpress-network.php:869` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/powerpress-network.php
+++ b/powerpress-network.php
@@ -869 +869 @@
+                // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
                 echo $this->getHTML('programs.php', $props, $networkInfo, $accountInfo);
```

### ⚪ XSS — `powerpress-network.php:872` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/powerpress-network.php
+++ b/powerpress-network.php
@@ -872 +872 @@
+                // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
                 echo $this->getHTML('lists.php', $props, $networkInfo, $accountInfo);
```

### ⚪ XSS — `powerpress-network.php:875` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/powerpress-network.php
+++ b/powerpress-network.php
@@ -875 +875 @@
+                // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
                 echo $this->getHTML('applications.php', $props, $networkInfo, $accountInfo);
```

### ⚪ XSS — `powerpress-network.php:879` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/powerpress-network.php
+++ b/powerpress-network.php
@@ -879 +879 @@
+                // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
                 echo $this->getHTML('managelist.php', $props, $networkInfo, $accountInfo);
```

### ⚪ XSS — `powerpress-network.php:882` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/powerpress-network.php
+++ b/powerpress-network.php
@@ -882 +882 @@
+                // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
                 echo $this->getHTML('manageprogram.php', $props, $networkInfo, $accountInfo);
```

### ⚪ XSS — `powerpress-network.php:885` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/powerpress-network.php
+++ b/powerpress-network.php
@@ -885 +885 @@
+                // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
                 echo $this->getHTML('signin.php', $props, $networkInfo, $accountInfo);
```

### ⚪ XSS — `powerpressadmin-basic.php:942` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-basic.php
+++ b/powerpressadmin-basic.php
@@ -942 +942 @@
+            // FIX: esc_html( $feed_slug )   /* or esc_attr / wp_kses_post depending on context */
             initValueRecipientManager( '<?php echo $feed_slug; ?>');
```

### ⚪ XSS — `powerpressadmin-basic.php:1537` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-basic.php
+++ b/powerpressadmin-basic.php
@@ -1537 +1537 @@
+            // FIX: esc_html( $feed_slug )   /* or esc_attr / wp_kses_post depending on context */
             initLocationManager('<?php echo $feed_slug; ?>');
```

### ⚪ XSS — `powerpressadmin-basic.php:1538` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-basic.php
+++ b/powerpressadmin-basic.php
@@ -1538 +1538 @@
+            // FIX: esc_html( $feed_slug )   /* or esc_attr / wp_kses_post depending on context */
             initCreditsManager( '<?php echo $feed_slug; ?>');
```

### ⚪ XSS — `powerpressadmin-find-replace.php:233` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-find-replace.php
+++ b/powerpressadmin-find-replace.php
@@ -233 +233 @@
+                // FIX: esc_html( $FindReplace['step'] )   /* or esc_attr / wp_kses_post depending on context */
                 <h3><?php echo ($FindReplace['step'] == 2 ? __('Preview Changes', 'powerpress') : __('Change Results', 'powerpress')); ?></h3>
```

### ⚪ XSS — `powerpressadmin-find-replace.php:282` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-find-replace.php
+++ b/powerpressadmin-find-replace.php
@@ -282 +282 @@
+                // FIX: esc_html( $FindReplace['verify'] )   /* or esc_attr / wp_kses_post depending on context */
                 <input style="margin: 40px 10px 0 20px;" type="checkbox" name="FindReplace[verify]" value="1" <?php if(!empty($FindReplace['verify'])) echo 'checked'; ?> onchange="return VerifyCheck(this)"/>
```

### ⚪ XSS — `powerpressadmin-jquery.php:358` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-jquery.php
+++ b/powerpressadmin-jquery.php
@@ -358 +358 @@
+        // FIX: esc_html( $Settings['blubrry_program_keyword'] )   /* or esc_attr / wp_kses_post depending on context */
         : '<?php echo $Settings['blubrry_program_keyword']; ?>';     // default mode
```

### ⚪ XSS — `powerpressadmin-jquery.php:477` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-jquery.php
+++ b/powerpressadmin-jquery.php
@@ -477 +477 @@
+            // FIX: esc_html( $Settings['blubrry_program_keyword'] )   /* or esc_attr / wp_kses_post depending on context */
             ?? '<?php echo $Settings['blubrry_program_keyword']; ?>');     // default mode
```

### ⚪ XSS — `powerpressadmin-jquery.php:580` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-jquery.php
+++ b/powerpressadmin-jquery.php
@@ -580 +580 @@
+                        // FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
                         echo "\t<option value=\"$value\"" . ($blubrryProgramKeyword == $value ? ' selected' : '') . ">$desc</option>\n";
```

### ⚪ XSS — `powerpressadmin-jquery.php:583` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-jquery.php
+++ b/powerpressadmin-jquery.php
@@ -583 +583 @@
+                // FIX: esc_html( $blubrryProgramKeyword )   /* or esc_attr / wp_kses_post depending on context */
                 <span <?php echo $blubrryProgramKeyword == '!selectPodcast' ? 'style="visibility: hidden;"' : null ?>>
```

### ⚪ XSS — `powerpressadmin-jquery.php:642` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-jquery.php
+++ b/powerpressadmin-jquery.php
@@ -642 +642 @@
+                        // FIX: esc_html( $alt_enclosure_query_string )   /* or esc_attr / wp_kses_post depending on context */
                         href="<?php echo admin_url() . wp_nonce_url("admin.php?action=powerpress-jquery-upload$alt_enclosure_query_string", 'powerpress-jquery-upload'); ?>&blubrryProgramKeyword=<?php echo $blubrryProgramKeyword ?>&podcast-feed=<?php echo $FeedSlug; ?>&keepThis=true&TB_iframe=true&height=460&width=530&modal=false"
```

### ⚪ XSS — `powerpressadmin-jquery.php:651` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-jquery.php
+++ b/powerpressadmin-jquery.php
@@ -651 +651 @@
+                        // FIX: esc_html( $results['error'] )   /* or esc_attr / wp_kses_post depending on context */
                         echo '<p class="error">' . $results['error'] . '</p>';
```

### ⚪ XSS — `powerpressadmin-jquery.php:732` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-jquery.php
+++ b/powerpressadmin-jquery.php
@@ -732 +732 @@
+                            // FIX: esc_html( $alt_enclosure_query_string )   /* or esc_attr / wp_kses_post depending on context */
                             href="<?php echo admin_url() . wp_nonce_url("admin.php?action=powerpress-jquery-upload$alt_enclosure_query_string", 'powerpress-jquery-upload'); ?>&blubrryProgramKeyword=<?php echo $blubrryProgramKeyword ?>&podcast-feed=<?php echo $FeedSlug; ?>&keepThis=true&TB_iframe=true&height=350&width=530&modal=false"
```

### ⚪ FILE_UPLOAD — `views/onboarding/show_basics.php:64` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/onboarding/show_basics.php
+++ b/views/onboarding/show_basics.php
@@ -64 +64 @@
+            // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
             $upload_result = wp_handle_upload($_FILES['itunes_image_file'], array('test_form' => false));
```

### ⚪ XSS — `views/onboarding/start.php:57` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/onboarding/start.php
+++ b/views/onboarding/start.php
@@ -57 +57 @@
+                                        // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
                                         <a href="<?php echo $_GET['page'] == 'powerpressadmin_basic' ? admin_url("admin.php?import=powerpress-rss-podcast&from=onboarding") : admin_url("admin.php?import=powerpress-rss-podcast&from=gs"); ?>">
```

### 🟣 BROKEN_ACCESS_CONTROL — `powerpressadmin-notifications.php:50` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:powerpress_notice_dismiss`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wp_ajax_powerpress_notice_dismiss() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `powerpressadmin.php:4864` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:powerpress_create_subscribe_page`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax powerpress_create_subscribe_page() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ FILE_UPLOAD — `powerpressadmin.php:332` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin.php
+++ b/powerpressadmin.php
@@ -332 +332 @@
+                                    // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
                                     $upload_result = wp_handle_upload($_FILES['itunes_image_file'], array('action' => $_POST['action'], 'test_form' => false));
```

### ⚫ FILE_UPLOAD — `powerpressadmin.php:381` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin.php
+++ b/powerpressadmin.php
@@ -381 +381 @@
+                        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
                         $upload_result = wp_handle_upload($_FILES['coverart_image_file'], array('action' => $_POST['action'], 'test_form' => false));
```

### ⚫ FILE_UPLOAD — `powerpressadmin.php:409` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin.php
+++ b/powerpressadmin.php
@@ -409 +409 @@
+                        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
                         $upload_result = wp_handle_upload($_FILES['poster_image_file'], array('action' => $_POST['action'], 'test_form' => false));
```

### ⚫ FILE_UPLOAD — `powerpressadmin.php:438` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin.php
+++ b/powerpressadmin.php
@@ -438 +438 @@
+                        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
                         $upload_result = wp_handle_upload($_FILES['audio_custom_play_button_file'], array('action' => $_POST['action'], 'test_form' => false));
```

### ⚫ FILE_UPLOAD — `powerpressadmin.php:467` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin.php
+++ b/powerpressadmin.php
@@ -467 +467 @@
+                        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
                         $upload_result = wp_handle_upload($_FILES['video_custom_play_button_file'], array('action' => $_POST['action'], 'test_form' => false));
```

### ⚫ OPEN_REDIRECT — `powerpressadmin.php:1321` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin.php
+++ b/powerpressadmin.php
@@ -1321 +1321 @@
+                // FIX: wp_safe_redirect( wp_validate_redirect( $pp_nonce, home_url() ) )
                 header("Location: " . add_query_arg( '_wpnonce', $pp_nonce, admin_url("admin.php?page=powerpressadmin_onboarding.php&step=blubrrySignin&from=powerpressadmin_basic{$tab_string}{$sidenav_tab_string}")));
```

### ⚫ HEADER_INJECTION — `powerpressadmin.php:1321` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin.php
+++ b/powerpressadmin.php
@@ -1321 +1321 @@
+                // FIX: strip CR/LF and sanitize before header( $pp_nonce )
                 header("Location: " . add_query_arg( '_wpnonce', $pp_nonce, admin_url("admin.php?page=powerpressadmin_onboarding.php&step=blubrrySignin&from=powerpressadmin_basic{$tab_string}{$sidenav_tab_string}")));
```

### ⚫ XSS — `powerpressadmin-basic.php:137` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-basic.php
+++ b/powerpressadmin-basic.php
@@ -137 +137 @@
+// FIX: esc_html( $_POST['tab'] )   /* or esc_attr / wp_kses_post depending on context */
 <input type="hidden" id="save_tab_pos" name="tab" value="<?php echo (empty($_POST['tab']) ? "settings-welcome" : esc_attr($_POST['tab'])); ?>" />
```

### ⚫ XSS — `powerpressadmin-basic.php:138` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-basic.php
+++ b/powerpressadmin-basic.php
@@ -138 +138 @@
+// FIX: esc_html( $_POST['sidenav-tab'] )   /* or esc_attr / wp_kses_post depending on context */
 <input type="hidden" id="save_sidenav_pos" name="sidenav-tab" value="<?php echo (empty($_POST['sidenav-tab']) ? "" : esc_attr($_POST['sidenav-tab'])); ?>" />
```

### ⚫ XSS — `powerpressadmin-defaults.php:30` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-defaults.php
+++ b/powerpressadmin-defaults.php
@@ -30 +30 @@
+		// FIX: esc_html( $Step )   /* or esc_attr / wp_kses_post depending on context */
 		<li class="pp-step-3<?php echo ($Step >= 2? ' pp-step-active':''); ?>"><h3 class="<?php echo ($Step >= 3? 'pp-step-h-completed':''); ?>"><a href="https://blubrry.com/manual/podcast-promotion/submit-podcast-to-itunes/?podcast-feed=<?php echo urlencode(get_feed_link('podcast')); ?>" target="_blank"><?php echo __('Submit your podcast to iTunes and other podcast directories', 'powerpress'); ?></a></h3></li>
```

### ⚫ XSS — `powerpressadmin-find-replace.php:199` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-find-replace.php
+++ b/powerpressadmin-find-replace.php
@@ -199 +199 @@
+    // FIX: esc_html( $FindReplace['step'] )   /* or esc_attr / wp_kses_post depending on context */
     <input type="hidden" name="FindReplace[step]" value="<?php echo esc_attr($FindReplace['step']); ?>" id="replace_step" />
```

### ⚫ XSS — `powerpressadmin-find-replace.php:219` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-find-replace.php
+++ b/powerpressadmin-find-replace.php
@@ -219 +219 @@
+            // FIX: esc_html( $FindReplace['find_string'] )   /* or esc_attr / wp_kses_post depending on context */
             <input class="find-and-replace-input" type="text" id="find_string" name="FindReplace[find_string]" value="<?php echo esc_attr($FindReplace['find_string']); ?>" maxlength="255" placeholder="MyOldSite.com/">
```

### ⚫ XSS — `powerpressadmin-find-replace.php:223` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-find-replace.php
+++ b/powerpressadmin-find-replace.php
@@ -223 +223 @@
+            // FIX: esc_html( $FindReplace['replace_string'] )   /* or esc_attr / wp_kses_post depending on context */
             <input class="find-and-replace-input" type="text" id="replace_string" name="FindReplace[replace_string]" value="<?php echo esc_attr($FindReplace['replace_string']); ?>" maxlength="255" placeholder="MyPowerPressSite.com/">
```

### ⚫ XSS — `powerpressadmin-find-replace.php:237` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-find-replace.php
+++ b/powerpressadmin-find-replace.php
@@ -237 +237 @@
+                // FIX: esc_html( $FindReplaceResults )   /* or esc_attr / wp_kses_post depending on context */
                 <p class="pp-tools-text"><?php echo sprintf( __('Found %d results with "%s"', 'powerpress'), count($FindReplaceResults), "<span class=\"find_string strong\">". esc_attr($FindReplace['find_string']). "</span>"); ?></p>
```

### ⚫ XSS — `powerpressadmin-jquery.php:592` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-jquery.php
+++ b/powerpressadmin-jquery.php
@@ -592 +592 @@
+			// FIX: esc_html( $blubrryProgramKeyword )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="Settings[blubrry_program_keyword]" id="blubrry_program_keyword" value="<?php echo htmlspecialchars($blubrryProgramKeyword); ?>" />
```

### ⚫ XSS — `powerpressadmin-jquery.php:596` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-jquery.php
+++ b/powerpressadmin-jquery.php
@@ -596 +596 @@
+			// FIX: esc_html( $blubrryProgramKeyword )   /* or esc_attr / wp_kses_post depending on context */
 			<h2><?php echo __('Select Media', 'powerpress') ?> <?php echo ( $blubrryProgramKeyword != '!selectPodcast' &&  $blubrryProgramKeyword != '!nodefault') ? '- '. htmlspecialchars($Programs[$blubrryProgramKeyword]) : null ?></h2>
```

### ⚫ XSS — `powerpressadmin-jquery.php:700` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-jquery.php
+++ b/powerpressadmin-jquery.php
@@ -700 +700 @@
+                                            // FIX: esc_html( $FeedSlug )   /* or esc_attr / wp_kses_post depending on context */
                                             <a href="<?php echo admin_url() . wp_nonce_url("admin.php?action=powerpress-jquery-media-delete", 'powerpress-jquery-media-delete'); ?>&amp;podcast-feed=<?php echo $FeedSlug; ?>&amp;blubrryProgramKeyword=<?php echo urlencode($blubrryProgramKeyword); ?>&amp;delete=<?php echo !empty($data['name']) ? urlencode($data['name']) : ''; ?>"
```

### ⚫ XSS — `powerpressadmin-jquery.php:1998` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-jquery.php
+++ b/powerpressadmin-jquery.php
@@ -1998 +1998 @@
+            // FIX: esc_html( $shape )   /* or esc_attr / wp_kses_post depending on context */
             echo '<a href="#" style="width:250px;" class="pp-sub-btn' . $shape . ' pp-sub-itunes" title="'. esc_attr( __('Subscribe on Apple Podcasts', 'powerpress') ) .'" style="width: 90% !important;"><span class="pp-sub-ic"></span> '. esc_attr( __('Apple Podcasts', 'powerpress') ) .'</a></div>';
```

### ⚫ XSS — `powerpressadmin-mt.php:789` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-mt.php
+++ b/powerpressadmin-mt.php
@@ -789 +789 @@
+// FIX: esc_html( $_GET['include_only_ext'] )   /* or esc_attr / wp_kses_post depending on context */
 <p><label><?php echo __('Include Only', 'powerpress'); ?></label><input type="text" name="include_only_ext" value="<?php if( !empty($_GET['include_only_ext']) ) echo htmlspecialchars($_GET['include_only_ext']); ?>" style="width: 240px;" />
```

### ⚫ XSS — `powerpressadmin-podpress.php:825` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-podpress.php
+++ b/powerpressadmin-podpress.php
@@ -825 +825 @@
+// FIX: esc_html( $_GET['include_only_ext'] )   /* or esc_attr / wp_kses_post depending on context */
 <p><label><?php echo __('Include Only', 'powerpress'); ?></label><input type="text" name="include_only_ext" value="<?php if( !empty($_GET['include_only_ext']) ) echo htmlspecialchars($_GET['include_only_ext']); ?>" style="width: 240px;" /> <?php echo __('(leave blank for all media)', 'powerpress'); ?><br />
```

### ⚫ XSS — `powerpressadmin-rss-import.php:102` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-rss-import.php
+++ b/powerpressadmin-rss-import.php
@@ -102 +102 @@
+// FIX: esc_html( $_REQUEST['import'] )   /* or esc_attr / wp_kses_post depending on context */
 <input type="hidden" name="import" value="<?php echo( !empty($_REQUEST['import']) ? htmlspecialchars($_REQUEST['import']) : ''); ?>" />
```

### ⚫ XSS — `powerpressadmin-rss-import.php:1229` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-rss-import.php
+++ b/powerpressadmin-rss-import.php
@@ -1229 +1229 @@
+			// FIX: esc_html( $_POST['podcast_feed_url'] )   /* or esc_attr / wp_kses_post depending on context */
 			?><?php _e(' from URL: ', 'powerpress'); echo esc_html($_POST['podcast_feed_url']) ?></h5><hr /><?php
```

### ⚫ XSS — `powerpressadmin-rss-import.php:1964` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-rss-import.php
+++ b/powerpressadmin-rss-import.php
@@ -1964 +1964 @@
+			// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<p>'.	htmlspecialchars($response->get_error_message()) .'<p>';
```

### ⚫ XSS — `powerpressadmin.php:3681` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin.php
+++ b/powerpressadmin.php
@@ -3681 +3681 @@
+        // FIX: esc_html( $_POST['tab'] )   /* or esc_attr / wp_kses_post depending on context */
         document.getElementById("<?php echo sanitize_key($_POST['tab']); ?>").click();
```

### ⚫ XSS — `powerpressadmin.php:3683` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin.php
+++ b/powerpressadmin.php
@@ -3683 +3683 @@
+        // FIX: esc_html( $_GET['tab'] )   /* or esc_attr / wp_kses_post depending on context */
         document.getElementById("<?php echo sanitize_key($_GET['tab']); ?>").click();
```

### ⚫ XSS — `powerpressadmin.php:3686` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin.php
+++ b/powerpressadmin.php
@@ -3686 +3686 @@
+        // FIX: esc_html( $_POST['sidenav-tab'] )   /* or esc_attr / wp_kses_post depending on context */
         document.getElementById("<?php echo sanitize_key($_POST['sidenav-tab']); ?>").click();
```

### ⚫ XSS — `powerpressadmin.php:3688` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin.php
+++ b/powerpressadmin.php
@@ -3688 +3688 @@
+        // FIX: esc_html( $_GET['sidenav-tab'] )   /* or esc_attr / wp_kses_post depending on context */
         document.getElementById("<?php echo sanitize_key($_GET['sidenav-tab']); ?>").click();
```

### ⚫ XSS — `powerpressadmin.php:7203` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin.php
+++ b/powerpressadmin.php
@@ -7203 +7203 @@
+		// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 		echo htmlspecialchars($value);
```

### ⚫ XSS — `shortcodes/views/forms.php:79` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/shortcodes/views/forms.php
+++ b/shortcodes/views/forms.php
@@ -79 +79 @@
+                           // FIX: esc_html( $error )   /* or esc_attr / wp_kses_post depending on context */
                            value="<?php echo !empty($error) ? esc_attr($_POST['feedUrl'] ?? '') : ''; ?>"  required autofocus>
```

### ⚫ XSS — `shortcodes/views/forms.php:84` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/shortcodes/views/forms.php
+++ b/shortcodes/views/forms.php
@@ -84 +84 @@
+                           // FIX: esc_html( $error )   /* or esc_attr / wp_kses_post depending on context */
                            value="<?php echo !empty($error) ? esc_attr($_POST['showName'] ?? '') : ''; ?>" required>
```

### ⚫ XSS — `shortcodes/views/forms.php:89` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/shortcodes/views/forms.php
+++ b/shortcodes/views/forms.php
@@ -89 +89 @@
+                           // FIX: esc_html( $error )   /* or esc_attr / wp_kses_post depending on context */
                            value="<?php echo !empty($error) ? esc_attr($_POST['podcasterName'] ?? '') : ''; ?>" required>
```

### ⚫ XSS — `shortcodes/views/forms.php:94` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/shortcodes/views/forms.php
+++ b/shortcodes/views/forms.php
@@ -94 +94 @@
+                           // FIX: esc_html( $error )   /* or esc_attr / wp_kses_post depending on context */
                            value="<?php echo !empty($error) ? esc_attr($_POST['websiteUrl'] ?? '') : ''; ?>" maxlength="255">
```

### ⚫ XSS — `shortcodes/views/forms.php:99` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/shortcodes/views/forms.php
+++ b/shortcodes/views/forms.php
@@ -99 +99 @@
+                           // FIX: esc_html( $error )   /* or esc_attr / wp_kses_post depending on context */
                            value="<?php echo !empty($error) ? esc_attr($_POST['listingUrl'] ?? '') : ''; ?>" maxlength="255">
```

### ⚫ XSS — `shortcodes/views/forms.php:104` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/shortcodes/views/forms.php
+++ b/shortcodes/views/forms.php
@@ -104 +104 @@
+                              // FIX: esc_html( $error )   /* or esc_attr / wp_kses_post depending on context */
                               value="<?php echo !empty($error) ? esc_textarea($_POST['applicationNote'] ?? '') : ''; ?>" placeholder="Share a bit about your show and what excites you about joining this network. (optional)"></textarea>
```

### ⚫ XSS — `shortcodes/views/program.php:56` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/shortcodes/views/program.php
+++ b/shortcodes/views/program.php
@@ -56 +56 @@
+                // FIX: esc_html( $_SERVER['HTTP_HOST'] )   /* or esc_attr / wp_kses_post depending on context */
                 <a id="share" href="<?php echo htmlspecialchars($_SERVER['HTTP_HOST'] . $_SERVER['REQUEST_URI'] . $_SERVER['QUERY_STRING']); ?>" class="text-decoration-none" data-toggle="lightbox" data-title="Share" data-gallery="remove-load" data-width="1200">
```

### ⚫ XSS — `shortcodes/views/program.php:222` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/shortcodes/views/program.php
+++ b/shortcodes/views/program.php
@@ -222 +222 @@
+        // FIX: esc_html( $_SERVER['HTTP_HOST'] )   /* or esc_attr / wp_kses_post depending on context */
         html: SetShareOptions(<?php echo "'" . htmlspecialchars($_SERVER['HTTP_HOST'] . $_SERVER['REQUEST_URI'] . $_SERVER['QUERY_STRING']) . htmlspecialchars($props[0]->program_title) . "'"; ?>,<?php echo "'" . htmlspecialchars($props[0]->program_title) . "'";?>),
```

### ⚫ XSS — `shortcodes/views/results.php:35` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/shortcodes/views/results.php
+++ b/shortcodes/views/results.php
@@ -35 +35 @@
+                // FIX: esc_html( $pathParts[1] )   /* or esc_attr / wp_kses_post depending on context */
                 href="/<?php echo $pathParts[1] ?>/page/<?php echo $props['paged'] - 1; ?>/<?php if (!empty($_SERVER['QUERY_STRING'])) echo "?" . htmlspecialchars($_SERVER['QUERY_STRING']); ?>"
```

### ⚫ XSS — `shortcodes/views/results.php:41` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/shortcodes/views/results.php
+++ b/shortcodes/views/results.php
@@ -41 +41 @@
+                // FIX: esc_html( $pathParts[1] )   /* or esc_attr / wp_kses_post depending on context */
                 href="/<?php echo $pathParts[1] ?>/page/<?php echo $props['paged'] + 1; ?>/<?php if (!empty($_SERVER['QUERY_STRING'])) echo "?" . htmlspecialchars($_SERVER['QUERY_STRING']); ?>"
```

### ⚫ XSS — `views/onboarding/blubrry_signin.php:44` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/onboarding/blubrry_signin.php
+++ b/views/onboarding/blubrry_signin.php
@@ -44 +44 @@
+                // FIX: esc_html( $auth )   /* or esc_attr / wp_kses_post depending on context */
                 echo '<script>window.location.href = "' . $auth->getApiUrl() . 'oauth2/' . $path . '?response_type=code&client_id=' . $result['temp_client_id'] . '&client_secret=' . $result['temp_client_secret'] . '&state=' . $state . '&redirect_uri=' . urlencode($redirect_uri) . $actType . '";</script>';
```

### ⚫ XSS — `views/onboarding/blubrry_signin.php:52` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/onboarding/blubrry_signin.php
+++ b/views/onboarding/blubrry_signin.php
@@ -52 +52 @@
+                    // FIX: esc_html( $_GET['from'] )   /* or esc_attr / wp_kses_post depending on context */
                     echo '<script>window.location.href = "' . admin_url("admin.php?page=" . htmlspecialchars($_GET['from']) . "{$tab_string}{$sidenav_tab_string}") . '";</script>';
```

### ⚫ XSS — `views/onboarding/blubrry_signin.php:65` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/onboarding/blubrry_signin.php
+++ b/views/onboarding/blubrry_signin.php
@@ -65 +65 @@
+                    // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
                     echo '<script>window.location.href = "' . admin_url("admin.php?page=" . htmlspecialchars($_GET['page']) . "&step=nohost") . '";</script>';
```

### ⚫ XSS — `views/onboarding/blubrry_signin.php:176` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/onboarding/blubrry_signin.php
+++ b/views/onboarding/blubrry_signin.php
@@ -176 +176 @@
+                                    // FIX: esc_html( $_REQUEST['_wpnonce'] )   /* or esc_attr / wp_kses_post depending on context */
                                     <form action="<?php echo esc_attr(add_query_arg('_wpnonce', $_REQUEST['_wpnonce'], admin_url("admin.php?page={$_GET['page']}&step=blubrrySignin{$from_string}"))); ?>"
```

### ⚫ XSS — `views/onboarding/blubrry_signin.php:342` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/onboarding/blubrry_signin.php
+++ b/views/onboarding/blubrry_signin.php
@@ -342 +342 @@
+                    // FIX: esc_html( $_GET['from'] )   /* or esc_attr / wp_kses_post depending on context */
                     echo '<script>window.location.href = "' . admin_url("admin.php?page=" . htmlspecialchars($_GET['from']) . "{$tab_string}{$sidenav_tab_string}") . '";</script>';
```

### ⚫ XSS — `views/onboarding/show_basics.php:87` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/onboarding/show_basics.php
+++ b/views/onboarding/show_basics.php
@@ -87 +87 @@
+        // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
         echo '<script>window.location.href = "' . admin_url("admin.php?page=" . htmlspecialchars($_GET['page']) . "&step=nohost") . '";</script>';
```

### ⚫ XSS — `views/onboarding/start.php:37` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/onboarding/start.php
+++ b/views/onboarding/start.php
@@ -37 +37 @@
+                                        // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
                                         <a href="<?php echo admin_url("admin.php?page=" . htmlspecialchars($_GET['page']) . "&step=showBasics"); ?>">
```

---

```
======================================
Round Summary

Target:          powerpress
Version:         11.16.10
Finding:         header_injection via header
Status:          likely_true_positive
Candidates:      56  FalsePositives(x-verified): 45
Root Cause:      header('location: ' . $createUrl . 'wp-admin/post.php?post=' . $postID . '&actio
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
