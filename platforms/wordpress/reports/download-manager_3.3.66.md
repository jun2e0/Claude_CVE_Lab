# Vulnerability Scan Report — `download-manager` v3.3.66

- Generated: 2026-07-24 13:30:19Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a9973c3b6649fdd91cc7d6b1a6cbeb75cb3d0c6f69df618ffd45f845a7c269c3`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 5 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 9 |
| 🟣 authz_review | 10 |
| ⚪ needs_review | 4 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟠 LFI — `src/Admin/Menu/Packages.php:213` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches fopen with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/src/Admin/Menu/Packages.php
+++ b/src/Admin/Menu/Packages.php
@@ -213 +213 @@
+			// FIX: use an allowlist; validate_file($in) and restrict to a known base dir
 			$in = @fopen( $_FILES['package_file']['tmp_name'], "rb" );
```

### 🟠 PATH_TRAVERSAL — `src/Admin/Menu/Packages.php:226` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches unlink with no sanitizer/guard on the path. Dataflow: PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/src/Admin/Menu/Packages.php
+++ b/src/Admin/Menu/Packages.php
@@ -226 +226 @@
+			// FIX: sanitize_file_name( basename( $_FILES['package_file'] ) ) + base-dir containment check
 			@unlink( $_FILES['package_file']['tmp_name'] );
```

### 🟠 XSS — `src/User/Login.php:237` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches die/exit with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/src/User/Login.php
+++ b/src/User/Login.php
@@ -237 +237 @@
+            // FIX: esc_html( $user_data )   /* or esc_attr / wp_kses_post depending on context */
             if (!is_object($user_data) || !isset($user_data->user_login)) die('error');
```

### 🟠 XSS — `src/__/Apply.php:495` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches die/exit with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/src/__/Apply.php
+++ b/src/__/Apply.php
@@ -495 +495 @@
+        // FIX: esc_html( $_REQUEST['id'] )   /* or esc_attr / wp_kses_post depending on context */
         if (!isset($_REQUEST['id'])) die('ID Missing!');
```

### 🟠 HEADER_INJECTION — `src/__/Session.php:105` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/src/__/Session.php
+++ b/src/__/Session.php
@@ -105 +105 @@
+        // FIX: strip CR/LF and sanitize before header( $deviceID )
         @\setcookie('__wpdm_client', $deviceID, 0, "/", $domain, $secure, true);
```

### 🟢 LFI — `src/__/FileSystem.php:997` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $file)]: taint reaches file

**Suggested fix (diff):**

```diff
--- a/src/__/FileSystem.php
+++ b/src/__/FileSystem.php
@@ -997 +997 @@
+// FIX: use an allowlist; validate_file($mimeType) and restrict to a known base dir
 $mimeType = $finfo->file( $file );
```

### 🔵 XSS — `src/Admin/Menu/Settings.php:36` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches die/exit, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Menu/Settings.php
+++ b/src/Admin/Menu/Settings.php
@@ -36 +36 @@
+            // FIX: esc_html( $_POST['__wpdms_nonce'] )   /* or esc_attr / wp_kses_post depending on context */
             if(!wp_verify_nonce($_POST['__wpdms_nonce'], WPDMSET_NONCE_KEY)) die(__('Security token is expired! Refresh the page and try again.', 'download-manager'));
```

### 🔵 XSS — `src/Admin/Menu/Settings.php:127` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches die/exit, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Menu/Settings.php
+++ b/src/Admin/Menu/Settings.php
@@ -127 +127 @@
+            // FIX: esc_html( $_POST['__wpdms_nonce'] )   /* or esc_attr / wp_kses_post depending on context */
             if(!wp_verify_nonce($_POST['__wpdms_nonce'], WPDMSET_NONCE_KEY)) die(__('Security token is expired! Refresh the page and try again.', 'download-manager'));
```

### 🔵 XSS — `src/Admin/Menu/Settings.php:170` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches die/exit, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Menu/Settings.php
+++ b/src/Admin/Menu/Settings.php
@@ -170 +170 @@
+            // FIX: esc_html( $_POST['__wpdms_nonce'] )   /* or esc_attr / wp_kses_post depending on context */
             if(!wp_verify_nonce($_POST['__wpdms_nonce'], WPDMSET_NONCE_KEY)) die(__('Security token is expired! Refresh the page and try again.', 'download-manager'));
```

### 🔵 XSS — `src/Admin/Menu/Settings.php:190` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches die/exit, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Menu/Settings.php
+++ b/src/Admin/Menu/Settings.php
@@ -190 +190 @@
+            // FIX: esc_html( $_POST['__wpdms_nonce'] )   /* or esc_attr / wp_kses_post depending on context */
             if(!wp_verify_nonce($_POST['__wpdms_nonce'], WPDMSET_NONCE_KEY)) die(__('Security token is expired! Refresh the page and try again.', 'download-manager'));
```

### 🔵 XSS — `src/Admin/Menu/Settings.php:249` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches die/exit, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Menu/Settings.php
+++ b/src/Admin/Menu/Settings.php
@@ -249 +249 @@
+            // FIX: esc_html( $_POST['__wpdms_nonce'] )   /* or esc_attr / wp_kses_post depending on context */
             if(!wp_verify_nonce($_POST['__wpdms_nonce'], WPDMSET_NONCE_KEY)) die(__('Security token is expired! Refresh the page and try again.', 'download-manager'));
```

### 🔵 XSS — `src/Admin/Menu/Settings.php:264` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches die/exit, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Menu/Settings.php
+++ b/src/Admin/Menu/Settings.php
@@ -264 +264 @@
+            // FIX: esc_html( $_POST['__wpdms_nonce'] )   /* or esc_attr / wp_kses_post depending on context */
             if(!wp_verify_nonce($_POST['__wpdms_nonce'], WPDMSET_NONCE_KEY)) die(__('Security token is expired! Refresh the page and try again.', 'download-manager'));
```

### 🔵 XSS — `src/Admin/Menu/Settings.php:279` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches die/exit, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Menu/Settings.php
+++ b/src/Admin/Menu/Settings.php
@@ -279 +279 @@
+            // FIX: esc_html( $_POST['__wpdms_nonce'] )   /* or esc_attr / wp_kses_post depending on context */
             if(!wp_verify_nonce($_POST['__wpdms_nonce'], WPDMSET_NONCE_KEY)) die(__('Security token is expired! Refresh the page and try again.', 'download-manager'));
```

### 🔵 PATH_TRAVERSAL — `src/AssetManager/AssetManager.php:526` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches file_put_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/AssetManager/AssetManager.php
+++ b/src/AssetManager/AssetManager.php
@@ -526 +526 @@
+            // FIX: sanitize_file_name( basename( $path ) ) + base-dir containment check
             file_put_contents($path, $content);
```

### 🔵 HEADER_INJECTION — `src/User/EditProfile.php:109` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches header, but the code path is guarded (auth, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/User/EditProfile.php
+++ b/src/User/EditProfile.php
@@ -109 +109 @@
+            // FIX: strip CR/LF and sanitize before header( $_SERVER['HTTP_REFERER'] )
             header("location: " . $_SERVER['HTTP_REFERER']);
```

### ⚪ DESERIALIZE — `src/Admin/views/templates/list-templates.php:46` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Admin/views/templates/list-templates.php
+++ b/src/Admin/views/templates/list-templates.php
@@ -46 +46 @@
+        // FIX: json_decode($tplstatus) OR unserialize($tplstatus, ['allowed_classes' => false])
         $tplstatus = maybe_unserialize(get_option("_fm_{$ttype}_template_status"));
```

### ⚪ XSS — `src/Admin/views/templates/list-templates.php:68` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Admin/views/templates/list-templates.php
+++ b/src/Admin/views/templates/list-templates.php
@@ -68 +68 @@
+            // FIX: esc_html( $ttype )   /* or esc_attr / wp_kses_post depending on context */
             <tr valign="top" class="author-self status-inherit" id="template-<?php echo $ttype; ?>-<?php echo $ctpl; ?>">
```

### ⚪ XSS — `src/Admin/views/templates/list-templates.php:84` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Admin/views/templates/list-templates.php
+++ b/src/Admin/views/templates/list-templates.php
@@ -84 +84 @@
+                    // FIX: esc_html( $ttype )   /* or esc_attr / wp_kses_post depending on context */
                     <a href="#" data-href="admin-ajax.php?action=template_preview&_type=<?php echo $ttype; ?>&template=<?php echo $ctpl; ?>&_tplnonce=<?php echo  wp_create_nonce(WPDM_PUB_NONCE) ?>" rel="<?php echo $ctpl; ?>" class="template_preview btn btn-sm btn-success"><i class="fa fa-desktop"></i> Preview</a>
```

### ⚪ XSS — `src/Package/views/lock-options-iframe.php:840` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Package/views/lock-options-iframe.php
+++ b/src/Package/views/lock-options-iframe.php
@@ -840 +840 @@
+                // FIX: esc_html( $extras )   /* or esc_attr / wp_kses_post depending on context */
                 echo WPDM()->package->downloadLink(wpdm_query_var('__wpdmlo', 'int'), 1, $extras);
```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Admin/AdminController.php:40` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpdm_remove_admin_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax removeNotices() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Admin/AdminController.php:41` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:hide_wpdmpro_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax hideProNotice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/MediaLibrary/MediaAccessControl.php:22` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpdm_media_pass`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler makeMediaPass() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Package/PackageController.php:83` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpdm_view_count`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax addViewCount() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/User/UserController.php:48` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpdmdz_update_user_status`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax updateUserStatus() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/__/Apply.php:29` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpdm_verify_file_pass`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler checkFilePassword() reads/renders post content or meta, writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/__/Apply.php:28` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpdm_verify_file_pass`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax checkFilePassword() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Admin/Menu/Templates.php:19` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpdm_save_email_template`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax saveEmailTemplate() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Admin/Menu/Templates.php:20` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:update_template_status`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax updateTemplateStatus() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Admin/Menu/Templates.php:21` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpdm_save_email_setting`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax saveEmailSetting() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `src/User/Login.php:447` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** auth
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/src/User/Login.php
+++ b/src/User/Login.php
@@ -447 +447 @@
+                        // FIX: wp_safe_redirect( wp_validate_redirect( $_GET, home_url() ) )
                         wp_redirect(add_query_arg($_GET, $this->url()));
```

### ⚫ FILE_UPLOAD — `src/Admin/Menu/Packages.php:189` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches move_uploaded_file, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Menu/Packages.php
+++ b/src/Admin/Menu/Packages.php
@@ -189 +189 @@
+			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 			$moved = move_uploaded_file( $_FILES['package_file']['tmp_name'], UPLOAD_DIR . $filename );
```

### ⚫ XSS — `src/MediaLibrary/views/media-tab.php:27` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/MediaLibrary/views/media-tab.php
+++ b/src/MediaLibrary/views/media-tab.php
@@ -27 +27 @@
+            // FIX: esc_html( $_GET['post_mime_type'] )   /* or esc_attr / wp_kses_post depending on context */
             <input type="hidden" name="post_mime_type" value="<?php echo isset( $_GET['post_mime_type'] ) ? esc_attr( $_GET['post_mime_type'] ) : ''; ?>" />
```

---

```
======================================
Round Summary

Target:          download-manager
Version:         3.3.66
Finding:         lfi via fopen
Status:          likely_true_positive
Candidates:      29  FalsePositives(x-verified): 3
Root Cause:      $in = @fopen( $_FILES['package_file']['tmp_name'], "rb" );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
