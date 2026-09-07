# Vulnerability Scan Report — `buddydrive` v2.1.4

- Generated: 2026-09-07 11:41:03Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ec6be20394f01152ac83c258e1c50c6fabc043cfeb0e0a79d63650fd045d6e0c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔶 axis_review | 9 |
| 🟣 authz_review | 1 |
| 🟢 likely_true_positive_dataflow | 3 |
| 🔵 inconclusive_authgated | 4 |
| 🟣 authz_review | 1 |
| ⚪ needs_review | 4 |
| ⚫ likely_false_positive | 19 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/admin/buddydrive-items.php:237` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/buddydrive-items.php
+++ b/includes/admin/buddydrive-items.php
@@ -237 +237 @@
+    // FIX: esc_html( $_REQUEST['error'] )   /* or esc_attr / wp_kses_post depending on context */
     <div id="moderated" class="<?php echo (!empty($_REQUEST['error'])) ? 'error' : 'updated'; ?>">
```

### 🟢 LFI — `includes/buddydrive-item-ajax.php:222` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/buddydrive-item-ajax.php
+++ b/includes/buddydrive-item-ajax.php
@@ -222 +222 @@
+// FIX: use an allowlist; validate_file($objects) and restrict to a known base dir
 $objects = buddydrive_list_objects(array('buddydrive_type' => 'members', 'include' => $members));
```

### 🟢 LFI — `includes/buddydrive-item-functions.php:1454` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $file)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/buddydrive-item-functions.php
+++ b/includes/buddydrive-item-functions.php
@@ -1454 +1454 @@
+// FIX: use an allowlist; validate_file($groups) and restrict to a known base dir
 $groups = groups_get_groups(array('include' => $file->group, 'show_hidden' => true, 'per_page' => false));
```

### 🟢 LFI — `includes/buddydrive-item-functions.php:1670` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $args)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/buddydrive-item-functions.php
+++ b/includes/buddydrive-item-functions.php
@@ -1670 +1670 @@
+// FIX: use an allowlist; validate_file($args['include']) and restrict to a known base dir
 if (!empty($args['include'])) {
```

### 🔵 RCE — `includes/admin/buddydrive-admin.php:867` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches call_user_func, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/buddydrive-admin.php
+++ b/includes/admin/buddydrive-admin.php
@@ -867 +867 @@
+				// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $did ) + allowlist
 				$did = call_user_func_array($tasks[$_POST['id']], array(20));
```

### 🔵 OPEN_REDIRECT — `includes/admin/buddydrive-items.php:128` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_redirect, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/buddydrive-items.php
+++ b/includes/admin/buddydrive-items.php
@@ -128 +128 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $redirect_to, home_url() ) )
 			wp_redirect($redirect_to);
```

### 🔵 OPEN_REDIRECT — `includes/admin/buddydrive-items.php:154` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_redirect, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/buddydrive-items.php
+++ b/includes/admin/buddydrive-items.php
@@ -154 +154 @@
+		// FIX: wp_safe_redirect( wp_validate_redirect( $redirect_to, home_url() ) )
 		wp_redirect(apply_filters('buddydrive_item_admin_edit_redirect', $redirect_to));
```

### 🔵 XSS — `includes/admin/buddydrive-items.php:306` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/buddydrive-items.php
+++ b/includes/admin/buddydrive-items.php
@@ -306 +306 @@
+    // FIX: esc_html( $is_error )   /* or esc_attr / wp_kses_post depending on context */
     <div id="moderated" class="<?php echo ($is_error) ? 'error' : 'updated'; ?>">
```

### ⚪ XSS — `includes/admin/buddydrive-items.php:564` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin/buddydrive-items.php
+++ b/includes/admin/buddydrive-items.php
@@ -564 +564 @@
+    // FIX: esc_html( $item )   /* or esc_attr / wp_kses_post depending on context */
     <table class="widefat" id="buddydrive-admin-files" data-folder="<?php echo $item->ID; ?>">
```

### ⚪ XSS — `includes/admin/buddydrive-items.php:872` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin/buddydrive-items.php
+++ b/includes/admin/buddydrive-items.php
@@ -872 +872 @@
+		// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 		echo $this->single_row_columns($item);
```

### ⚪ XSS — `includes/admin/buddydrive-items.php:1025` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin/buddydrive-items.php
+++ b/includes/admin/buddydrive-items.php
@@ -1025 +1025 @@
+		// FIX: esc_html( $item['post_content'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo apply_filters('buddydrive_get_item_description', $item['post_content']);
```

### ⚪ XSS — `includes/admin/buddydrive-items.php:1078` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin/buddydrive-items.php
+++ b/includes/admin/buddydrive-items.php
@@ -1078 +1078 @@
+		// FIX: esc_html( $item['post_author'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo buddydrive_get_show_owner_avatar($item['post_author']);
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/buddydrive-item-ajax.php:273` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:buddydrive_fetch_items`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=yes. unauth-ajax handler buddydrive_fetch_items() reads/renders post content or meta (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['buddydrive_fetch_items'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/admin/buddydrive-admin.php:728` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_buddydrive_user_quota, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/admin/buddydrive-settings.php:537` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=_buddydrive_user_quota, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/admin/buddydrive-settings.php:542` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=_buddydrive_max_upload, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/admin/buddydrive-settings.php:552` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=_buddydrive_user_subnav_name, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/admin/buddydrive-settings.php:557` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=_buddydrive_friends_subnav_slug, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/admin/buddydrive-settings.php:562` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=_buddydrive_friends_subnav_name, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/buddydrive-item-classes.php:150` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_buddydrive_sharing_groups, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/buddydrive-item-classes.php:162` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_buddydrive_sharing_members, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/buddydrive-item-functions.php:395` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_buddydrive_total_space, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/resources/freemius/includes/fs-plugin-info-dialog.php:1058` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/resources/freemius/includes/fs-plugin-info-dialog.php
+++ b/includes/resources/freemius/includes/fs-plugin-info-dialog.php
@@ -1058 +1058 @@
+// FIX: esc_html( $_tab )   /* or esc_attr / wp_kses_post depending on context */
 echo "<div id='{$_tab}-title' class='{$_with_banner}'><div class='vignette'></div><h2>{$api->name}</h2></div>";
```

### ⚫ XSS — `includes/resources/freemius/includes/fs-plugin-info-dialog.php:1101` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/resources/freemius/includes/fs-plugin-info-dialog.php
+++ b/includes/resources/freemius/includes/fs-plugin-info-dialog.php
@@ -1101 +1101 @@
+// FIX: esc_html( $plan )   /* or esc_attr / wp_kses_post depending on context */
 } ?>" data-plan-id="<?php echo $plan->id ?>">
```

### ⚫ XSS — `includes/resources/freemius/includes/class-freemius.php:25375` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/resources/freemius/includes/class-freemius.php
+++ b/includes/resources/freemius/includes/class-freemius.php
@@ -25375 +25375 @@
+            // FIX: esc_html( $tabs_html )   /* or esc_attr / wp_kses_post depending on context */
             echo substr( trim( $tabs_html ), 0, - 6 );
```

### ⚫ XSS — `includes/resources/freemius/templates/contact.php:83` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/resources/freemius/templates/contact.php
+++ b/includes/resources/freemius/templates/contact.php
@@ -83 +83 @@
+					// FIX: esc_html( $query_params )   /* or esc_attr / wp_kses_post depending on context */
 					src = base_url + '/contact/?<?php echo http_build_query($query_params) ?>#' + encodeURIComponent(document.location.href),
```

### ⚫ XSS — `includes/admin/buddydrive-items.php:231` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/buddydrive-items.php
+++ b/includes/admin/buddydrive-items.php
@@ -231 +231 @@
+            // FIX: esc_html( $_REQUEST['s'] )   /* or esc_attr / wp_kses_post depending on context */
             class="subtitle"><?php printf(__('Search results for &#8220;%s&#8221;', 'buddydrive'), wp_html_excerpt(esc_html(stripslashes($_REQUEST['s'])), 50)); ?></span>
```

### ⚫ XSS — `includes/admin/buddydrive-items.php:313` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/buddydrive-items.php
+++ b/includes/admin/buddydrive-items.php
@@ -313 +313 @@
+    // FIX: esc_html( $form_url )   /* or esc_attr / wp_kses_post depending on context */
     <form action="<?php echo esc_url($form_url); ?>" id="buddydrive-edit-form" method="post">
```

### ⚫ XSS — `includes/admin/buddydrive-items.php:331` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/buddydrive-items.php
+++ b/includes/admin/buddydrive-items.php
@@ -331 +331 @@
+                                    // FIX: esc_html( $item )   /* or esc_attr / wp_kses_post depending on context */
                                     maxlength="140"><?php echo wp_kses(stripslashes($item->content), array()); ?></textarea>
```

### ⚫ XSS — `includes/admin/buddydrive-items.php:386` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/buddydrive-items.php
+++ b/includes/admin/buddydrive-items.php
@@ -386 +386 @@
+                // FIX: esc_html( $base_url )   /* or esc_attr / wp_kses_post depending on context */
                 href="<?php echo esc_url(wp_nonce_url(add_query_arg('action', 'delete', $base_url), 'buddydrive-item-delete')); ?>"><?php esc_html_e('Delete Item', 'buddydrive') ?></a>
```

### ⚫ XSS — `includes/admin/buddydrive-items.php:440` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/buddydrive-items.php
+++ b/includes/admin/buddydrive-items.php
@@ -440 +440 @@
+        // FIX: esc_html( $item )   /* or esc_attr / wp_kses_post depending on context */
         <input type="text" value="<?php echo esc_attr(stripslashes($item->password)) ?>"
```

### ⚫ XSS — `includes/admin/buddydrive-items.php:457` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/buddydrive-items.php
+++ b/includes/admin/buddydrive-items.php
@@ -457 +457 @@
+    // FIX: esc_html( $item )   /* or esc_attr / wp_kses_post depending on context */
     <p><?php printf(__('Privacy of this item rely on its parent <a href="%s">folder</a>', 'buddydrive'), esc_url(add_query_arg(array('page' => 'buddydrive-files', 'bid' => $item->post_parent, 'action' => 'edit'), bp_get_admin_url('admin.php')))); ?>
```

### ⚫ XSS — `includes/admin/buddydrive-items.php:628` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/buddydrive-items.php
+++ b/includes/admin/buddydrive-items.php
@@ -628 +628 @@
+            // FIX: esc_html( $item )   /* or esc_attr / wp_kses_post depending on context */
             <?php echo esc_html($item->post_title) ?>
```

### ⚫ XSS — `includes/admin/buddydrive-items.php:639` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/buddydrive-items.php
+++ b/includes/admin/buddydrive-items.php
@@ -639 +639 @@
+        // FIX: esc_html( $bids )   /* or esc_attr / wp_kses_post depending on context */
         href="<?php echo esc_url(wp_nonce_url(add_query_arg(array('action' => 'do_delete', 'bid' => implode(',', $bids)), $base_url), 'buddydrive-delete')); ?>"><?php esc_html_e('Delete Permanently', 'buddydrive'); ?></a>
```

### ⚫ XSS — `includes/admin/buddydrive-items.php:640` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/buddydrive-items.php
+++ b/includes/admin/buddydrive-items.php
@@ -640 +640 @@
+    // FIX: esc_html( $base_url )   /* or esc_attr / wp_kses_post depending on context */
     <a class="button" href="<?php echo esc_url($base_url); ?>"><?php esc_html_e('Cancel', 'buddydrive'); ?></a>
```

### ⚫ XSS — `includes/admin/buddydrive-items.php:871` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/buddydrive-items.php
+++ b/includes/admin/buddydrive-items.php
@@ -871 +871 @@
+		// FIX: esc_html( $row_class )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<tr' . $row_class . ' id="item-' . esc_attr($item['ID']) . '" data-parent_id="' . esc_attr($item['ID']) . '" data-root_id="' . esc_attr($item['ID']) . '">';
```

### ⚫ XSS — `includes/admin/buddydrive-items.php:892` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/buddydrive-items.php
+++ b/includes/admin/buddydrive-items.php
@@ -892 +892 @@
+    // FIX: esc_html( $url_base )   /* or esc_attr / wp_kses_post depending on context */
     <li class="all"><a href="<?php echo esc_url($url_base); ?>"
```

### ⚫ XSS — `includes/admin/buddydrive-items.php:895` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/buddydrive-items.php
+++ b/includes/admin/buddydrive-items.php
@@ -895 +895 @@
+            // FIX: esc_html( $url_base )   /* or esc_attr / wp_kses_post depending on context */
             href="<?php echo esc_url(add_query_arg('buddydrive_type', buddydrive_get_file_post_type(), $url_base)); ?>"
```

### ⚫ XSS — `includes/admin/buddydrive-items.php:899` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/buddydrive-items.php
+++ b/includes/admin/buddydrive-items.php
@@ -899 +899 @@
+            // FIX: esc_html( $url_base )   /* or esc_attr / wp_kses_post depending on context */
             href="<?php echo esc_url(add_query_arg('buddydrive_type', buddydrive_get_folder_post_type(), $url_base)); ?>"
```

### ⚫ XSS — `includes/admin/buddydrive-items.php:964` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/buddydrive-items.php
+++ b/includes/admin/buddydrive-items.php
@@ -964 +964 @@
+		// FIX: esc_html( $item['ID'] )   /* or esc_attr / wp_kses_post depending on context */
 		printf('<input type="checkbox" name="bid[]" value="%d" />', (int) $item['ID']);
```

### ⚫ XSS — `includes/buddydrive-item-template.php:109` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/buddydrive-item-template.php
+++ b/includes/buddydrive-item-template.php
@@ -109 +109 @@
+	// FIX: esc_html( $url )   /* or esc_attr / wp_kses_post depending on context */
 	<a href="<?php echo esc_url( $url );?>#TB_inline?inlineId=buddydrive-public-uploader" title="<?php esc_attr_e( 'Add file', 'buddydrive' );?>" id="buddydrive-btn" class="thickbox button">
```

---

```
======================================
Round Summary

Target:          buddydrive
Version:         2.1.4
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      22  FalsePositives(x-verified): 19
Root Cause:      <div id="moderated" class="<?php echo (!empty($_REQUEST['error'])) ? 'error' : '
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
