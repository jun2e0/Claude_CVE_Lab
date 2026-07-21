# Vulnerability Scan Report — `profilegrid-user-profiles-groups-and-communities` v5.9.9.9

- Generated: 2026-07-20 15:26:56Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `834a6e2ff3ff566496bb0c6c29d582cfa16ea68e939a0e2a26ae667c608a0f01`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 6 |
| ⚪ needs_review | 23 |
| ⚫ likely_false_positive | 16 |

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `admin/partials/add-group-tabview.php:298` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/partials/add-group-tabview.php
+++ b/admin/partials/add-group-tabview.php
@@ -298 +298 @@
+// FIX: json_decode($group_options_saved) OR unserialize($group_options_saved, ['allowed_classes' => false])
 $group_options_saved = maybe_unserialize( $data['group_options'] );
```

### 🟢 SSRF — `admin/class-profile-magic-admin.php:1668` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/admin/class-profile-magic-admin.php
+++ b/admin/class-profile-magic-admin.php
@@ -1668 +1668 @@
+// FIX: wp_http_validate_url( $content ) + host allowlist before the request
 $content                     = wp_remote_get( $filepath );
```

### 🟢 SQLI — `includes/class-profile-magic-request.php:849` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [second-order stored->read]: taint reaches wpdb->get_row

**Suggested fix (diff):**

```diff
--- a/includes/class-profile-magic-request.php
+++ b/includes/class-profile-magic-request.php
@@ -849 +849 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $groupinfo )   /* never interpolate raw */
 $groupinfo = $dbhandler->get_row( 'GROUPS', $gid );
```

### 🟢 SQLI — `includes/class-profile-magic-request.php:860` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [second-order stored->read]: taint reaches wpdb->get_row

**Suggested fix (diff):**

```diff
--- a/includes/class-profile-magic-request.php
+++ b/includes/class-profile-magic-request.php
@@ -860 +860 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $groupinfo )   /* never interpolate raw */
 $groupinfo = $dbhandler->get_row( 'GROUPS', $gid );
```

### 🟢 DESERIALIZE — `includes/class-profile-magic-request.php:862` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/includes/class-profile-magic-request.php
+++ b/includes/class-profile-magic-request.php
@@ -862 +862 @@
+// FIX: json_decode($group_options) OR unserialize($group_options, ['allowed_classes' => false])
 $group_options = maybe_unserialize( $groupinfo->group_options );}
```

### 🟢 DESERIALIZE — `includes/class-profile-magic-request.php:887` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/includes/class-profile-magic-request.php
+++ b/includes/class-profile-magic-request.php
@@ -887 +887 @@
+// FIX: json_decode($additional) OR unserialize($additional, ['allowed_classes' => false])
 $additional = maybe_unserialize( $value );
```

### 🟢 DESERIALIZE — `includes/class-profile-magic-rest-api.php:3475` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/includes/class-profile-magic-rest-api.php
+++ b/includes/class-profile-magic-rest-api.php
@@ -3475 +3475 @@
+// FIX: json_decode($groups) OR unserialize($groups, ['allowed_classes' => false])
 $groups = maybe_unserialize( $groups );
```

### ⚪ SQLI — `includes/class-profile-magic-rest-api.php:645` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-profile-magic-rest-api.php
+++ b/includes/class-profile-magic-rest-api.php
@@ -645 +645 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $group )   /* never interpolate raw */
 		$group = $dbhandler->get_row( 'GROUPS', $group_id );
```

### ⚪ SQLI — `includes/class-profile-magic-rest-api.php:1180` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-profile-magic-rest-api.php
+++ b/includes/class-profile-magic-rest-api.php
@@ -1180 +1180 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $group )   /* never interpolate raw */
 		$group     = $dbhandler->get_row( 'GROUPS', $group_id );
```

### ⚪ SQLI — `includes/class-profile-magic-rest-api.php:1629` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-profile-magic-rest-api.php
+++ b/includes/class-profile-magic-rest-api.php
@@ -1629 +1629 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $group )   /* never interpolate raw */
 		$group = $dbhandler->get_row( 'GROUPS', $gid );
```

### ⚪ DESERIALIZE — `includes/class-profile-magic-rest-api.php:1685` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-profile-magic-rest-api.php
+++ b/includes/class-profile-magic-rest-api.php
@@ -1685 +1685 @@
+		// FIX: json_decode($options) OR unserialize($options, ['allowed_classes' => false])
 		$options = isset( $group->group_options ) ? maybe_unserialize( $group->group_options ) : array();
```

### ⚪ SQLI — `includes/class-profile-magic-rest-api.php:3664` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-profile-magic-rest-api.php
+++ b/includes/class-profile-magic-rest-api.php
@@ -3664 +3664 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $group )   /* never interpolate raw */
 		$group     = $dbhandler->get_row( 'GROUPS', $gid );
```

### ⚪ SQLI — `public/class-profile-magic-public.php:490` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/public/class-profile-magic-public.php
+++ b/public/class-profile-magic-public.php
@@ -490 +490 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
             $row  = $dbhandler->get_row( 'GROUPS', $gid );
```

### ⚪ SQLI — `public/class-profile-magic-public.php:4688` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/public/class-profile-magic-public.php
+++ b/public/class-profile-magic-public.php
@@ -4688 +4688 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
 			$row           = $dbhandler->get_row( $identifier, $gid );
```

### ⚪ XSS — `public/partials/themes/default/profile-tpl.php:247` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/public/partials/themes/default/profile-tpl.php
+++ b/public/partials/themes/default/profile-tpl.php
@@ -247 +247 @@
+               // FIX: esc_html( $post_obj['pg_blog_submit'] )   /* or esc_attr / wp_kses_post depending on context */
                <div class="pg-blog-dialog-mask" style="<?php if ( isset( $post_obj['pg_blog_submit'] ) ) echo 'display:block';?>"></div>
```

### ⚪ XSS — `public/partials/themes/default/profile-tpl.php:248` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/public/partials/themes/default/profile-tpl.php
+++ b/public/partials/themes/default/profile-tpl.php
@@ -248 +248 @@
+          // FIX: esc_html( $post_obj['pg_blog_submit'] )   /* or esc_attr / wp_kses_post depending on context */
           <div id="pm-add-blog-dialog" style="<?php if ( isset( $post_obj['pg_blog_submit'] ) ) echo 'display:block';?>">
```

### ⚪ XSS — `public/partials/themes/profile_1/profile-tpl.php:218` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/public/partials/themes/profile_1/profile-tpl.php
+++ b/public/partials/themes/profile_1/profile-tpl.php
@@ -218 +218 @@
+               // FIX: esc_html( $post_obj['pg_blog_submit'] )   /* or esc_attr / wp_kses_post depending on context */
                <div class="pg-blog-dialog-mask" style="<?php if ( isset( $post_obj['pg_blog_submit'] ) ) echo 'display:block'; ?>"></div>
```

### ⚪ XSS — `public/partials/themes/profile_1/profile-tpl.php:219` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/public/partials/themes/profile_1/profile-tpl.php
+++ b/public/partials/themes/profile_1/profile-tpl.php
@@ -219 +219 @@
+          // FIX: esc_html( $post_obj['pg_blog_submit'] )   /* or esc_attr / wp_kses_post depending on context */
           <div id="pm-add-blog-dialog" style="<?php if ( isset( $post_obj['pg_blog_submit'] ) ) echo 'display:block'; ?>">
```

### ⚪ XSS — `public/partials/themes/profile_2/profile-tpl.php:238` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/public/partials/themes/profile_2/profile-tpl.php
+++ b/public/partials/themes/profile_2/profile-tpl.php
@@ -238 +238 @@
+               // FIX: esc_html( $post_obj['pg_blog_submit'] )   /* or esc_attr / wp_kses_post depending on context */
                <div class="pg-blog-dialog-mask" style="<?php if(isset($post_obj['pg_blog_submit']))echo 'display:block';?>"></div>
```

### ⚪ XSS — `public/partials/themes/profile_2/profile-tpl.php:239` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/public/partials/themes/profile_2/profile-tpl.php
+++ b/public/partials/themes/profile_2/profile-tpl.php
@@ -239 +239 @@
+          // FIX: esc_html( $post_obj['pg_blog_submit'] )   /* or esc_attr / wp_kses_post depending on context */
           <div id="pm-add-blog-dialog" style="<?php if(isset($post_obj['pg_blog_submit']))echo 'display:block';?>">
```

### ⚪ XSS — `public/partials/themes/profile_3/profile-tpl.php:240` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/public/partials/themes/profile_3/profile-tpl.php
+++ b/public/partials/themes/profile_3/profile-tpl.php
@@ -240 +240 @@
+               // FIX: esc_html( $post_obj['pg_blog_submit'] )   /* or esc_attr / wp_kses_post depending on context */
                <div class="pg-blog-dialog-mask" style="<?php if(isset($post_obj['pg_blog_submit']))echo 'display:block';?>"></div>
```

### ⚪ XSS — `public/partials/themes/profile_3/profile-tpl.php:241` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/public/partials/themes/profile_3/profile-tpl.php
+++ b/public/partials/themes/profile_3/profile-tpl.php
@@ -241 +241 @@
+          // FIX: esc_html( $post_obj['pg_blog_submit'] )   /* or esc_attr / wp_kses_post depending on context */
           <div id="pm-add-blog-dialog" style="<?php if(isset($post_obj['pg_blog_submit']))echo 'display:block';?>">
```

### ⚪ XSS — `public/partials/themes/profile_4/profile-tpl.php:268` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/public/partials/themes/profile_4/profile-tpl.php
+++ b/public/partials/themes/profile_4/profile-tpl.php
@@ -268 +268 @@
+               // FIX: esc_html( $post_obj['pg_blog_submit'] )   /* or esc_attr / wp_kses_post depending on context */
                <div class="pg-blog-dialog-mask" style="<?php if(isset($post_obj['pg_blog_submit']))echo 'display:block';?>"></div>
```

### ⚪ XSS — `public/partials/themes/profile_4/profile-tpl.php:269` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/public/partials/themes/profile_4/profile-tpl.php
+++ b/public/partials/themes/profile_4/profile-tpl.php
@@ -269 +269 @@
+          // FIX: esc_html( $post_obj['pg_blog_submit'] )   /* or esc_attr / wp_kses_post depending on context */
           <div id="pm-add-blog-dialog" style="<?php if(isset($post_obj['pg_blog_submit']))echo 'display:block';?>">
```

### ⚪ XSS — `public/partials/themes/profile_5/profile-tpl.php:252` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/public/partials/themes/profile_5/profile-tpl.php
+++ b/public/partials/themes/profile_5/profile-tpl.php
@@ -252 +252 @@
+               // FIX: esc_html( $post_obj['pg_blog_submit'] )   /* or esc_attr / wp_kses_post depending on context */
                <div class="pg-blog-dialog-mask" style="<?php if(isset($post_obj['pg_blog_submit']))echo 'display:block';?>"></div>
```

### ⚪ XSS — `public/partials/themes/profile_5/profile-tpl.php:253` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/public/partials/themes/profile_5/profile-tpl.php
+++ b/public/partials/themes/profile_5/profile-tpl.php
@@ -253 +253 @@
+          // FIX: esc_html( $post_obj['pg_blog_submit'] )   /* or esc_attr / wp_kses_post depending on context */
           <div id="pm-add-blog-dialog" style="<?php if(isset($post_obj['pg_blog_submit']))echo 'display:block';?>">
```

### ⚪ XSS — `public/partials/themes/profile_6/profile-tpl.php:247` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/public/partials/themes/profile_6/profile-tpl.php
+++ b/public/partials/themes/profile_6/profile-tpl.php
@@ -247 +247 @@
+               // FIX: esc_html( $post_obj['pg_blog_submit'] )   /* or esc_attr / wp_kses_post depending on context */
                <div class="pg-blog-dialog-mask" style="<?php if(isset($post_obj['pg_blog_submit']))echo 'display:block';?>"></div>
```

### ⚪ XSS — `public/partials/themes/profile_6/profile-tpl.php:248` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/public/partials/themes/profile_6/profile-tpl.php
+++ b/public/partials/themes/profile_6/profile-tpl.php
@@ -248 +248 @@
+          // FIX: esc_html( $post_obj['pg_blog_submit'] )   /* or esc_attr / wp_kses_post depending on context */
           <div id="pm-add-blog-dialog" style="<?php if(isset($post_obj['pg_blog_submit']))echo 'display:block';?>">
```

### ⚪ XSS — `public/partials/themes/profile_7/profile-tpl.php:246` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/public/partials/themes/profile_7/profile-tpl.php
+++ b/public/partials/themes/profile_7/profile-tpl.php
@@ -246 +246 @@
+               // FIX: esc_html( $post_obj['pg_blog_submit'] )   /* or esc_attr / wp_kses_post depending on context */
                <div class="pg-blog-dialog-mask" style="<?php if(isset($post_obj['pg_blog_submit']))echo 'display:block';?>"></div>
```

### ⚪ XSS — `public/partials/themes/profile_7/profile-tpl.php:247` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/public/partials/themes/profile_7/profile-tpl.php
+++ b/public/partials/themes/profile_7/profile-tpl.php
@@ -247 +247 @@
+          // FIX: esc_html( $post_obj['pg_blog_submit'] )   /* or esc_attr / wp_kses_post depending on context */
           <div id="pm-add-blog-dialog" style="<?php if(isset($post_obj['pg_blog_submit']))echo 'display:block';?>">
```

## Cross-verified false positives

### ⚫ DESERIALIZE — `public/class-profile-magic-public.php:3883` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 independent engines (custom-df, semgrep) agree tainted input reaches maybe_unserialize with no sanitizer/guard on the path. Dataflow: DESERIALIZE candidate via dataflow [multi-hop]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/public/class-profile-magic-public.php
+++ b/public/class-profile-magic-public.php
@@ -3883 +3883 @@
+// FIX: json_decode($ids) OR unserialize($ids, ['allowed_classes' => false])
 $ids = maybe_unserialize( $uid );
```

### ⚫ DESERIALIZE — `public/class-profile-magic-public.php:3953` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 independent engines (custom-df, semgrep) agree tainted input reaches maybe_unserialize with no sanitizer/guard on the path. Dataflow: DESERIALIZE candidate via dataflow [multi-hop]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/public/class-profile-magic-public.php
+++ b/public/class-profile-magic-public.php
@@ -3953 +3953 @@
+// FIX: json_decode($ids) OR unserialize($ids, ['allowed_classes' => false])
 $ids = maybe_unserialize( $uid );
```

### ⚫ DESERIALIZE — `public/class-profile-magic-public.php:3991` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 independent engines (custom-df, semgrep) agree tainted input reaches maybe_unserialize with no sanitizer/guard on the path. Dataflow: DESERIALIZE candidate via dataflow [multi-hop]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/public/class-profile-magic-public.php
+++ b/public/class-profile-magic-public.php
@@ -3991 +3991 @@
+// FIX: json_decode($ids) OR unserialize($ids, ['allowed_classes' => false])
 $ids = maybe_unserialize( $uid );
```

### ⚫ DESERIALIZE — `public/partials/themes/default/reg-form-multipage-tpl.php:16` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 independent engines (custom, semgrep) agree tainted input reaches maybe_unserialize with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/public/partials/themes/default/reg-form-multipage-tpl.php
+++ b/public/partials/themes/default/reg-form-multipage-tpl.php
@@ -16 +16 @@
+    // FIX: json_decode($value) OR unserialize($value, ['allowed_classes' => false])
     $value = maybe_unserialize( $get['profile'] );
```

### ⚫ DESERIALIZE — `public/partials/themes/default/reg-form-tpl.php:14` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 independent engines (custom, semgrep) agree tainted input reaches maybe_unserialize with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/public/partials/themes/default/reg-form-tpl.php
+++ b/public/partials/themes/default/reg-form-tpl.php
@@ -14 +14 @@
+    // FIX: json_decode($value) OR unserialize($value, ['allowed_classes' => false])
     $value = maybe_unserialize( $get['profile'] );
```

### ⚫ DESERIALIZE — `admin/class-profile-magic-admin.php:530` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-profile-magic-admin.php
+++ b/admin/class-profile-magic-admin.php
@@ -530 +530 @@
+// FIX: json_decode($log_data) OR unserialize($log_data, ['allowed_classes' => false])
 $log_data = maybe_unserialize( $raw_log );
```

### ⚫ DESERIALIZE — `admin/class-profile-magic-access-options.php:138` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/admin/class-profile-magic-access-options.php
+++ b/admin/class-profile-magic-access-options.php
@@ -138 +138 @@
+// FIX: json_decode($gids) OR unserialize($gids, ['allowed_classes' => false])
 $gids                               = maybe_unserialize( get_user_meta( $uid, 'pm_group', true ) );
```

### ⚫ SQLI — `admin/class-profile-magic-access-options.php:149` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [second-order stored->read]: taint reaches wpdb->get_row

**Suggested fix (diff):**

```diff
--- a/admin/class-profile-magic-access-options.php
+++ b/admin/class-profile-magic-access-options.php
@@ -149 +149 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $groupinfo )   /* never interpolate raw */
 $groupinfo       = $dbhandler->get_row( 'GROUPS', $gid );
```

### ⚫ SQLI — `admin/class-profile-magic-access-options.php:232` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [second-order stored->read]: taint reaches wpdb->get_row

**Suggested fix (diff):**

```diff
--- a/admin/class-profile-magic-access-options.php
+++ b/admin/class-profile-magic-access-options.php
@@ -232 +232 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $groupinfo )   /* never interpolate raw */
 $groupinfo       = $dbhandler->get_row( 'GROUPS', $agid );
```

### ⚫ DESERIALIZE — `public/class-profile-magic-public.php:3587` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** auth, capability, nonce
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches maybe_unserialize, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/public/class-profile-magic-public.php
+++ b/public/class-profile-magic-public.php
@@ -3587 +3587 @@
+			// FIX: json_decode($ids) OR unserialize($ids, ['allowed_classes' => false])
 			$ids         = maybe_unserialize( $pmrequests->pm_encrypt_decrypt_pass( 'decrypt', $user_id_raw ) );
```

### ⚫ XSS — `public/class-profile-magic-public.php:2371` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/class-profile-magic-public.php
+++ b/public/class-profile-magic-public.php
@@ -2371 +2371 @@
+					// FIX: esc_html( $pmrequests )   /* or esc_attr / wp_kses_post depending on context */
 					echo wp_kses_post( $pmrequests->pm_get_currency_symbol() . ' ' . $pmrequests->profile_magic_check_paid_group( $gid ) );
```

### ⚫ XSS — `public/class-profile-magic-public.php:2373` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/class-profile-magic-public.php
+++ b/public/class-profile-magic-public.php
@@ -2373 +2373 @@
+					// FIX: esc_html( $pmrequests )   /* or esc_attr / wp_kses_post depending on context */
 					echo wp_kses_post( $pmrequests->profile_magic_check_paid_group( $gid ) . ' ' . $pmrequests->pm_get_currency_symbol() );
```

### ⚫ XSS — `public/class-profile-magic-public.php:3806` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/class-profile-magic-public.php
+++ b/public/class-profile-magic-public.php
@@ -3806 +3806 @@
+		// FIX: esc_html( $html_generator )   /* or esc_attr / wp_kses_post depending on context */
 		echo wp_kses_post( $html_generator->pg_get_pending_post_count_html( $gid ) );
```

### ⚫ XSS — `public/class-profile-magic-public.php:4010` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/class-profile-magic-public.php
+++ b/public/class-profile-magic-public.php
@@ -4010 +4010 @@
+		// FIX: esc_html( $pmrequests )   /* or esc_attr / wp_kses_post depending on context */
 		echo wp_kses_post( $pmrequests->pm_get_all_join_group_requests( $gid, $pagenum, $limit = 10, $sort_by, $search ) );
```

### ⚫ XSS — `public/class-profile-magic-public.php:6027` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/class-profile-magic-public.php
+++ b/public/class-profile-magic-public.php
@@ -6027 +6027 @@
+			// FIX: esc_html( $gid )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="pg-groupid" id="pg-groupid" value="<?php echo esc_attr( $gid ); ?>" />
```

### ⚫ XSS — `public/class-profile-magic-public.php:6028` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/class-profile-magic-public.php
+++ b/public/class-profile-magic-public.php
@@ -6028 +6028 @@
+			// FIX: esc_html( $gid )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" id="pg-gid" name="pg-gid"  value="<?php echo esc_attr( $gid ); ?>" />
```

---

```
======================================
Round Summary

Target:          profilegrid-user-profiles-groups-and-communities
Version:         5.9.9.9
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      30  FalsePositives(x-verified): 16
Root Cause:      $group_options_saved = maybe_unserialize( $data['group_options'] );
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
