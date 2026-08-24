# Vulnerability Scan Report — `wp-w3all-phpbb-integration` v3.0.9

- Generated: 2026-08-24 08:07:04Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6c35b48ed08de287c6e8a931b2d610a9f794c225a10ce13bb0be0d639888c26e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 15 |
| 🟡 likely_true_positive_semgrep | 36 |
| 🔶 axis_review | 18 |
| 🟢 likely_true_positive_dataflow | 5 |
| 🔵 inconclusive_authgated | 23 |
| ⚪ needs_review | 5 |
| ⚫ likely_false_positive | 10 |

## Findings (candidates / confirmed)

### 🟠 SQLI — `admin/wp_w3all_phpbb_check_users.php:74` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches wpdb->get_results with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/admin/wp_w3all_phpbb_check_users.php
+++ b/admin/wp_w3all_phpbb_check_users.php
@@ -74 +74 @@
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $phpBBuck )   /* never interpolate raw */
     $phpBBuck = $w3db_conn->get_results("SELECT * FROM ". $w3all_config["table_prefix"] ."users WHERE user_posts < 1 AND user_id > 2 ".$phpbb_deactivated_inc_yn." LIMIT ". $start_select .", ". $limit_select ."");
```

### 🟠 XSS — `admin/wp_w3all_phpbb_check_users.php:272` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/admin/wp_w3all_phpbb_check_users.php
+++ b/admin/wp_w3all_phpbb_check_users.php
@@ -272 +272 @@
+  // FIX: esc_html( $limit_select )   /* or esc_attr / wp_kses_post depending on context */
   <input type="hidden" name="limit_select_prev" value="<?php echo $limit_select; ?>" />
```

### 🟠 XSS — `admin/wp_w3all_phpbb_check_users.php:273` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/admin/wp_w3all_phpbb_check_users.php
+++ b/admin/wp_w3all_phpbb_check_users.php
@@ -273 +273 @@
+  // FIX: esc_html( $start_select )   /* or esc_attr / wp_kses_post depending on context */
   <input type="hidden" name="start_select" value="<?php echo $start_select;?>" /><br /><br />
```

### 🟠 XSS — `admin/wp_w3all_phpbb_check_users.php:335` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/admin/wp_w3all_phpbb_check_users.php
+++ b/admin/wp_w3all_phpbb_check_users.php
@@ -335 +335 @@
+  // FIX: esc_html( $limit_select2 )   /* or esc_attr / wp_kses_post depending on context */
   <input type="hidden" name="limit_select_prev2" value="<?php echo $limit_select2; ?>" />
```

### 🟠 XSS — `admin/wp_w3all_phpbb_check_users.php:336` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/admin/wp_w3all_phpbb_check_users.php
+++ b/admin/wp_w3all_phpbb_check_users.php
@@ -336 +336 @@
+  // FIX: esc_html( $start_select2 )   /* or esc_attr / wp_kses_post depending on context */
   <input type="hidden" name="start_select2" value="<?php echo $start_select2;?>" /><br /><br />
```

### 🟠 XSS — `admin/wp_w3all_phpbb_check_users.php:399` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/admin/wp_w3all_phpbb_check_users.php
+++ b/admin/wp_w3all_phpbb_check_users.php
@@ -399 +399 @@
+  // FIX: esc_html( $limit_select3 )   /* or esc_attr / wp_kses_post depending on context */
   <input type="hidden" name="limit_select_prev3" value="<?php echo $limit_select3; ?>" />
```

### 🟠 XSS — `admin/wp_w3all_phpbb_check_users.php:400` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/admin/wp_w3all_phpbb_check_users.php
+++ b/admin/wp_w3all_phpbb_check_users.php
@@ -400 +400 @@
+  // FIX: esc_html( $start_select3 )   /* or esc_attr / wp_kses_post depending on context */
   <input type="hidden" name="start_select3" value="<?php echo $start_select3;?>" /><br /><br />
```

### 🟠 XSS — `admin/wp_w3all_users_fix_phpbb_usernames.php:193` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/admin/wp_w3all_users_fix_phpbb_usernames.php
+++ b/admin/wp_w3all_users_fix_phpbb_usernames.php
@@ -193 +193 @@
+  // FIX: esc_html( $limit_select )   /* or esc_attr / wp_kses_post depending on context */
   <input type="hidden" name="limit_select_prev" value="<?php echo $limit_select; ?>" />
```

### 🟠 XSS — `admin/wp_w3all_users_fix_phpbb_usernames.php:194` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/admin/wp_w3all_users_fix_phpbb_usernames.php
+++ b/admin/wp_w3all_users_fix_phpbb_usernames.php
@@ -194 +194 @@
+  // FIX: esc_html( $start_select )   /* or esc_attr / wp_kses_post depending on context */
   <input type="hidden" name="start_select" value="<?php echo $start_select;?>" /><br /><br />
```

### 🟠 XSS — `functions.php:1260` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/functions.php
+++ b/functions.php
@@ -1260 +1260 @@
+// FIX: esc_html( $user_id )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div style="padding:30px;background-color:#fff;color:#000;font-size:1.3em"><p>' . $user_id->get_error_message() . '</p></div>';
```

### 🟠 SQLI — `functions.php:1276` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches wpdb->query with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->query

**Suggested fix (diff):**

```diff
--- a/functions.php
+++ b/functions.php
@@ -1276 +1276 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query("UPDATE $wpu_db_utab SET user_login = '".$phpbb_username."', user_pass = '".$phpbb_user_pass."', user_nicename = '".$user_username_clean."', user_email = '".$phpbb_user_email."', display_name = '".$phpbb_username."' WHERE ID = ".$user_id."");
```

### 🟠 SQLI — `functions.php:1279` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches wpdb->query with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->query

**Suggested fix (diff):**

```diff
--- a/functions.php
+++ b/functions.php
@@ -1279 +1279 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query("UPDATE $wpu_db_utab SET user_pass = '".$phpbb_user_pass."', user_email = '".$phpbb_user_email."', display_name = '".$phpbb_username."' WHERE ID = '$user_id'");
```

### 🟠 SQLI — `functions.php:1297` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches wpdb->get_row with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_row

**Suggested fix (diff):**

```diff
--- a/functions.php
+++ b/functions.php
@@ -1297 +1297 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpu )   /* never interpolate raw */
 $wpu = $wpdb->get_row("SELECT * FROM $wpu_db_utab WHERE LOWER(user_email) = '".$user[0]->user_email."' OR ID = '".$user_id."'");
```

### 🟠 AUTH_BYPASS — `functions.php:1311` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_signon`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_signon with no sanitizer/guard on the path. Dataflow: AUTH_BYPASS candidate via dataflow [multi-hop]: taint reaches wp_signon

**Suggested fix (diff):**

```diff
--- a/functions.php
+++ b/functions.php
@@ -1311 +1311 @@
+     // FIX: compare secrets with hash_equals() (never == / !=), and never call wp_set_auth_cookie() on a path the request itself can choose the user for
      $w3all_exec_u_login = wp_signon( array('user_login' => $_POST['w3all_username'], 'user_password' => trim($_POST['w3all_password']), 'remember' => 1), is_ssl() ); // remember = true -> lead to fail login
```

### 🟠 AUTH_BYPASS — `functions.php:1330` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_set_current_user`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_set_current_user with no sanitizer/guard on the path. Dataflow: AUTH_BYPASS candidate via dataflow [multi-hop]: taint reaches wp_set_current_user

**Suggested fix (diff):**

```diff
--- a/functions.php
+++ b/functions.php
@@ -1330 +1330 @@
+      // FIX: compare secrets with hash_equals() (never == / !=), and never call wp_set_auth_cookie() on a path the request itself can choose the user for
       wp_set_current_user( $w3all_exec_u_login->data->ID, '' );
```

### 🟡 XSS — `addons/page-forum.php:234` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/addons/page-forum.php
+++ b/addons/page-forum.php
@@ -234 +234 @@
+// FIX: esc_html( $w3all_url_to_cms )   /* or esc_attr / wp_kses_post depending on context */
 <noscript><h3 style="background-color:#333;color:#FFF;padding:15px;font-size:0.8em;pointer-events:auto;">Javascript disabled: can't load the forum page at this Url.<br />Enable Javascript on your browser or visit the forum here:<br /><br /><?php echo $w3all_url_to_cms;?><br /><a href="<?php echo $w3all_url_to_cms;?>">To be auto-redirected click here<br />(may this link will not work)</a></h3></noscript>
```

### 🟡 XSS — `addons/page-forum.php:240` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/addons/page-forum.php
+++ b/addons/page-forum.php
@@ -240 +240 @@
+// FIX: esc_html( $w3all_url_to_cms )   /* or esc_attr / wp_kses_post depending on context */
 <iframe id="w3all_phpbb_iframe" style="overflow-x:scroll;height:100vh;width:1px;min-width:100%;*width:100%;border:0;" scrolling="no" src="<?php echo $w3all_url_to_cms; ?>"></iframe>
```

### 🟡 SQLI — `admin/wp_w3all_phpbb_check_users.php:83` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/wp_w3all_phpbb_check_users.php
+++ b/admin/wp_w3all_phpbb_check_users.php
@@ -83 +83 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpuids )   /* never interpolate raw */
 $wpuids = $wpdb->get_results("SELECT ID FROM $wp_db_utab WHERE LOWER(user_login) IN(".$wpun.")");
```

### 🟡 SQLI — `admin/wp_w3all_phpbb_check_users.php:95` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/wp_w3all_phpbb_check_users.php
+++ b/admin/wp_w3all_phpbb_check_users.php
@@ -95 +95 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpu_with_posts )   /* never interpolate raw */
 $wpu_with_posts = $wpdb->get_results("SELECT user_login FROM ". $wp_db_utab ." JOIN
```

### 🟡 XSS — `admin/wp_w3all_phpbb_check_users.php:247` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/wp_w3all_phpbb_check_users.php
+++ b/admin/wp_w3all_phpbb_check_users.php
@@ -247 +247 @@
+// FIX: esc_html( $phpbbu )   /* or esc_attr / wp_kses_post depending on context */
 echo '<input type="checkbox" name="phpbb_uname_deact_wp_delete[]" value="'.$phpbbu->username.'" /> ' . $phpbbu->username . ' - ' . $phpbbu->user_email . $phpbbu_deact . ' ' . $wpu_haveposts .'<br />';
```

### 🟡 XSS — `admin/wp_w3all_phpbb_check_users.php:308` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/wp_w3all_phpbb_check_users.php
+++ b/admin/wp_w3all_phpbb_check_users.php
@@ -308 +308 @@
+// FIX: esc_html( $wpu_notin_phpbb )   /* or esc_attr / wp_kses_post depending on context */
 echo $wpu_notin_phpbb = '<br /><span style="color:#FF0000;font-weight:900"> -> WARNING!</span> username <span style="color:#FF0000;font-weight:900">'. $u->user_login .'</span> exist in WordPress but not in phpBB!<br />';
```

### 🟡 XSS — `admin/wp_w3all_phpbb_check_users.php:315` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/wp_w3all_phpbb_check_users.php
+++ b/admin/wp_w3all_phpbb_check_users.php
@@ -315 +315 @@
+// FIX: esc_html( $u )   /* or esc_attr / wp_kses_post depending on context */
 echo '<br /><span style="color:#85144b;font-weight:900"> -> WARNING!</span> username <span style="color:#FF0000;font-weight:900">'. $u->user_login .'</span> email mismatch in phpBB!<br />User\'s email in WordPress <span style="color:#FF0000;font-weight:900">'. $u->user_email .'</span> - user\'s email in phpBB <span style="color:#FF0000;font-weight:900">'. $p['user_email'] .'</span><br />';
```

### 🟡 SQLI — `admin/wp_w3all_phpbb_check_users.php:362` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/wp_w3all_phpbb_check_users.php
+++ b/admin/wp_w3all_phpbb_check_users.php
@@ -362 +362 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $phpbbusers )   /* never interpolate raw */
 $phpbbusers = $w3db_conn->get_results("SELECT username, user_email FROM ".$w3all_config["table_prefix"]."users WHERE LOWER(username) IN(".$wpun.")", ARRAY_A);
```

### 🟡 XSS — `admin/wp_w3all_phpbb_check_users.php:379` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/wp_w3all_phpbb_check_users.php
+++ b/admin/wp_w3all_phpbb_check_users.php
@@ -379 +379 @@
+// FIX: esc_html( $u )   /* or esc_attr / wp_kses_post depending on context */
 echo '<input type="checkbox" name="phpbb_uname_notinwp_wp_delete[]" value="'.$u->user_login.'" /> ' . $u->user_login . ' - ' . $u->user_email . ' not existent in phpBB<br />';
```

### 🟡 XSS — `admin/wp_w3all_users_fix_phpbb_usernames.php:90` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/wp_w3all_users_fix_phpbb_usernames.php
+++ b/admin/wp_w3all_users_fix_phpbb_usernames.php
@@ -90 +90 @@
+// FIX: esc_html( $wpu )   /* or esc_attr / wp_kses_post depending on context */
 echo"<h4 style=\"color:#135b0f\">User ".$wpu->user_login." with no email in WordPress: NOT transferred into phpBB</h4>";
```

### 🟡 XSS — `admin/wp_w3all_users_fix_phpbb_usernames.php:120` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/wp_w3all_users_fix_phpbb_usernames.php
+++ b/admin/wp_w3all_users_fix_phpbb_usernames.php
@@ -120 +120 @@
+// FIX: esc_html( $ue )   /* or esc_attr / wp_kses_post depending on context */
 echo "<b><span style=\"color:red;font-size:120%\">WARNING!</span> <b>-> Existent username <span style=\"color:red\">". $ue->username ."</span></b> in phpBB </b> with same email address of WordPress user <b><span style=\"color:red\">". $wpul ."</b>.<br /> <span style=\"color:red\">-- Change the email address</span> for the user <span style=\"color:red\">". $ue->username ."</span> in phpBB via ACP and restart transfer. <b><span style=\"color:red\">". $wpul ."</span> NOT transferred into phpBB</b><br />";
```

### 🟡 XSS — `admin/wp_w3all_users_fix_phpbb_usernames.php:154` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/wp_w3all_users_fix_phpbb_usernames.php
+++ b/admin/wp_w3all_users_fix_phpbb_usernames.php
@@ -154 +154 @@
+// FIX: esc_html( $wpu )   /* or esc_attr / wp_kses_post depending on context */
 echo "<b>Transferred user -> <span style=\"color:green\">". $wpu->user_login ."</span></b><br />";
```

### 🟡 XSS — `admin/wp_w3all_users_fix_wp_usernames.php:122` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/wp_w3all_users_fix_wp_usernames.php
+++ b/admin/wp_w3all_users_fix_wp_usernames.php
@@ -122 +122 @@
+// FIX: esc_html( $user )   /* or esc_attr / wp_kses_post depending on context */
 echo '<span style="color:#FF0000"> -> WARNING!</span> User <strong>'.$user->user_login.'</strong> existent in WP and email mismatch!<br /> -> User: <strong>'.$user->user_login.'</strong> email in WordPress -> <strong>'.$user->user_email.'</strong>, email in phpBB -> <strong>'.$u->user_email.'</strong>. <span style="color:red">Change email for this user to match the same in WP and phpBB!</span><br />';
```

### 🟡 XSS — `admin/wp_w3all_users_fix_wp_usernames.php:133` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/wp_w3all_users_fix_wp_usernames.php
+++ b/admin/wp_w3all_users_fix_wp_usernames.php
@@ -133 +133 @@
+// FIX: esc_html( $user )   /* or esc_attr / wp_kses_post depending on context */
 echo 'Existent email associated with another username: <strong>'.$user->user_login.'</strong> -> not imported<br />';
```

### 🟡 XSS — `admin/wp_w3all_users_fix_wp_usernames.php:148` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/wp_w3all_users_fix_wp_usernames.php
+++ b/admin/wp_w3all_users_fix_wp_usernames.php
@@ -148 +148 @@
+// FIX: esc_html( $u )   /* or esc_attr / wp_kses_post depending on context */
 echo '<strong>' . $u->username.'</strong><span style="color:red"> - User not added:</span> username contain characters not allowed for WordPress usernames<br />';
```

### 🟡 XSS — `admin/wp_w3all_users_fix_wp_usernames.php:186` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/wp_w3all_users_fix_wp_usernames.php
+++ b/admin/wp_w3all_users_fix_wp_usernames.php
@@ -186 +186 @@
+// FIX: esc_html( $u )   /* or esc_attr / wp_kses_post depending on context */
 echo "<b>Added user -> <span style=\"color:green\">". $u->username ."</span></b><br />";
```

### 🟡 XSS — `admin/wp_w3all_users_fix_wp_usernames.php:233` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/wp_w3all_users_fix_wp_usernames.php
+++ b/admin/wp_w3all_users_fix_wp_usernames.php
@@ -233 +233 @@
+// FIX: esc_html( $w3warn )   /* or esc_attr / wp_kses_post depending on context */
 <?php if(!empty($w3warn)){ echo $w3warn; } ?>
```

### 🟡 XSS — `admin/wp_w3all_users_to_phpbb.php:98` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/wp_w3all_users_to_phpbb.php
+++ b/admin/wp_w3all_users_to_phpbb.php
@@ -98 +98 @@
+// FIX: esc_html( $wpu )   /* or esc_attr / wp_kses_post depending on context */
 echo"<h4 style=\"color:#135b0f\">User ".$wpu->user_login." with no email in WordPress: NOT transferred into phpBB</h4>";
```

### 🟡 XSS — `admin/wp_w3all_users_to_phpbb.php:128` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/wp_w3all_users_to_phpbb.php
+++ b/admin/wp_w3all_users_to_phpbb.php
@@ -128 +128 @@
+// FIX: esc_html( $ue )   /* or esc_attr / wp_kses_post depending on context */
 echo "<b><span style=\"color:red;font-size:120%\">WARNING!</span> <b>-> Existent username <span style=\"color:red\">". $ue->username ."</span></b> in phpBB </b> with same email address of WordPress user <b><span style=\"color:red\">". $wpul ."</b><br /> <span style=\"color:red\">-- Change the email address</span> for the user <span style=\"color:red\">". $ue->username ."</span> using the <a href=\"".admin_url()."tools.php?page=wp-w3all-common-tasks\">Tasks utility</a> or via phpBB ACP. <b><span style=\"color:red\">". $wpul ."</span> NOT transferred into phpBB</b><br />";
```

### 🟡 XSS — `admin/wp_w3all_users_to_phpbb.php:169` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/wp_w3all_users_to_phpbb.php
+++ b/admin/wp_w3all_users_to_phpbb.php
@@ -169 +169 @@
+// FIX: esc_html( $wpu )   /* or esc_attr / wp_kses_post depending on context */
 echo "<b>Transferred user -> <span style=\"color:green\">". $wpu->user_login ."</span></b><br />";
```

### 🟡 XSS — `admin/wp_w3all_users_to_wp.php:227` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/wp_w3all_users_to_wp.php
+++ b/admin/wp_w3all_users_to_wp.php
@@ -227 +227 @@
+// FIX: esc_html( $user )   /* or esc_attr / wp_kses_post depending on context */
 echo '<span style="color:#FF0000"> -> WARNING!</span> User <strong>'.$user->user_login.'</strong> existent in WP and email mismatch!<br /> -> User: <strong>'.$user->user_login.'</strong> email in WordPress -> <strong>'.$user->user_email.'</strong>, email in phpBB -> <strong>'.$u->user_email.'</strong>. <span style="color:red">Change email for this user to match the same in WP and phpBB!</span><br />';
```

### 🟡 XSS — `admin/wp_w3all_users_to_wp.php:238` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/wp_w3all_users_to_wp.php
+++ b/admin/wp_w3all_users_to_wp.php
@@ -238 +238 @@
+// FIX: esc_html( $user )   /* or esc_attr / wp_kses_post depending on context */
 echo 'Existent email associated with another username: <strong>'.$user->user_login.'</strong> -> not imported<br />';
```

### 🟡 XSS — `admin/wp_w3all_users_to_wp.php:274` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/wp_w3all_users_to_wp.php
+++ b/admin/wp_w3all_users_to_wp.php
@@ -274 +274 @@
+// FIX: esc_html( $u )   /* or esc_attr / wp_kses_post depending on context */
 echo "<b>Imported user -> <span style=\"color:green\">". $u->username ."</span></b><br />";
```

### 🟡 XSS — `admin/wp_w3all_users_to_wp.php:321` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/wp_w3all_users_to_wp.php
+++ b/admin/wp_w3all_users_to_wp.php
@@ -321 +321 @@
+// FIX: esc_html( $w3warn )   /* or esc_attr / wp_kses_post depending on context */
 <?php if(!empty($w3warn)){ echo $w3warn; } ?>
```

### 🟡 SQLI — `class.wp.w3all-phpbb.php:569` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/class.wp.w3all-phpbb.php
+++ b/class.wp.w3all-phpbb.php
@@ -569 +569 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query("UPDATE $wpu_db_utab SET user_pass = '$phpbb_upass', user_email = '$phpbb_uemail', user_url = '$phpbb_uurl' WHERE ID = '$current_userID'");
```

### 🟡 SQLI — `class.wp.w3all-phpbb.php:671` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/class.wp.w3all-phpbb.php
+++ b/class.wp.w3all-phpbb.php
@@ -671 +671 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpu )   /* never interpolate raw */
 $wpu = $wpdb->get_row("SELECT * FROM $wpu_db_utab WHERE LOWER(user_email) = '".$phpbbUemail."'");
```

### 🟡 XSS — `class.wp.w3all-phpbb.php:704` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/class.wp.w3all-phpbb.php
+++ b/class.wp.w3all-phpbb.php
@@ -704 +704 @@
+// FIX: esc_html( $user_id )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div style="padding:10px 30px;background-color:#fff;color:#000;font-size:1.3em"><p>' . $user_id->get_error_message() . '</p></div>';
```

### 🟡 SQLI — `class.wp.w3all-phpbb.php:716` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/class.wp.w3all-phpbb.php
+++ b/class.wp.w3all-phpbb.php
@@ -716 +716 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query("UPDATE $wpu_db_utab SET user_pass = '".$upass."', user_email = '".$uemail."', display_name = '".$phpbbLatUname."' WHERE ID = ".$user_id."");
```

### 🟡 SQLI — `class.wp.w3all-phpbb.php:721` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/class.wp.w3all-phpbb.php
+++ b/class.wp.w3all-phpbb.php
@@ -721 +721 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query("UPDATE $wpu_db_utab SET user_login = '".$phpBB_nonLatin_Uname."', user_pass = '".$upass."', user_nicename = '".$nonLatinUnameLow."', user_email = '".$uemail."', display_name = '".$phpBB_nonLatin_Uname."' WHERE ID = ".$user_id."");
```

### 🟡 SQLI — `class.wp.w3all-phpbb.php:736` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/class.wp.w3all-phpbb.php
+++ b/class.wp.w3all-phpbb.php
@@ -736 +736 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wp_duplicated_u )   /* never interpolate raw */
 $wp_duplicated_u = $wpdb->get_results("SELECT * FROM $wpu_db_utab WHERE LOWER(user_email) = '".$phpbb_user_session[0]->user_email."'",ARRAY_A);
```

### 🟡 XSS — `class.wp.w3all-phpbb.php:756` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/class.wp.w3all-phpbb.php
+++ b/class.wp.w3all-phpbb.php
@@ -756 +756 @@
+// FIX: esc_html( $user_id )   /* or esc_attr / wp_kses_post depending on context */
 echo '<h3>Error: '.$user_id->get_error_message().'</h3>' . '<h4><a href="'.get_edit_user_link().'">Return back</a><h4>';
```

### 🟡 SQLI — `class.wp.w3all-phpbb.php:769` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/class.wp.w3all-phpbb.php
+++ b/class.wp.w3all-phpbb.php
@@ -769 +769 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpuID )   /* never interpolate raw */
 $wpuID = $wpdb->get_var("SELECT ID FROM $wpu_db_utab WHERE LOWER(user_email) = '$phpbbUemail'");
```

### 🟡 SQLI — `common/phpbb_endpoints_ext_functions.php:31` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/common/phpbb_endpoints_ext_functions.php
+++ b/common/phpbb_endpoints_ext_functions.php
@@ -31 +31 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $emailist )   /* never interpolate raw */
 $emailist = $wpdb->get_results( "SELECT user_email FROM ".$wpu_db_utab." WHERE ID IN(".$uids.")" );
```

### 🟡 XSS — `views/wp_w3all_phpbb_iframe_short.php:105` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/views/wp_w3all_phpbb_iframe_short.php
+++ b/views/wp_w3all_phpbb_iframe_short.php
@@ -105 +105 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo'<!-- noscript warning and simple preloader -->
```

### 🟡 XSS — `views/wp_w3all_phpbb_iframe_short.php:115` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/views/wp_w3all_phpbb_iframe_short.php
+++ b/views/wp_w3all_phpbb_iframe_short.php
@@ -115 +115 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo "<script type=\"text/javascript\">
```

### 🟡 XSS — `views/wp_w3all_phpbb_iframe_short_v6.php:102` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/views/wp_w3all_phpbb_iframe_short_v6.php
+++ b/views/wp_w3all_phpbb_iframe_short_v6.php
@@ -102 +102 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo'<!-- noscript warning and simple preloader -->
```

### 🟢 PRIVILEGE_ESCALATION — `functions.php:1257` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_insert_user_role`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PRIVILEGE_ESCALATION candidate via dataflow [multi-hop]: taint reaches wp_insert_user_role

**Suggested fix (diff):**

```diff
--- a/functions.php
+++ b/functions.php
@@ -1257 +1257 @@
+// FIX: never take the role/capability from the request: allowlist it (and reject 'administrator'), then current_user_can('promote_users')
 $user_id = wp_insert_user( $userdata );
```

### 🟢 AUTH_BYPASS — `functions.php:1302` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_set_current_user`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. AUTH_BYPASS candidate via dataflow [multi-hop]: taint reaches wp_set_current_user

**Suggested fix (diff):**

```diff
--- a/functions.php
+++ b/functions.php
@@ -1302 +1302 @@
+// FIX: compare secrets with hash_equals() (never == / !=), and never call wp_set_auth_cookie() on a path the request itself can choose the user for
 wp_set_current_user( $wpu->ID, '' );
```

### 🟢 SQLI — `wp_w3all.php:492` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $hash/$password/$user_id)]: taint reaches wpdb->get_row

**Suggested fix (diff):**

```diff
--- a/wp_w3all.php
+++ b/wp_w3all.php
@@ -492 +492 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpu )   /* never interpolate raw */
 $wpu = $wpdb->get_row("SELECT * FROM $wpu_db_utab WHERE ID = '".$user_id."'");
```

### 🟢 AUTH_BYPASS — `wp_w3all.php:511` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `loose_secret_compare`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. AUTH_BYPASS candidate via dataflow [interprocedural (param $hash/$password/$user_id)]: taint reaches loose_secret_compare

**Suggested fix (diff):**

```diff
--- a/wp_w3all.php
+++ b/wp_w3all.php
@@ -511 +511 @@
+// FIX: compare secrets with hash_equals() (never == / !=), and never call wp_set_auth_cookie() on a path the request itself can choose the user for
 if ( $hash != null && strlen($hash) <= 32 ) {
```

### 🟢 AUTH_BYPASS — `wp_w3all.php:603` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `loose_secret_compare`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. AUTH_BYPASS candidate via dataflow [interprocedural (param $hash/$password/$user_id)]: taint reaches loose_secret_compare

**Suggested fix (diff):**

```diff
--- a/wp_w3all.php
+++ b/wp_w3all.php
@@ -603 +603 @@
+// FIX: compare secrets with hash_equals() (never == / !=), and never call wp_set_auth_cookie() on a path the request itself can choose the user for
 if ( $hash != null && strlen($hash) <= 32 ) {
```

### 🔵 XSS — `admin/wp_w3all_phpbb_common_tasks.php:73` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches echo, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/wp_w3all_phpbb_common_tasks.php
+++ b/admin/wp_w3all_phpbb_common_tasks.php
@@ -73 +73 @@
+ // FIX: esc_html( $w3warn )   /* or esc_attr / wp_kses_post depending on context */
  <?php if(!empty($w3warn)){ echo $w3warn; } ?>
```

### 🔵 XSS — `admin/wp_w3all_phpbb_common_tasks.php:90` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches echo, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/wp_w3all_phpbb_common_tasks.php
+++ b/admin/wp_w3all_phpbb_common_tasks.php
@@ -90 +90 @@
+ // FIX: esc_html( $w3warn0 )   /* or esc_attr / wp_kses_post depending on context */
  <?php if(!empty($w3warn0)){ echo $w3warn0; } ?>
```

### 🔵 XSS — `admin/wp_w3all_users_fix_wp_usernames.php:225` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches echo, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/wp_w3all_users_fix_wp_usernames.php
+++ b/admin/wp_w3all_users_fix_wp_usernames.php
@@ -225 +225 @@
+  // FIX: esc_html( $limit_select )   /* or esc_attr / wp_kses_post depending on context */
   <input type="hidden" name="limit_select_prev" value="<?php echo $limit_select; ?>" />
```

### 🔵 XSS — `admin/wp_w3all_users_fix_wp_usernames.php:226` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches echo, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/wp_w3all_users_fix_wp_usernames.php
+++ b/admin/wp_w3all_users_fix_wp_usernames.php
@@ -226 +226 @@
+  // FIX: esc_html( $start_select )   /* or esc_attr / wp_kses_post depending on context */
   <input type="hidden" name="start_select" value="<?php echo $start_select;?>" /><br /><br />
```

### 🔵 XSS — `admin/wp_w3all_users_fix_wp_usernames.php:227` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/wp_w3all_users_fix_wp_usernames.php
+++ b/admin/wp_w3all_users_fix_wp_usernames.php
@@ -227 +227 @@
+// FIX: esc_html( $start_or_continue_msg )   /* or esc_attr / wp_kses_post depending on context */
 <input type="submit" name="submit" id="submit" class="button button-primary" value="<?php echo $start_or_continue_msg;?>">
```

### 🔵 XSS — `admin/wp_w3all_users_to_phpbb.php:238` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches echo, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/wp_w3all_users_to_phpbb.php
+++ b/admin/wp_w3all_users_to_phpbb.php
@@ -238 +238 @@
+  // FIX: esc_html( $limit_select )   /* or esc_attr / wp_kses_post depending on context */
   <input type="hidden" name="limit_select_prev" value="<?php echo $limit_select; ?>" />
```

### 🔵 XSS — `admin/wp_w3all_users_to_phpbb.php:239` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches echo, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/wp_w3all_users_to_phpbb.php
+++ b/admin/wp_w3all_users_to_phpbb.php
@@ -239 +239 @@
+  // FIX: esc_html( $start_select )   /* or esc_attr / wp_kses_post depending on context */
   <input type="hidden" name="start_select" value="<?php echo $start_select;?>" /><br /><br />
```

### 🔵 XSS — `admin/wp_w3all_users_to_phpbb.php:244` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/wp_w3all_users_to_phpbb.php
+++ b/admin/wp_w3all_users_to_phpbb.php
@@ -244 +244 @@
+// FIX: esc_html( $start_or_continue_msg )   /* or esc_attr / wp_kses_post depending on context */
 <input type="submit" name="submit" id="submit" class="button button-primary" value="<?php echo $start_or_continue_msg;?>">
```

### 🔵 XSS — `admin/wp_w3all_users_to_phpbb.php:252` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches echo, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/wp_w3all_users_to_phpbb.php
+++ b/admin/wp_w3all_users_to_phpbb.php
@@ -252 +252 @@
+// FIX: esc_html( $w3warn )   /* or esc_attr / wp_kses_post depending on context */
 <?php if(!empty($w3warn)){ echo $w3warn; } ?>
```

### 🔵 XSS — `admin/wp_w3all_users_to_wp.php:313` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches echo, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/wp_w3all_users_to_wp.php
+++ b/admin/wp_w3all_users_to_wp.php
@@ -313 +313 @@
+  // FIX: esc_html( $limit_select )   /* or esc_attr / wp_kses_post depending on context */
   <input type="hidden" name="limit_select_prev" value="<?php echo $limit_select; ?>" />
```

### 🔵 XSS — `admin/wp_w3all_users_to_wp.php:314` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches echo, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/wp_w3all_users_to_wp.php
+++ b/admin/wp_w3all_users_to_wp.php
@@ -314 +314 @@
+  // FIX: esc_html( $start_select )   /* or esc_attr / wp_kses_post depending on context */
   <input type="hidden" name="start_select" value="<?php echo $start_select;?>" /><br /><br />
```

### 🔵 XSS — `admin/wp_w3all_users_to_wp.php:315` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/wp_w3all_users_to_wp.php
+++ b/admin/wp_w3all_users_to_wp.php
@@ -315 +315 @@
+// FIX: esc_html( $start_or_continue_msg )   /* or esc_attr / wp_kses_post depending on context */
 <input type="submit" name="submit" id="submit" class="button button-primary" value="<?php echo $start_or_continue_msg;?>">
```

### 🔵 XSS — `class.wp.w3all-admin.php:106` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches die/exit, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/class.wp.w3all-admin.php
+++ b/class.wp.w3all-admin.php
@@ -106 +106 @@
+      // FIX: esc_html( $_POST['w3all_conf_pref_f_nonce'] )   /* or esc_attr / wp_kses_post depending on context */
       if ( ! isset( $_POST['w3all_conf_pref_f_nonce'] ) || ! wp_verify_nonce( $_POST['w3all_conf_pref_f_nonce'], 'w3all_conf_pref_nonce' ) ) die('noway');
```

### 🔵 XSS — `class.wp.w3all-admin.php:120` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches die/exit, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/class.wp.w3all-admin.php
+++ b/class.wp.w3all-admin.php
@@ -120 +120 @@
+          // FIX: esc_html( $_POST['w3all_conf_avatars_nonce_f'] )   /* or esc_attr / wp_kses_post depending on context */
           if ( ! isset( $_POST['w3all_conf_avatars_nonce_f'] ) || ! wp_verify_nonce( $_POST['w3all_conf_avatars_nonce_f'], 'w3all_conf_avatars_nonce' ) ) die('noway');
```

### 🔵 XSS — `class.wp.w3all-admin.php:129` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches die/exit, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/class.wp.w3all-admin.php
+++ b/class.wp.w3all-admin.php
@@ -129 +129 @@
+          // FIX: esc_html( $_POST['w3all_conf_pref_template_embed_f_nonce'] )   /* or esc_attr / wp_kses_post depending on context */
           if ( ! isset( $_POST['w3all_conf_pref_template_embed_f_nonce'] ) || ! wp_verify_nonce( $_POST['w3all_conf_pref_template_embed_f_nonce'], 'w3all_conf_pref_template_embed_nonce' ) ) die('noway');
```

### 🔵 XSS — `class.wp.w3all-admin.php:135` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches die/exit, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/class.wp.w3all-admin.php
+++ b/class.wp.w3all-admin.php
@@ -135 +135 @@
+           // FIX: esc_html( $_POST['w3all_conf_pref_template_embed_link_f_nonce'] )   /* or esc_attr / wp_kses_post depending on context */
            if ( ! isset( $_POST['w3all_conf_pref_template_embed_link_f_nonce'] ) || ! wp_verify_nonce( $_POST['w3all_conf_pref_template_embed_link_f_nonce'], 'w3all_conf_pref_template_embed_link_nonce' ) ) die('noway');
```

### 🔵 XSS — `class.wp.w3all-phpbb.php:799` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (auth, capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/class.wp.w3all-phpbb.php
+++ b/class.wp.w3all-phpbb.php
@@ -799 +799 @@
+       // FIX: esc_html( $redirect_to )   /* or esc_attr / wp_kses_post depending on context */
        wp_redirect( $redirect_to ); exit();
```

### 🔵 OPEN_REDIRECT — `class.wp.w3all-phpbb.php:799` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (auth, capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/class.wp.w3all-phpbb.php
+++ b/class.wp.w3all-phpbb.php
@@ -799 +799 @@
+       // FIX: wp_safe_redirect( wp_validate_redirect( $redirect_to, home_url() ) )
        wp_redirect( $redirect_to ); exit();
```

### 🔵 XSS — `class.wp.w3all-phpbb.php:803` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (auth, capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/class.wp.w3all-phpbb.php
+++ b/class.wp.w3all-phpbb.php
@@ -803 +803 @@
+       // FIX: esc_html( $redirect_to )   /* or esc_attr / wp_kses_post depending on context */
        wp_redirect($redirect_to); exit();
```

### 🔵 OPEN_REDIRECT — `class.wp.w3all-phpbb.php:803` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (auth, capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/class.wp.w3all-phpbb.php
+++ b/class.wp.w3all-phpbb.php
@@ -803 +803 @@
+       // FIX: wp_safe_redirect( wp_validate_redirect( $redirect_to, home_url() ) )
        wp_redirect($redirect_to); exit();
```

### 🔵 XSS — `class.wp.w3all-phpbb.php:810` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (auth, capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/class.wp.w3all-phpbb.php
+++ b/class.wp.w3all-phpbb.php
@@ -810 +810 @@
+      // FIX: esc_html( $redirect_to )   /* or esc_attr / wp_kses_post depending on context */
       wp_redirect( $redirect_to ); exit();
```

### 🔵 OPEN_REDIRECT — `class.wp.w3all-phpbb.php:810` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (auth, capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/class.wp.w3all-phpbb.php
+++ b/class.wp.w3all-phpbb.php
@@ -810 +810 @@
+      // FIX: wp_safe_redirect( wp_validate_redirect( $redirect_to, home_url() ) )
       wp_redirect( $redirect_to ); exit();
```

### 🔵 XSS — `wp_w3all.php:159` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches die/exit, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/wp_w3all.php
+++ b/wp_w3all.php
@@ -159 +159 @@
+     // FIX: esc_html( $_POST['w3all_phpbbdbconn_nonce_f'] )   /* or esc_attr / wp_kses_post depending on context */
      if ( ! isset( $_POST['w3all_phpbbdbconn_nonce_f'] ) || ! wp_verify_nonce( $_POST['w3all_phpbbdbconn_nonce_f'], 'w3all_phpbbdbconn_nonce' ) ) die('noway');
```

### ⚪ XSS — `admin/wp_w3all_phpbb_check_users.php:276` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/wp_w3all_phpbb_check_users.php
+++ b/admin/wp_w3all_phpbb_check_users.php
@@ -276 +276 @@
+// FIX: esc_html( $start_or_continue_msg )   /* or esc_attr / wp_kses_post depending on context */
 <br /><br /><input type="submit" name="submit_w3all_phpbb_u_0posts" id="submit1" class="button button-primary" value="<?php echo $start_or_continue_msg;?>">
```

### ⚪ XSS — `admin/wp_w3all_phpbb_check_users.php:337` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/wp_w3all_phpbb_check_users.php
+++ b/admin/wp_w3all_phpbb_check_users.php
@@ -337 +337 @@
+// FIX: esc_html( $start_or_continue_msg )   /* or esc_attr / wp_kses_post depending on context */
 <input type="submit" name="submit_w3all_wpu_not_in_phpbb_mismatch_email" id="submit2" class="button button-primary" value="<?php echo $start_or_continue_msg;?>">
```

### ⚪ XSS — `admin/wp_w3all_phpbb_check_users.php:401` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/wp_w3all_phpbb_check_users.php
+++ b/admin/wp_w3all_phpbb_check_users.php
@@ -401 +401 @@
+// FIX: esc_html( $start_or_continue_msg )   /* or esc_attr / wp_kses_post depending on context */
 <input type="submit" name="submit_w3all_wpu_notINphpBB_delete" id="submit3" class="button button-primary" value="<?php echo $start_or_continue_msg;?>">
```

### ⚪ XSS — `admin/wp_w3all_users_fix_phpbb_usernames.php:199` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/wp_w3all_users_fix_phpbb_usernames.php
+++ b/admin/wp_w3all_users_fix_phpbb_usernames.php
@@ -199 +199 @@
+// FIX: esc_html( $start_or_continue_msg )   /* or esc_attr / wp_kses_post depending on context */
 <input type="submit" name="submit" id="submit" class="button button-primary" value="<?php echo $start_or_continue_msg;?>">
```

### ⚪ DESERIALIZE — `class.wp.w3all-admin.php:19` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/class.wp.w3all-admin.php
+++ b/class.wp.w3all-admin.php
@@ -19 +19 @@
+   // FIX: json_decode($w3all_conf_pref) OR unserialize($w3all_conf_pref, ['allowed_classes' => false])
    $w3all_conf_pref = empty(trim($w3all_conf_pref)) ? array() : unserialize($w3all_conf_pref);
```

### 🔶 SQL_INJECTION — `admin/wp_w3all_phpbb_check_users.php:70` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $phpBBuck reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `admin/wp_w3all_phpbb_check_users.php:74` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $phpBBuck reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `admin/wp_w3all_phpbb_check_users.php:131` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $phpBBuck reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `admin/wp_w3all_phpbb_common_tasks.php:27` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $qr reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `admin/wp_w3all_phpbb_common_tasks.php:51` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $qr reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `class.wp.w3all-phpbb.php:64` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $w3all_phpbb_connection reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `class.wp.w3all-phpbb.php:67` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $w3all_phpbb_connection reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `class.wp.w3all-phpbb.php:353` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $phpbb_user reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `class.wp.w3all-phpbb.php:557` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $update reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `class.wp.w3all-phpbb.php:1596` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $res reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `class.wp.w3all-phpbb.php:1598` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $res reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `functions.php:1276` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $phpbb_username reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `functions.php:1277` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $phpbb_username reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `functions.php:1279` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $phpbb_user_pass reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `functions.php:1280` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $phpbb_username reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `functions.php:1297` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $wpu reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `wp_w3all.php:492` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $wpu reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `admin/config.php:51` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $phpBBgroups reaches an unprepared query from STORED(2nd-order) in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SQLI — `admin/wp_w3all_users_fix_wp_usernames.php:180` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/wp_w3all_users_fix_wp_usernames.php
+++ b/admin/wp_w3all_users_fix_wp_usernames.php
@@ -180 +180 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query("UPDATE $wpu_db_utab SET user_login = '".$u->username."', user_nicename = '".$user_username_clean."', display_name = '".$u->username."' WHERE ID = ".$user_id."");
```

### ⚫ SQLI — `admin/wp_w3all_users_to_wp.php:262` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/wp_w3all_users_to_wp.php
+++ b/admin/wp_w3all_users_to_wp.php
@@ -262 +262 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query("UPDATE $wpu_db_utab SET user_pass = '".$u->user_password."' WHERE ID = ".$user_id."");
```

### ⚫ SQLI — `admin/wp_w3all_users_to_wp.php:267` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/wp_w3all_users_to_wp.php
+++ b/admin/wp_w3all_users_to_wp.php
@@ -267 +267 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query("UPDATE $wpu_db_utab SET user_login = '".$phpBB_nonLatin_Uname."', user_pass = '".$u->user_password."', user_nicename = '".$nonLatinUnameLow."' WHERE ID = ".$user_id."");
```

### ⚫ XSS — `functions.php:414` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/functions.php
+++ b/functions.php
@@ -414 +414 @@
+// FIX: esc_html( $user_id )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div style="padding:30px;background-color:#fff;color:#000;font-size:1.3em"><p>' . $user_id->get_error_message() . '</p></div>';
```

### ⚫ SQLI — `functions.php:434` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/functions.php
+++ b/functions.php
@@ -434 +434 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query("UPDATE $wpu_db_utab SET user_login = '".$phpbb_username."', user_pass = '".$phpbb_user_pass."', user_nicename = '".$user_username_clean."', user_email = '".$phpbb_user_email."', display_name = '".$phpbb_username."' WHERE ID = ".$user_id."");
```

### ⚫ SQLI — `functions.php:438` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/functions.php
+++ b/functions.php
@@ -438 +438 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query("UPDATE $wpu_db_umtab SET meta_value = '".$phpbb_username."' WHERE user_id = '$user_id' AND meta_key = 'nickname'");
```

### ⚫ DESERIALIZE — `functions.php:820` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/functions.php
+++ b/functions.php
@@ -820 +820 @@
+// FIX: json_decode($wpunewemail) OR unserialize($wpunewemail, ['allowed_classes' => false])
 $wpunewemail = unserialize($wpunewemail->meta_value);
```

### ⚫ SQLI — `admin/wp_w3all_phpbb_common_tasks.php:51` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** capability
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches wpdb->query, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/wp_w3all_phpbb_common_tasks.php
+++ b/admin/wp_w3all_phpbb_common_tasks.php
@@ -51 +51 @@
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $qr )   /* never interpolate raw */
     $qr = $wpdb->query("UPDATE $wpu_db_utab SET user_email = '".$_POST['switch_wpu_email']."' WHERE user_login = '".$uname."'");
```

### ⚫ SQLI — `common/phpbb_endpoints_ext_functions.php:20` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/common/phpbb_endpoints_ext_functions.php
+++ b/common/phpbb_endpoints_ext_functions.php
@@ -20 +20 @@
+      // FIX: $wpdb->prepare( "... WHERE col = %s", $emailist )   /* never interpolate raw */
       $emailist = $wpdb->get_var( "SELECT user_email FROM ".$wpu_db_utab." WHERE ID = '".intval($_REQUEST['user'])."'" );
```

### ⚫ SQL_INJECTION — `functions.php:433` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). axis sqli: $phpbb_user reaches an unprepared query from REST-PARAM in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wp-w3all-phpbb-integration
Version:         3.0.9
Finding:         sqli via wpdb->get_results
Status:          likely_true_positive
Candidates:      102  FalsePositives(x-verified): 10
Root Cause:      $phpBBuck = $w3db_conn->get_results("SELECT * FROM ". $w3all_config["table_prefi
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
