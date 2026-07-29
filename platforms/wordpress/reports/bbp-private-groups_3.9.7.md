# Vulnerability Scan Report — `bbp-private-groups` v3.9.7

- Generated: 2026-07-29 23:18:41Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `92dadb716b51fa1abac4291a433e21494f6b7e0665cad4f8f8acf7e25f7595e2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 13 |
| 🟢 likely_true_positive_dataflow | 6 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 11 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/settings.php:37` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/settings.php
+++ b/includes/settings.php
@@ -37 +37 @@
+	// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 	<a href="?page=bbp-private-group-settings&tab=group_name_settings" class="nav-tab <?php echo $active_tab == 'group_name_settings' ? 'nav-tab-active' : ''; ?>"><?php _e('Group Name Settings' , 'bbp-private-groups' ) ; ?></a>
```

### 🟠 XSS — `includes/settings.php:38` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/settings.php
+++ b/includes/settings.php
@@ -38 +38 @@
+	// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 	<a href="?page=bbp-private-group-settings&tab=forum_visibility_settings" class="nav-tab <?php echo $active_tab == 'forum_visibility_settings' ? 'nav-tab-active' : ''; ?>"><?php _e('Forum Visibility settings' , 'bbp-private-groups' ) ; ?></a>
```

### 🟠 XSS — `includes/settings.php:39` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/settings.php
+++ b/includes/settings.php
@@ -39 +39 @@
+	// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 	<a href="?page=bbp-private-group-settings&tab=topic_permissions"  class="nav-tab <?php echo $active_tab == 'topic_permissions' ? 'nav-tab-active' : ''; ?>"><?php _e('Topic Permissions' , 'bbp-private-groups' ) ; ?></a>
```

### 🟠 XSS — `includes/settings.php:40` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/settings.php
+++ b/includes/settings.php
@@ -40 +40 @@
+	// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 	<a href="?page=bbp-private-group-settings&tab=role_assignment"  class="nav-tab <?php echo $active_tab == 'role_assignment' ? 'nav-tab-active' : ''; ?>"><?php _e('Assign groups to roles' , 'bbp-private-groups' ) ; ?></a>
```

### 🟠 XSS — `includes/settings.php:41` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/settings.php
+++ b/includes/settings.php
@@ -41 +41 @@
+	// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 	<a href="?page=bbp-private-group-settings&tab=disable_groups"  class="nav-tab <?php echo $active_tab == 'disable_groups' ? 'nav-tab-active' : ''; ?>"><?php _e('Disable Groups' , 'bbp-private-groups' ) ; ?></a>
```

### 🟠 XSS — `includes/settings.php:42` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/settings.php
+++ b/includes/settings.php
@@ -42 +42 @@
+	// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 	<a href="?page=bbp-private-group-settings&tab=general_settings" class="nav-tab <?php echo $active_tab == 'general_settings' ? 'nav-tab-active' : ''; ?>"><?php _e('General Settings' , 'bbp-private-groups' ) ; ?></a>
```

### 🟠 XSS — `includes/settings.php:43` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/settings.php
+++ b/includes/settings.php
@@ -43 +43 @@
- 	<a href="?page=bbp-private-group-settings&tab=user_management"  class="nav-tab <?php echo $active_tab == 'user_management' ? 'nav-tab-active' : ''; ?>"><?php _e('User Management' , 'bbp-private-groups' ) ; ?></a>	
+ 	// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
+ 	<a href="?page=bbp-private-group-settings&tab=user_management"  class="nav-tab <?php echo $active_tab == 'user_management' ? 'nav-tab-active' : ''; ?>"><?php _e('User Management' , 'bbp-private-groups' ) ; ?></a>
```

### 🟠 XSS — `includes/settings.php:44` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/settings.php
+++ b/includes/settings.php
@@ -44 +44 @@
-	<a href="?page=bbp-private-group-settings&tab=widget_warning"  class="nav-tab <?php echo $active_tab == 'widget_warning' ? 'nav-tab-active' : ''; ?>"><?php _e('Widget Warning !' , 'bbp-private-groups' ) ; ?></a>	
+	// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
+	<a href="?page=bbp-private-group-settings&tab=widget_warning"  class="nav-tab <?php echo $active_tab == 'widget_warning' ? 'nav-tab-active' : ''; ?>"><?php _e('Widget Warning !' , 'bbp-private-groups' ) ; ?></a>
```

### 🟠 XSS — `includes/settings.php:45` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/settings.php
+++ b/includes/settings.php
@@ -45 +45 @@
-	<a href="?page=bbp-private-group-settings&tab=shortcode_warning"  class="nav-tab <?php echo $active_tab == 'shortcode_warning' ? 'nav-tab-active' : ''; ?>"><?php _e('Shortcode Warning !' , 'bbp-private-groups' ) ; ?></a>	
+	// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
+	<a href="?page=bbp-private-group-settings&tab=shortcode_warning"  class="nav-tab <?php echo $active_tab == 'shortcode_warning' ? 'nav-tab-active' : ''; ?>"><?php _e('Shortcode Warning !' , 'bbp-private-groups' ) ; ?></a>
```

### 🟠 XSS — `includes/settings.php:46` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/settings.php
+++ b/includes/settings.php
@@ -46 +46 @@
+	// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 	<a href="?page=bbp-private-group-settings&tab=management_information"  class="nav-tab <?php echo $active_tab == 'Management_information' ? 'nav-tab-active' : ''; ?>"><?php _e('Management Information' , 'bbp-private-groups' ) ; ?></a>
```

### 🟠 XSS — `includes/settings.php:47` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/settings.php
+++ b/includes/settings.php
@@ -47 +47 @@
+	// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 	<a href="?page=bbp-private-group-settings&tab=plugin-info" class="nav-tab <?php echo $active_tab == 'plugin-info' ? 'nav-tab-active' : ''; ?>"><?php _e('Plugin Information' , 'bbp-private-groups' ) ; ?></a>
```

### 🟠 XSS — `includes/settings.php:48` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/settings.php
+++ b/includes/settings.php
@@ -48 +48 @@
+	// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 	<a href="?page=bbp-private-group-settings&tab=help" class="nav-tab <?php echo $active_tab == 'help' ? 'nav-tab-active' : ''; ?>"><?php _e('Help' , 'bbp-private-groups' ) ; ?></a>
```

### 🟠 XSS — `includes/settings.php:49` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/settings.php
+++ b/includes/settings.php
@@ -49 +49 @@
+	// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 	<a href="?page=bbp-private-group-settings&tab=programmershelp" class="nav-tab <?php echo $active_tab == 'programmershelp' ? 'nav-tab-active' : ''; ?>"><?php _e('Programmers Help' , 'bbp-private-groups' ) ; ?></a></h2>
```

### 🟢 XSS — `includes/management_info.php:130` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/management_info.php
+++ b/includes/management_info.php
@@ -130 +130 @@
+// FIX: esc_html( $rpg_topic_permissions )   /* or esc_attr / wp_kses_post depending on context */
 if (!empty ($rpg_topic_permissions) ) echo '<td>'.$valuename.'</td>' ;
```

### 🟢 XSS — `includes/management_info.php:150` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/management_info.php
+++ b/includes/management_info.php
@@ -150 +150 @@
+// FIX: esc_html( $valuename )   /* or esc_attr / wp_kses_post depending on context */
 echo $valuename ;
```

### 🟢 XSS — `includes/management_info.php:178` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/management_info.php
+++ b/includes/management_info.php
@@ -178 +178 @@
+// FIX: esc_html( $rpg_topic_permissions )   /* or esc_attr / wp_kses_post depending on context */
 if (!empty ($rpg_topic_permissions) ) echo '<td>'.$valuename.'</td>' ;
```

### 🟢 XSS — `includes/plugin-info.php:315` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/plugin-info.php
+++ b/includes/plugin-info.php
@@ -315 +315 @@
+// FIX: esc_html( $rpg_topic_permissions )   /* or esc_attr / wp_kses_post depending on context */
 if (!empty ($rpg_topic_permissions) ) echo '<td>'.$valuename.'</td>' ;
```

### 🟢 XSS — `includes/plugin-info.php:335` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/plugin-info.php
+++ b/includes/plugin-info.php
@@ -335 +335 @@
+// FIX: esc_html( $valuename )   /* or esc_attr / wp_kses_post depending on context */
 echo $valuename ;
```

### 🟢 XSS — `includes/plugin-info.php:364` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/plugin-info.php
+++ b/includes/plugin-info.php
@@ -364 +364 @@
+// FIX: esc_html( $rpg_topic_permissions )   /* or esc_attr / wp_kses_post depending on context */
 if (!empty ($rpg_topic_permissions) ) echo '<td>'.$valuename.'</td>' ;
```

### ⚪ OPEN_REDIRECT — `includes/functions.php:186` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -186 +186 @@
+				// FIX: wp_safe_redirect( wp_validate_redirect( $link, home_url() ) )
 				wp_redirect($link);
```

### ⚪ OPEN_REDIRECT — `includes/functions.php:196` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -196 +196 @@
+				// FIX: wp_safe_redirect( wp_validate_redirect( $link, home_url() ) )
 				wp_redirect($link);
```

## Cross-verified false positives

### ⚫ XSS — `includes/user_management.php:248` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/user_management.php
+++ b/includes/user_management.php
@@ -248 +248 @@
+// FIX: esc_html( $groupname )   /* or esc_attr / wp_kses_post depending on context */
 echo $groupname.' '.$rpg_groups[$private_group] ;
```

### ⚫ XSS — `includes/user_management.php:112` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/user_management.php
+++ b/includes/user_management.php
@@ -112 +112 @@
+// FIX: esc_html( $number_of_users )   /* or esc_attr / wp_kses_post depending on context */
 echo ' <b>Users in this selection : '.$number_of_users.'</b>' ; ?>
```

### ⚫ XSS — `includes/user_management.php:210` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/user_management.php
+++ b/includes/user_management.php
@@ -210 +210 @@
+// FIX: esc_html( $user )   /* or esc_attr / wp_kses_post depending on context */
 <tr id="user-<?php echo $user->ID ?>" class="<?php echo $class ?>">
```

### ⚫ XSS — `includes/user_management.php:216` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/user_management.php
+++ b/includes/user_management.php
@@ -216 +216 @@
+// FIX: esc_html( $user )   /* or esc_attr / wp_kses_post depending on context */
 <td><img class="gravatar" src="http://www.gravatar.com/avatar/<?php echo md5( $user->user_email ) ?>?s=32"></td>
```

### ⚫ XSS — `includes/user_management.php:221` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/user_management.php
+++ b/includes/user_management.php
@@ -221 +221 @@
+// FIX: esc_html( $user )   /* or esc_attr / wp_kses_post depending on context */
 <span class="edit"><a href="<?php echo admin_url( 'user-edit.php?user_id=' . $user->ID  ) ?>"><?php _e( 'Edit', 'bbp-private-groups' ); ?></a>
```

### ⚫ XSS — `includes/user_management.php:227` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/user_management.php
+++ b/includes/user_management.php
@@ -227 +227 @@
+// FIX: esc_html( $user )   /* or esc_attr / wp_kses_post depending on context */
 <span class="delete"><a href="<?php echo admin_url( 'users.php?action=delete&user=' . $user->ID . '&_wpnonce=' . wp_create_nonce( 'bulk-users' ) ) ?>"><?php _e( 'Delete' ); ?></a></span>
```

### ⚫ XSS — `includes/user_management.php:240` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/user_management.php
+++ b/includes/user_management.php
@@ -240 +240 @@
+// FIX: esc_html( $groupname )   /* or esc_attr / wp_kses_post depending on context */
 echo $groupname." ".$details.'<br>' ;
```

### ⚫ XSS — `includes/user_management.php:321` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $user_ids)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/user_management.php
+++ b/includes/user_management.php
@@ -321 +321 @@
+// FIX: esc_html( $user_ids )   /* or esc_attr / wp_kses_post depending on context */
 <p><?php echo count( $user_ids ) .  ' ' . __( 'users amended', 'bbp-private-groups' ) ?></p>
```

### ⚫ XSS — `includes/user_management.php:353` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $user_ids)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/user_management.php
+++ b/includes/user_management.php
@@ -353 +353 @@
+// FIX: esc_html( $user_ids )   /* or esc_attr / wp_kses_post depending on context */
 <p><?php echo count( $user_ids ) .  ' ' . __( 'users amended', 'bbp-private-groups' ) ?></p>
```

### ⚫ XSS — `includes/user_management.php:166` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/user_management.php
+++ b/includes/user_management.php
@@ -166 +166 @@
+						// FIX: esc_html( $role )   /* or esc_attr / wp_kses_post depending on context */
 						<option value="<?php echo $role ?>"><?php echo $name ?></option>
```

### ⚫ XSS — `includes/user_management.php:265` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 3 engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/user_management.php
+++ b/includes/user_management.php
@@ -265 +265 @@
+											// FIX: esc_html( $role )   /* or esc_attr / wp_kses_post depending on context */
 											echo _x( ucfirst( $role ), 'bbp-private-groups' ) . '<br>';
```

---

```
======================================
Round Summary

Target:          bbp-private-groups
Version:         3.9.7
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      21  FalsePositives(x-verified): 11
Root Cause:      <a href="?page=bbp-private-group-settings&tab=group_name_settings" class="nav-ta
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
