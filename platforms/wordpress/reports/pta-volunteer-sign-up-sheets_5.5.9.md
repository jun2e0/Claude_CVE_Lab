# Vulnerability Scan Report — `pta-volunteer-sign-up-sheets` v5.5.9

- Generated: 2026-09-07 11:39:37Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `521589d541fbebd8c39316630d2547d0ca2ec74db5d99da6aa83c967eb29bca9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 6 |
| 🔶 axis_review | 1 |
| 🔵 inconclusive_authgated | 9 |
| ⚫ likely_false_positive | 6 |

## Findings (candidates / confirmed)

### 🟡 XSS — `classes/admin-email-volunteers-html.php:64` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/admin-email-volunteers-html.php
+++ b/classes/admin-email-volunteers-html.php
@@ -64 +64 @@
+// FIX: esc_html( $mail_message )   /* or esc_attr / wp_kses_post depending on context */
 <textarea name="message" rows="20" cols="100" ><?php echo $mail_message; ?></textarea>
```

### 🟡 XSS — `classes/class-pta_sus_admin.php:1120` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/class-pta_sus_admin.php
+++ b/classes/class-pta_sus_admin.php
@@ -1120 +1120 @@
+// FIX: esc_html( $removed_dates )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div class="error"><p><strong>'.__('You are trying to remove '._n('a date', 'dates', count($removed_dates), 'pta-volunteer-sign-up-sheets').' that people have already signed up for!<br/>
```

### 🟡 XSS — `classes/list-table.php:268` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/list-table.php
+++ b/classes/list-table.php
@@ -268 +268 @@
+// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div class="error"><p>'.sprintf(__("Error moving sheet# %d to trash.", 'pta-volunteer-sign-up-sheets'), $id).'</p></div>';
```

### 🟡 XSS — `classes/list-table.php:279` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/list-table.php
+++ b/classes/list-table.php
@@ -279 +279 @@
+// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div class="error"><p>'.sprintf(__("Error deleting sheet# %d.", 'pta-volunteer-sign-up-sheets'), $id).'</p></div>';
```

### 🟡 XSS — `classes/list-table.php:290` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/list-table.php
+++ b/classes/list-table.php
@@ -290 +290 @@
+// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div class="error"><p>'.sprintf(__("Error restoring sheet# %d.", 'pta-volunteer-sign-up-sheets'), $id).'</p></div>';
```

### 🟡 XSS — `classes/list-table.php:301` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/list-table.php
+++ b/classes/list-table.php
@@ -301 +301 @@
+// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div class="error"><p>'.sprintf(__("Error toggling visibility for sheet# %d.", 'pta-volunteer-sign-up-sheets'), $id).'</p></div>';
```

### 🔵 XSS — `classes/class-pta_sus_admin.php:809` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/class-pta_sus_admin.php
+++ b/classes/class-pta_sus_admin.php
@@ -809 +809 @@
+			// FIX: esc_html( $edit )   /* or esc_attr / wp_kses_post depending on context */
 			echo ($edit || $view_signups) ? '<h2>'.__('Sheet Details', 'pta-volunteer-sign-up-sheets').'</h2>' : '<h2>'.__('Sign-up Sheets ', 'pta-volunteer-sign-up-sheets').'
```

### 🔵 XSS — `classes/class-pta_sus_admin.php:1068` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classes/class-pta_sus_admin.php
+++ b/classes/class-pta_sus_admin.php
@@ -1068 +1068 @@
+					// FIX: esc_html( $results['message'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<div class="error"><p><strong>'.$results['message'].'</strong></p></div>';
```

### 🔵 XSS — `classes/class-pta_sus_admin.php:1153` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches printf, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/class-pta_sus_admin.php
+++ b/classes/class-pta_sus_admin.php
@@ -1153 +1153 @@
+									// FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
 									printf(__('The number of spots for task "%1$s" cannot be set below %2$d because it currently has %2$d %3$s signed up.  Please clear some spots first before updating this task.', 'pta-volunteer-sign-up-sheets'), esc_attr($_POST['task_title'][$i]), (int)$signup_count, $people);
```

### 🔵 XSS — `classes/class-pta_sus_admin.php:1407` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classes/class-pta_sus_admin.php
+++ b/classes/class-pta_sus_admin.php
@@ -1407 +1407 @@
+			// FIX: esc_html( $edit_tasks )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<div class="wrap pta_sus"><h2>'.( $edit_tasks || $moved ? __('Edit', 'pta-volunteer-sign-up-sheets') : __('ADD', 'pta-volunteer-sign-up-sheets')) . ' '.__('Tasks', 'pta-volunteer-sign-up-sheets').'</h2>';
```

### 🔵 XSS — `classes/class-pta_sus_admin.php:1421` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classes/class-pta_sus_admin.php
+++ b/classes/class-pta_sus_admin.php
@@ -1421 +1421 @@
+			// FIX: esc_html( $edit_tasks )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<div class="wrap pta_sus"><h2>'.($edit_tasks ? __('Edit', 'pta-volunteer-sign-up-sheets') : __('ADD', 'pta-volunteer-sign-up-sheets')) . ' '.__('Tasks', 'pta-volunteer-sign-up-sheets').'</h2>
```

### 🔵 XSS — `classes/class-pta_sus_options.php:41` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classes/class-pta_sus_options.php
+++ b/classes/class-pta_sus_options.php
@@ -41 +41 @@
+                // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
                 <a href="?page=<?php echo $this->settings_page_slug?>&tab=main_options" class="nav-tab <?php echo $active_tab == 'main_options' ? 'nav-tab-active' : ''; ?>"><?php _e('Main Settings', 'pta-volunteer-sign-up-sheets'); ?></a>
```

### 🔵 XSS — `classes/class-pta_sus_options.php:42` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classes/class-pta_sus_options.php
+++ b/classes/class-pta_sus_options.php
@@ -42 +42 @@
+                // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
                 <a href="?page=<?php echo $this->settings_page_slug?>&tab=email_options" class="nav-tab <?php echo $active_tab == 'email_options' ? 'nav-tab-active' : ''; ?>"><?php _e('Email Settings', 'pta-volunteer-sign-up-sheets'); ?></a>
```

### 🔵 XSS — `classes/class-pta_sus_options.php:43` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classes/class-pta_sus_options.php
+++ b/classes/class-pta_sus_options.php
@@ -43 +43 @@
+                // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
                 <a href="?page=<?php echo $this->settings_page_slug?>&tab=validation_options" class="nav-tab <?php echo $active_tab == 'validation_options' ? 'nav-tab-active' : ''; ?>"><?php _e('Validation Settings', 'pta-volunteer-sign-up-sheets'); ?></a>
```

### 🔵 XSS — `classes/class-pta_sus_options.php:44` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classes/class-pta_sus_options.php
+++ b/classes/class-pta_sus_options.php
@@ -44 +44 @@
+                // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
                 <a href="?page=<?php echo $this->settings_page_slug?>&tab=integration_options" class="nav-tab <?php echo $active_tab == 'integration_options' ? 'nav-tab-active' : ''; ?>"><?php _e('Integration Settings', 'pta-volunteer-sign-up-sheets'); ?></a>
```

### 🔶 XSS — `views/admin-add-edit-signup-form.php:54` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=date_format)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `classes/class-pta_sus_admin.php:757` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/class-pta_sus_admin.php
+++ b/classes/class-pta_sus_admin.php
@@ -757 +757 @@
+					// FIX: esc_html( $_GET['signup_id'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<div class="error"><p>'.sprintf( __('Error clearing spot (ID # %s)', 'pta-volunteer-sign-up-sheets'), esc_attr($_GET['signup_id']) ).'</p></div>';
```

### ⚫ XSS — `classes/class-pta_sus_admin.php:889` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/class-pta_sus_admin.php
+++ b/classes/class-pta_sus_admin.php
@@ -889 +889 @@
+            // FIX: esc_html( $signup )   /* or esc_attr / wp_kses_post depending on context */
             echo '<h2><span id="sheet_title">'.sprintf(__('Move Signup for: %s', 'pta-volunteer-sign-up-sheets'), esc_html($signup->firstname . ' ' . $signup->lastname . ' - ' . $task->title)).'</span></h2>';
```

### ⚫ XSS — `classes/class-pta_sus_admin.php:1306` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/class-pta_sus_admin.php
+++ b/classes/class-pta_sus_admin.php
@@ -1306 +1306 @@
+				// FIX: esc_html( $results['message'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<div class="error"><p><strong>'.wp_kses($results['message'], array('br' => array())).'</strong></p></div>';
```

### ⚫ XSS — `classes/class-pta_sus_admin.php:1415` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/class-pta_sus_admin.php
+++ b/classes/class-pta_sus_admin.php
@@ -1415 +1415 @@
+				// FIX: esc_html( $edit_tasks_url )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<a href="'.esc_url($edit_tasks_url).'" class="button-secondary">'.__('Edit Tasks', 'pta-volunteer-sign-up-sheets').'</a>';
```

### ⚫ XSS — `classes/class-pta_sus_admin.php:1429` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/class-pta_sus_admin.php
+++ b/classes/class-pta_sus_admin.php
@@ -1429 +1429 @@
+			// FIX: esc_html( $edit_tasks_url )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<a href="'.esc_url($edit_tasks_url).'" class="button-secondary">'.__('Edit Tasks', 'pta-volunteer-sign-up-sheets').'</a>
```

### ⚫ OPEN_REDIRECT — `pta-sus-global-functions.php:417` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pta-sus-global-functions.php
+++ b/pta-sus-global-functions.php
@@ -417 +417 @@
+	// FIX: wp_safe_redirect( wp_validate_redirect( $clean_url, home_url() ) )
 	wp_redirect(esc_url($clean_url));
```

---

```
======================================
Round Summary

Target:          pta-volunteer-sign-up-sheets
Version:         5.5.9
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      16  FalsePositives(x-verified): 6
Root Cause:      <textarea name="message" rows="20" cols="100" ><?php echo $mail_message; ?></tex
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
