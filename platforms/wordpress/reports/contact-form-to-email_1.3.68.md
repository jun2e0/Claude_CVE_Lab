# Vulnerability Scan Report — `contact-form-to-email` v1.3.68

- Generated: 2026-09-01 06:39:13Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ff148649c5eb9c250eed7e6acf24ba6abec76d0feea0d48926d51e41f78cf127`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 6 |
| 🟡 likely_true_positive_semgrep | 11 |
| 🔶 axis_review | 2 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 13 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 23 |

> Knowledge base has 56 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 XSS — `cp-admin-int-message-list.inc.php:320` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-message-list.inc.php
+++ b/cp-admin-int-message-list.inc.php
@@ -320 +320 @@
+      // FIX: esc_html( $_GET[$field] )   /* or esc_attr / wp_kses_post depending on context */
       echo '<option'.(!empty($_GET[$field]) && $_GET[$field]==($i<10?'0':'').$i.":00"?' selected':'').'>'.($i<10?'0':'').$i.":00</option>";
```

### 🟠 XSS — `cp-admin-int-message-list.inc.php:321` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-message-list.inc.php
+++ b/cp-admin-int-message-list.inc.php
@@ -321 +321 @@
+      // FIX: esc_html( $_GET[$field] )   /* or esc_attr / wp_kses_post depending on context */
       echo '<option'.(!empty($_GET[$field]) && $_GET[$field]==($i<10?'0':'').$i.":15"?' selected':'').'>'.($i<10?'0':'').$i.":15</option>";
```

### 🟠 XSS — `cp-admin-int-message-list.inc.php:322` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-message-list.inc.php
+++ b/cp-admin-int-message-list.inc.php
@@ -322 +322 @@
+      // FIX: esc_html( $_GET[$field] )   /* or esc_attr / wp_kses_post depending on context */
       echo '<option'.(!empty($_GET[$field]) && $_GET[$field]==($i<10?'0':'').$i.":30"?' selected':'').'>'.($i<10?'0':'').$i.":30</option>";
```

### 🟠 XSS — `cp-admin-int-message-list.inc.php:323` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-message-list.inc.php
+++ b/cp-admin-int-message-list.inc.php
@@ -323 +323 @@
+      // FIX: esc_html( $_GET[$field] )   /* or esc_attr / wp_kses_post depending on context */
       echo '<option'.(!empty($_GET[$field]) && $_GET[$field]==($i<10?'0':'').$i.":45"?' selected':'').'>'.($i<10?'0':'').$i.":45</option>";
```

### 🟠 XSS — `cp-admin-int-report.inc.php:195` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** auth
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-report.inc.php
+++ b/cp-admin-int-report.inc.php
@@ -195 +195 @@
+           // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
            <?php _e('Report of values for','contact-form-to-email'); ?>: <em><?php echo $this->get_form_field_label($_GET["field"],$form); ?></em>
```

### 🟠 XSS — `cp-admin-int.inc.php:183` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** auth
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int.inc.php
+++ b/cp-admin-int.inc.php
@@ -183 +183 @@
+               // FIX: esc_html( $_SERVER["HTTP_HOST"] )   /* or esc_attr / wp_kses_post depending on context */
                <em>http://<?php echo htmlentities($_SERVER["HTTP_HOST"]); ?></em> then use an email address like <em>admin@<?php echo str_replace('www.','',$_SERVER["HTTP_HOST"]); ?></em>, this will help to skip a lot of anti-spam restrictions.
```

### 🟡 XSS — `cp-admin-int-message-list.inc.php:195` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-message-list.inc.php
+++ b/cp-admin-int-message-list.inc.php
@@ -195 +195 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo paginate_links(  array(
```

### 🟡 XSS — `cp-admin-int-message-list.inc.php:233` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-message-list.inc.php
+++ b/cp-admin-int-message-list.inc.php
@@ -233 +233 @@
+// FIX: esc_html( $i )   /* or esc_attr / wp_kses_post depending on context */
 <td width="1%"  class="cpnopr"><input type="checkbox" name="c<?php echo $i-($current_page-1)*$records_per_page; ?>" value="<?php echo $events[$i]->id; ?>" /></td>
```

### 🟡 DESERIALIZE — `cp-admin-int-message-list.inc.php:238` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-message-list.inc.php
+++ b/cp-admin-int-message-list.inc.php
@@ -238 +238 @@
+// FIX: json_decode($posted_data) OR unserialize($posted_data, ['allowed_classes' => false])
 $posted_data = unserialize($events[$i]->posted_data);
```

### 🟡 XSS — `cp-admin-int-message-list.inc.php:244` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-message-list.inc.php
+++ b/cp-admin-int-message-list.inc.php
@@ -244 +244 @@
+// FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
 echo str_replace("\n","<br />",str_replace('<','&lt;',$data));
```

### 🟡 XSS — `cp-admin-int-message-list.inc.php:248` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-message-list.inc.php
+++ b/cp-admin-int-message-list.inc.php
@@ -248 +248 @@
+// FIX: esc_html( $events[$i] )   /* or esc_attr / wp_kses_post depending on context */
 <input class="button" type="button" name="caldelete_<?php echo $events[$i]->id; ?>" value="Delete" onclick="cp_deleteMessageItem(<?php echo $events[$i]->id; ?>);" />
```

### 🟡 DESERIALIZE — `cp-admin-int-report.inc.php:56` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-report.inc.php
+++ b/cp-admin-int-report.inc.php
@@ -56 +56 @@
+// FIX: json_decode($params) OR unserialize($params, ['allowed_classes' => false])
 $params = unserialize($item->posted_data);
```

### 🟡 XSS — `cp-admin-int-report.inc.php:149` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-report.inc.php
+++ b/cp-admin-int-report.inc.php
@@ -149 +149 @@
+// FIX: esc_html( $daily_messages )   /* or esc_attr / wp_kses_post depending on context */
 <canvas id="cardio1"  width="300" height="200" questions='[{"color":"#008ec2","values":[<?php echo $daily_messages; ?>]}]'></canvas>
```

### 🟡 XSS — `cp-admin-int-report.inc.php:162` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-report.inc.php
+++ b/cp-admin-int-report.inc.php
@@ -162 +162 @@
+// FIX: esc_html( $hourly_messages )   /* or esc_attr / wp_kses_post depending on context */
 <canvas id="cardio2"  width="312" height="200" questions='[{"color":"#008ec2","values":[<?php echo $hourly_messages; ?>]}]'></canvas>
```

### 🟡 XSS — `cp-admin-int-report.inc.php:212` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-report.inc.php
+++ b/cp-admin-int-report.inc.php
@@ -212 +212 @@
+// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 echo $value.' times: '.esc_html(strlen($item)>50?substr($item,1,50).'...':substr($item,1));
```

### 🟡 XSS — `cp-admin-int.inc.php:114` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int.inc.php
+++ b/cp-admin-int.inc.php
@@ -114 +114 @@
+// FIX: esc_html( $_SERVER["HTTP_HOST"] )   /* or esc_attr / wp_kses_post depending on context */
 * Email used as "from". Example: admin@<?php echo str_replace('www.','',$_SERVER["HTTP_HOST"]); ?>
```

### 🟡 SSRF — `cp-feedback.php:65` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/cp-feedback.php
+++ b/cp-feedback.php
@@ -65 +65 @@
+// FIX: wp_http_validate_url( $input ) + host allowlist before the request
 wp_remote_post(
```

### 🟢 XSS — `cp-main-class.inc.php:765` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/cp-main-class.inc.php
+++ b/cp-main-class.inc.php
@@ -765 +765 @@
+// FIX: esc_html( $custom_styles )   /* or esc_attr / wp_kses_post depending on context */
 echo $custom_styles;
```

### 🟢 XSS — `cp-main-class.inc.php:771` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/cp-main-class.inc.php
+++ b/cp-main-class.inc.php
@@ -771 +771 @@
+// FIX: esc_html( $custom_scripts )   /* or esc_attr / wp_kses_post depending on context */
 echo $custom_scripts;
```

### 🔵 XSS — `cp-admin-int-edit-booking.inc.php:43` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** auth, capability
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (auth, capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-edit-booking.inc.php
+++ b/cp-admin-int-edit-booking.inc.php
@@ -43 +43 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo $this->filter_content(array('id' => $this->item, 'prefill' => $_GET["edititem"])); ?>
```

### 🔵 OPTIONS_WRITE — `cp-admin-int-list.inc.php:129` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (auth, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-list.inc.php
+++ b/cp-admin-int-list.inc.php
@@ -129 +129 @@
-    update_option( 'CP_CFTE_LOAD_SCRIPTS', ($_GET["scr"]=="1"?"0":"1") );   
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
+    update_option( 'CP_CFTE_LOAD_SCRIPTS', ($_GET["scr"]=="1"?"0":"1") );
```

### 🔵 OPTIONS_WRITE — `cp-admin-int-list.inc.php:158` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (auth, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-list.inc.php
+++ b/cp-admin-int-list.inc.php
@@ -158 +158 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option( 'cp_cfte_rep_enable', sanitize_text_field($_POST["cp_cfte_rep_enable"]));
```

### 🔵 OPTIONS_WRITE — `cp-admin-int-list.inc.php:159` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (auth, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-list.inc.php
+++ b/cp-admin-int-list.inc.php
@@ -159 +159 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option( 'cp_cfte_rep_days', sanitize_text_field($_POST["cp_cfte_rep_days"]));
```

### 🔵 OPTIONS_WRITE — `cp-admin-int-list.inc.php:160` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (auth, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-list.inc.php
+++ b/cp-admin-int-list.inc.php
@@ -160 +160 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option( 'cp_cfte_rep_hour', sanitize_text_field($_POST["cp_cfte_rep_hour"]));
```

### 🔵 OPTIONS_WRITE — `cp-admin-int-list.inc.php:161` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (auth, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-list.inc.php
+++ b/cp-admin-int-list.inc.php
@@ -161 +161 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option( 'cp_cfte_rep_emails', sanitize_text_field($_POST["cp_cfte_rep_emails"]));
```

### 🔵 OPTIONS_WRITE — `cp-admin-int-list.inc.php:162` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (auth, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-list.inc.php
+++ b/cp-admin-int-list.inc.php
@@ -162 +162 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option( 'cp_cfte_fp_from_email', sanitize_text_field($_POST["cp_cfte_fp_from_email"]));
```

### 🔵 OPTIONS_WRITE — `cp-admin-int-list.inc.php:163` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (auth, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-list.inc.php
+++ b/cp-admin-int-list.inc.php
@@ -163 +163 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option( 'cp_cfte_rep_subject', sanitize_text_field($_POST["cp_cfte_rep_subject"]));
```

### 🔵 OPTIONS_WRITE — `cp-admin-int-list.inc.php:164` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (auth, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-list.inc.php
+++ b/cp-admin-int-list.inc.php
@@ -164 +164 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option( 'cp_cfte_rep_emailformat', sanitize_text_field($_POST["cp_cfte_rep_emailformat"]));
```

### 🔵 OPTIONS_WRITE — `cp-admin-int-list.inc.php:165` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (auth, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-list.inc.php
+++ b/cp-admin-int-list.inc.php
@@ -165 +165 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option( 'cp_cfte_rep_message', sanitize_text_field($_POST["cp_cfte_rep_message"]));
```

### 🔵 LFI — `cp-admin-int-message-list.inc.php:70` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (auth, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-message-list.inc.php
+++ b/cp-admin-int-message-list.inc.php
@@ -70 +70 @@
+    // FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
     if (($handle = fopen($_FILES['importfile']['tmp_name'], "r")) !== FALSE) {
```

### 🔵 OPTIONS_WRITE — `cp-main-class.inc.php:1147` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/cp-main-class.inc.php
+++ b/cp-main-class.inc.php
@@ -1147 +1147 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('CP_CFTE_JS', base64_encode($_POST["editionarea"]));
```

### 🔵 OPTIONS_WRITE — `cp-main-class.inc.php:1149` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/cp-main-class.inc.php
+++ b/cp-main-class.inc.php
@@ -1149 +1149 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('CP_CFTE_CSS', base64_encode($_POST["editionarea"]));
```

### ⚪ XSS — `cp-main-class.inc.php:1369` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/cp-main-class.inc.php
+++ b/cp-main-class.inc.php
@@ -1369 +1369 @@
+                // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
                 echo '"'.str_replace('"','""', $this->clean_csv_value($item[$i])).'",';
```

### 🔶 XSS — `cp-main-class.inc.php:765` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=CP_CFTE_CSS)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `cp-main-class.inc.php:771` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=CP_CFTE_JS)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SQLI — `cp-admin-int-list.inc.php:143` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-list.inc.php
+++ b/cp-admin-int-list.inc.php
@@ -143 +143 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query("ALTER TABLE {$tab} CHANGE {$name} {$name} {$type} COLLATE `{$target_charset}`");
```

### ⚫ FILE_UPLOAD — `cp-main-class.inc.php:912` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches wp_handle_upload, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/cp-main-class.inc.php
+++ b/cp-main-class.inc.php
@@ -912 +912 @@
+                // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
                 $movefile = wp_handle_upload( $_FILES[$item], array( 'test_form' => false ) );
```

### ⚫ SQLI — `cp-admin-int-list.inc.php:94` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-list.inc.php
+++ b/cp-admin-int-list.inc.php
@@ -94 +94 @@
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
     $wpdb->query( $wpdb->prepare( 'UPDATE `'.$wpdb->prefix.$this->table_items.'` SET form_name=%s WHERE id=%d', sanitize_text_field($_GET["name"]), $_GET['u'] ) );
```

### ⚫ SQLI — `cp-admin-int-list.inc.php:105` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-list.inc.php
+++ b/cp-admin-int-list.inc.php
@@ -105 +105 @@
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
     $wpdb->query( $wpdb->prepare( 'DELETE FROM `'.$wpdb->prefix.$this->table_items.'` WHERE id=%d', intval($_GET['d']) ) );
```

### ⚫ SQLI — `cp-admin-int-list.inc.php:115` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-list.inc.php
+++ b/cp-admin-int-list.inc.php
@@ -115 +115 @@
-    $myrows = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM ".$wpdb->prefix.$this->table_items." WHERE id=%d", $_GET['c'] ), ARRAY_A);    
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $myrows )   /* never interpolate raw */
+    $myrows = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM ".$wpdb->prefix.$this->table_items." WHERE id=%d", $_GET['c'] ), ARRAY_A);
```

### ⚫ SQLI — `cp-admin-int-message-list.inc.php:31` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-message-list.inc.php
+++ b/cp-admin-int-message-list.inc.php
@@ -31 +31 @@
-        $wpdb->query('DELETE FROM `'.$wpdb->prefix.$this->table_messages.'` WHERE id='.intval($_GET['c'.$i]));       
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
+        $wpdb->query('DELETE FROM `'.$wpdb->prefix.$this->table_messages.'` WHERE id='.intval($_GET['c'.$i]));
```

### ⚫ SQLI — `cp-admin-int-message-list.inc.php:56` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-message-list.inc.php
+++ b/cp-admin-int-message-list.inc.php
@@ -56 +56 @@
-    $wpdb->query( $wpdb->prepare( 'DELETE FROM `'.$wpdb->prefix.$this->table_messages.'` WHERE id=%d', intval($_GET['ld']) ) );       
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
+    $wpdb->query( $wpdb->prepare( 'DELETE FROM `'.$wpdb->prefix.$this->table_messages.'` WHERE id=%d', intval($_GET['ld']) ) );
```

### ⚫ XSS — `cp-admin-int-message-list.inc.php:125` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-message-list.inc.php
+++ b/cp-admin-int-message-list.inc.php
@@ -125 +125 @@
-    document.location = 'admin.php?page=<?php echo esc_js($this->menu_parameter); ?>&cal=<?php echo intval($_GET["cal"]); ?>&edititem='+id+'&r='+Math.random( );     
+    // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
+    document.location = 'admin.php?page=<?php echo esc_js($this->menu_parameter); ?>&cal=<?php echo intval($_GET["cal"]); ?>&edititem='+id+'&r='+Math.random( );
```

### ⚫ XSS — `cp-admin-int-message-list.inc.php:143` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-message-list.inc.php
+++ b/cp-admin-int-message-list.inc.php
@@ -143 +143 @@
+        // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
         document.location = 'admin.php?page=<?php echo esc_js($this->menu_parameter); ?>&cal=<?php echo intval($_GET["cal"]); ?>&rsave=<?php echo $nonce; ?>&list=1&del=all&r='+Math.random();
```

### ⚫ XSS — `cp-admin-int-message-list.inc.php:168` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-message-list.inc.php
+++ b/cp-admin-int-message-list.inc.php
@@ -168 +168 @@
- <nobr>Search for: <input autocomplete="off" type="text" name="search" value="<?php echo esc_attr( (!empty($_GET["search"]) ? $_GET["search"] : '') ); ?>" /> &nbsp; &nbsp; &nbsp;</nobr> 
+ // FIX: esc_html( $_GET["search"] )   /* or esc_attr / wp_kses_post depending on context */
+ <nobr>Search for: <input autocomplete="off" type="text" name="search" value="<?php echo esc_attr( (!empty($_GET["search"]) ? $_GET["search"] : '') ); ?>" /> &nbsp; &nbsp; &nbsp;</nobr>
```

### ⚫ XSS — `cp-admin-int-message-list.inc.php:169` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-message-list.inc.php
+++ b/cp-admin-int-message-list.inc.php
@@ -169 +169 @@
+ // FIX: esc_html( $_GET["dfrom"] )   /* or esc_attr / wp_kses_post depending on context */
  <nobr>From: <input autocomplete="off" type="text" id="dfrom" name="dfrom" style="width:100px;" value="<?php echo esc_attr(  (!empty($_GET["dfrom"]) ? $_GET["dfrom"] : '' ) ); ?>" /><?php cfte_get_time_field('tfrom');?>
```

### ⚫ XSS — `cp-admin-int-message-list.inc.php:171` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-message-list.inc.php
+++ b/cp-admin-int-message-list.inc.php
@@ -171 +171 @@
+ // FIX: esc_html( $_GET["dto"] )   /* or esc_attr / wp_kses_post depending on context */
  <nobr>To: <input type="text" id="dto" name="dto" value="<?php echo esc_attr( (!empty($_GET["dto"]) ? $_GET["dto"] : '') ); ?>" /><?php esc_html(cfte_get_time_field('tto')); ?>
```

### ⚫ XSS — `cp-admin-int-message-list.inc.php:215` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-message-list.inc.php
+++ b/cp-admin-int-message-list.inc.php
@@ -215 +215 @@
+ // FIX: esc_html( $_GET["cal"] )   /* or esc_attr / wp_kses_post depending on context */
  <input type="hidden" name="cal" value="<?php echo intval($_GET["cal"]); ?>" />
```

### ⚫ XSS — `cp-admin-int-report.inc.php:122` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-report.inc.php
+++ b/cp-admin-int-report.inc.php
@@ -122 +122 @@
+        // FIX: esc_html( $_GET["field"] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="field" value="<?php echo esc_attr($_GET["field"]); ?>" />
```

### ⚫ XSS — `cp-admin-int-report.inc.php:123` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-report.inc.php
+++ b/cp-admin-int-report.inc.php
@@ -123 +123 @@
+		// FIX: esc_html( $_GET["search"] )   /* or esc_attr / wp_kses_post depending on context */
 		<nobr><label>Search for:</label> <input type="text" name="search" value="<?php echo !empty($_GET["search"]) ? esc_attr($_GET["search"]) : '' ; ?>">&nbsp;&nbsp;</nobr>
```

### ⚫ XSS — `cp-admin-int-report.inc.php:124` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-report.inc.php
+++ b/cp-admin-int-report.inc.php
@@ -124 +124 @@
+		// FIX: esc_html( $_GET["dfrom"] )   /* or esc_attr / wp_kses_post depending on context */
 		<nobr><label>From:</label> <input autocomplete="off" type="text" id="dfrom" name="dfrom" value="<?php echo empty($_GET["dfrom"]) ? '' : esc_attr($_GET["dfrom"]); ?>" >&nbsp;&nbsp;</nobr>
```

### ⚫ XSS — `cp-admin-int-report.inc.php:125` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-report.inc.php
+++ b/cp-admin-int-report.inc.php
@@ -125 +125 @@
+		// FIX: esc_html( $_GET["dto"] )   /* or esc_attr / wp_kses_post depending on context */
 		<nobr><label>To:</label> <input autocomplete="off" type="text" id="dto" name="dto" value="<?php echo empty($_GET["dto"]) ? '' : esc_attr($_GET["dto"]); ?>" >&nbsp;&nbsp;</nobr>
```

### ⚫ XSS — `cp-admin-int-report.inc.php:179` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-report.inc.php
+++ b/cp-admin-int-report.inc.php
@@ -179 +179 @@
+         // FIX: esc_html( $_GET["search"] )   /* or esc_attr / wp_kses_post depending on context */
          <input type="hidden" name="search" value="<?php echo empty($_GET["search"]) ? '' : esc_attr($_GET["search"]); ?>" />
```

### ⚫ XSS — `cp-admin-int-report.inc.php:180` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-report.inc.php
+++ b/cp-admin-int-report.inc.php
@@ -180 +180 @@
+         // FIX: esc_html( $_GET["dfrom"] )   /* or esc_attr / wp_kses_post depending on context */
          <input type="hidden" name="dfrom" value="<?php echo empty($_GET["dfrom"]) ? '' : esc_attr($_GET["dfrom"]); ?>" />
```

### ⚫ XSS — `cp-admin-int-report.inc.php:181` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-report.inc.php
+++ b/cp-admin-int-report.inc.php
@@ -181 +181 @@
+         // FIX: esc_html( $_GET["dto"] )   /* or esc_attr / wp_kses_post depending on context */
          <input type="hidden" name="dto" value="<?php echo empty($_GET["dto"]) ? '' : esc_attr($_GET["dto"]); ?>" />
```

### ⚫ XSS — `cp-admin-int-report.inc.php:185` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-admin-int-report.inc.php
+++ b/cp-admin-int-report.inc.php
@@ -185 +185 @@
+                       // FIX: esc_html( $item )   /* or esc_attr / wp_kses_post depending on context */
                        echo '<option value="'.esc_attr($item).'"'.($_GET["field"]==$item?' selected':'').'>'.esc_html($this->get_form_field_label($item,$form)).'</option>';
```

### ⚫ XSS — `cp-publish-wizzard.inc.php:67` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp-publish-wizzard.inc.php
+++ b/cp-publish-wizzard.inc.php
@@ -67 +67 @@
+        // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
         <button class="button button-primary cpmvcontainer" type="button" id="nextBtn" onclick="window.open('?page=<?php echo $this->prefix; ?>&cal=<?php echo intval($this->get_param("cp_contactformtoemail_id")); ?>');">Edit the contact form settings</button>
```

### ⚫ XSS — `cp_admin_int_edition.inc.php:92` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cp_admin_int_edition.inc.php
+++ b/cp_admin_int_edition.inc.php
@@ -92 +92 @@
+// FIX: esc_html( $_GET["item"] )   /* or esc_attr / wp_kses_post depending on context */
 <input name="cfwpp_edit" type="hidden" value="<?php echo esc_attr(sanitize_text_field($_GET["item"])); ?>" />
```

---

```
======================================
Round Summary

Target:          contact-form-to-email
Version:         1.3.68
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      35  FalsePositives(x-verified): 23
Root Cause:      echo '<option'.(!empty($_GET[$field]) && $_GET[$field]==($i<10?'0':'').$i.":00"?
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
