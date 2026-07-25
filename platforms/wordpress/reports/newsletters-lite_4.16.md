# Vulnerability Scan Report — `newsletters-lite` v4.16

- Generated: 2026-07-25 05:55:44Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `32a047d5085805c3d89f3290aec7c9147ce8b9a896c5459a6ec5d80520f0d57d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 19 |
| 🟡 likely_true_positive_semgrep | 33 |
| 🟢 likely_true_positive_dataflow | 8 |
| 🔵 inconclusive_authgated | 22 |
| 🟣 authz_review | 4 |
| ⚪ needs_review | 22 |
| ⚫ likely_false_positive | 293 |

## Findings (candidates / confirmed)

### 🟠 SSRF — `includes/checkinit.php:439` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `curl_exec`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches curl_exec with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches curl_exec

**Suggested fix (diff):**

```diff
--- a/includes/checkinit.php
+++ b/includes/checkinit.php
@@ -439 +439 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = curl_exec($ch);
```

### 🟠 LFI — `models/theme.php:114` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches fopen with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [interprocedural (param $email)]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/models/theme.php
+++ b/models/theme.php
@@ -114 +114 @@
+                                    // FIX: use an allowlist; validate_file($fh) and restrict to a known base dir
                                     if ($fh = fopen($_FILES['upload']['tmp_name'], "r")) {
```

### 🟠 XSS — `vendors/wp_list_table/newsletter.php:418` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/vendors/wp_list_table/newsletter.php
+++ b/vendors/wp_list_table/newsletter.php
@@ -418 +418 @@
+	    			// FIX: esc_html( $_GET['list'] )   /* or esc_attr / wp_kses_post depending on context */
 	    			<option <?php echo (empty($_GET['list'])) ? 'selected="selected"' : ''; ?> value=""><?php _e('All Mailing Lists', 'wp-mailinglist'); ?></option>
```

### 🟠 XSS — `vendors/wp_list_table/newsletter.php:419` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/vendors/wp_list_table/newsletter.php
+++ b/vendors/wp_list_table/newsletter.php
@@ -419 +419 @@
+	    			// FIX: esc_html( $_GET['list'] )   /* or esc_attr / wp_kses_post depending on context */
 	    			<option <?php echo (!empty($_GET['list']) && $_GET['list'] == "none") ? 'selected="selected"' : ''; ?> value="none"><?php _e('No Mailing Lists', 'wp-mailinglist'); ?></option>
```

### 🟠 XSS — `vendors/wp_list_table/newsletter.php:427` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/vendors/wp_list_table/newsletter.php
+++ b/vendors/wp_list_table/newsletter.php
@@ -427 +427 @@
+		    		// FIX: esc_html( $_GET['sent'] )   /* or esc_attr / wp_kses_post depending on context */
 		    		<option <?php echo (empty($_GET['sent'])) ? 'selected="selected"' : ''; ?> value="all"><?php _e('All Status (Except Archived)', 'wp-mailinglist'); ?></option>
```

### 🟠 XSS — `vendors/wp_list_table/newsletter.php:428` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/vendors/wp_list_table/newsletter.php
+++ b/vendors/wp_list_table/newsletter.php
@@ -428 +428 @@
+	    			// FIX: esc_html( $_GET['sent'] )   /* or esc_attr / wp_kses_post depending on context */
 	    			<option <?php echo (!empty($_GET['sent']) && $_GET['sent'] == "draft") ? 'selected="selected"' : ''; ?> value="draft"><?php _e('Draft', 'wp-mailinglist'); ?></option>
```

### 🟠 XSS — `vendors/wp_list_table/newsletter.php:429` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/vendors/wp_list_table/newsletter.php
+++ b/vendors/wp_list_table/newsletter.php
@@ -429 +429 @@
+	    			// FIX: esc_html( $_GET['sent'] )   /* or esc_attr / wp_kses_post depending on context */
 	    			<option <?php echo (!empty($_GET['sent']) && $_GET['sent'] == "sent") ? 'selected="selected"' : ''; ?> value="sent"><?php _e('Sent', 'wp-mailinglist'); ?></option>
```

### 🟠 XSS — `vendors/wp_list_table/newsletter.php:430` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/vendors/wp_list_table/newsletter.php
+++ b/vendors/wp_list_table/newsletter.php
@@ -430 +430 @@
+	    			// FIX: esc_html( $_GET['sent'] )   /* or esc_attr / wp_kses_post depending on context */
 	    			<option <?php echo (!empty($_GET['sent']) && $_GET['sent'] == "archived") ? 'selected="selected"' : ''; ?> value="archived"><?php _e('Archived', 'wp-mailinglist'); ?></option>
```

### 🟠 XSS — `vendors/wp_list_table/newsletter.php:433` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/vendors/wp_list_table/newsletter.php
+++ b/vendors/wp_list_table/newsletter.php
@@ -433 +433 @@
+	    			// FIX: esc_html( $_GET['theme_id'] )   /* or esc_attr / wp_kses_post depending on context */
 	    			<option <?php echo (empty($_GET['theme_id'])) ? 'selected="selected"' : ''; ?> value=""><?php _e('All Templates', 'wp-mailinglist'); ?></option>
```

### 🟠 XSS — `views/admin/export-post.php:7` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/views/admin/export-post.php
+++ b/views/admin/export-post.php
@@ -7 +7 @@
+		// FIX: esc_html( $subscribers )   /* or esc_attr / wp_kses_post depending on context */
 		<p><?php echo sprintf(__('You are about to export <b>%d</b> subscribers from <b>%d</b> mailing lists with <b>%s</b> status.', 'wp-mailinglist'), count($subscribers), count($_POST['export_lists']), esc_html($_POST['export_status'])); ?></p>
```

### 🟠 XSS — `views/admin/metaboxes/send-submit.php:45` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/send-submit.php
+++ b/views/admin/metaboxes/send-submit.php
@@ -45 +45 @@
+				// FIX: esc_html( $_POST['from'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" id="from" name="from" value="<?php echo (!empty($_POST['from'])) ? esc_html_e($_POST['from']) : ''; ?>" />
```

### 🟠 XSS — `views/admin/metaboxes/send-submit.php:46` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/send-submit.php
+++ b/views/admin/metaboxes/send-submit.php
@@ -46 +46 @@
+				// FIX: esc_html( $_POST['fromname'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" id="fromname" name="fromname" value="<?php echo (!empty($_POST['fromname'])) ? esc_html_e($_POST['fromname']) : ''; ?>" />
```

### 🟠 XSS — `views/admin/metaboxes/send-submit.php:54` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/send-submit.php
+++ b/views/admin/metaboxes/send-submit.php
@@ -54 +54 @@
+					// FIX: esc_html( $_POST['from'] )   /* or esc_attr / wp_kses_post depending on context */
 					<abbr title="<?php echo (empty($_POST['from'])) ? esc_html_e($this -> get_option('smtpfrom')) : esc_html_e($_POST['from']); ?>"><?php echo (empty($_POST['fromname'])) ? esc_html_e($this -> get_option('smtpfromname')) :  esc_html_e($_POST['fromname']); ?></abbr>
```

### 🟠 XSS — `views/admin/metaboxes/send-submit.php:63` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/send-submit.php
+++ b/views/admin/metaboxes/send-submit.php
@@ -63 +63 @@
+                        // FIX: esc_html( $_POST['fromname'] )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="text" name="smtpfromname" value="<?php echo (empty($_POST['fromname'])) ? __($this -> get_option('smtpfromname')) : esc_html_e($_POST['fromname']); ?>" id="smtpfromname" />
```

### 🟠 XSS — `views/admin/metaboxes/send-submit.php:67` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/send-submit.php
+++ b/views/admin/metaboxes/send-submit.php
@@ -67 +67 @@
+                        // FIX: esc_html( $_POST['from'] )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="text" name="smtpfrom" value="<?php echo (empty($_POST['from'])) ? __($this -> get_option('smtpfrom')) : esc_html_e($_POST['from']); ?>" id="smtpfrom" />
```

### 🟠 XSS — `wp-mailinglist-plugin.php:3935` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist-plugin.php
+++ b/wp-mailinglist-plugin.php
@@ -3935 +3935 @@
+// FIX: esc_html( $score )   /* or esc_attr / wp_kses_post depending on context */
 <p><?php echo sprintf(__('The spam score is %s out of 10 for this email', 'wp-mailinglist'), $score); ?></p>
```

### 🟠 SQLI — `wp-mailinglist-plugin.php:5328` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches wpdb->get_results with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist-plugin.php
+++ b/wp-mailinglist-plugin.php
@@ -5328 +5328 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $subscribers )   /* never interpolate raw */
 $subscribers = $wpdb -> get_results($query);
```

### 🟠 XSS — `wp-mailinglist-plugin.php:5348` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist-plugin.php
+++ b/wp-mailinglist-plugin.php
@@ -5348 +5348 @@
+// FIX: esc_html( $subscribercount )   /* or esc_attr / wp_kses_post depending on context */
 echo '<p><a href="" onclick="jQuery.colorbox({width:\'80%\', height:\'80%\', title:\'' . __('Selected Subscribers', 'wp-mailinglist') . '\', href:\'' . admin_url('admin-ajax.php?action=newsletters_subscribercountdisplay&security=' . wp_create_nonce('subscribercountdisplay')) . '\'}); return false;"><i class="fa fa-eye"></i> ' . $subscribercount . ' ' . __('emails total', 'wp-mailinglist') . '</a></p>';
```

### 🟠 XSS — `wp-mailinglist-plugin.php:8828` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** auth
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist-plugin.php
+++ b/wp-mailinglist-plugin.php
@@ -8828 +8828 @@
+							// FIX: esc_html( $placeholder )   /* or esc_attr / wp_kses_post depending on context */
 							echo '<textarea' . $placeholder . ' class="form-control ' . $this -> pre . ' ' . $this -> pre . 'textarea' . ((!empty($Subscriber -> errors[$field -> slug])) ? ' newsletters_fielderror' : '') . '" id="' . $this -> pre . '-' . $optinid . '' . $field -> slug . '" ' . $Html -> tabindex($optinid) . ' rows="4" name="' . $fieldname . '">' . strip_tags($fieldvalue) . '</textarea>';
```

### 🟡 DESERIALIZE — `models/subscriber.php:1202` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/models/subscriber.php
+++ b/models/subscriber.php
@@ -1202 +1202 @@
+// FIX: json_decode($data[$field -> slug]) OR unserialize($data[$field -> slug], ['allowed_classes' => false])
 $data[$field -> slug] = maybe_unserialize($data[$field -> slug]);
```

### 🟡 SQLI — `vendors/wp_list_table/newsletter.php:92` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/vendors/wp_list_table/newsletter.php
+++ b/vendors/wp_list_table/newsletter.php
@@ -92 +92 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 $result = $wpdb -> get_results($sql, 'ARRAY_A');
```

### 🟡 DESERIALIZE — `views/admin/queues/index.php:301` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/views/admin/queues/index.php
+++ b/views/admin/queues/index.php
@@ -301 +301 @@
+// FIX: json_decode($data['attachments']) OR unserialize($data['attachments'], ['allowed_classes' => false])
 <?php $data['attachments'] = maybe_unserialize($data['attachments']); ?>
```

### 🟡 DESERIALIZE — `wp-mailinglist-api.php:89` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist-api.php
+++ b/wp-mailinglist-api.php
@@ -89 +89 @@
+// FIX: json_decode($mailinglists) OR unserialize($mailinglists, ['allowed_classes' => false])
 $mailinglists = maybe_unserialize($history -> mailinglists);
```

### 🟡 SQLI — `wp-mailinglist-api.php:206` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist-api.php
+++ b/wp-mailinglist-api.php
@@ -206 +206 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $subscribers )   /* never interpolate raw */
 $subscribers = $wpdb -> get_results($query);
```

### 🟡 SQLI — `wp-mailinglist-plugin.php:1627` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist-plugin.php
+++ b/wp-mailinglist-plugin.php
@@ -1627 +1627 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $records )   /* never interpolate raw */
 $records = $wpdb -> get_results($query);
```

### 🟡 SQLI — `wp-mailinglist-plugin.php:1642` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist-plugin.php
+++ b/wp-mailinglist-plugin.php
@@ -1642 +1642 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $records )   /* never interpolate raw */
 $records = $wpdb -> get_results($query);
```

### 🟡 SQLI — `wp-mailinglist-plugin.php:1657` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist-plugin.php
+++ b/wp-mailinglist-plugin.php
@@ -1657 +1657 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $records )   /* never interpolate raw */
 $records = $wpdb -> get_results($query);
```

### 🟡 SQLI — `wp-mailinglist-plugin.php:1672` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist-plugin.php
+++ b/wp-mailinglist-plugin.php
@@ -1672 +1672 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $records )   /* never interpolate raw */
 $records = $wpdb -> get_results($query);
```

### 🟡 SQLI — `wp-mailinglist-plugin.php:1687` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist-plugin.php
+++ b/wp-mailinglist-plugin.php
@@ -1687 +1687 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $records )   /* never interpolate raw */
 $records = $wpdb -> get_results($query);
```

### 🟡 SQLI — `wp-mailinglist-plugin.php:1788` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist-plugin.php
+++ b/wp-mailinglist-plugin.php
@@ -1788 +1788 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $records )   /* never interpolate raw */
 $records = $wpdb -> get_results($query);
```

### 🟡 SQLI — `wp-mailinglist-plugin.php:1803` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist-plugin.php
+++ b/wp-mailinglist-plugin.php
@@ -1803 +1803 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $records )   /* never interpolate raw */
 $records = $wpdb -> get_results($query);
```

### 🟡 SQLI — `wp-mailinglist-plugin.php:1818` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist-plugin.php
+++ b/wp-mailinglist-plugin.php
@@ -1818 +1818 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $records )   /* never interpolate raw */
 $records = $wpdb -> get_results($query);
```

### 🟡 SQLI — `wp-mailinglist-plugin.php:1833` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist-plugin.php
+++ b/wp-mailinglist-plugin.php
@@ -1833 +1833 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $records )   /* never interpolate raw */
 $records = $wpdb -> get_results($query);
```

### 🟡 SQLI — `wp-mailinglist-plugin.php:1848` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist-plugin.php
+++ b/wp-mailinglist-plugin.php
@@ -1848 +1848 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $records )   /* never interpolate raw */
 $records = $wpdb -> get_results($query);
```

### 🟡 SQLI — `wp-mailinglist-plugin.php:1938` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist-plugin.php
+++ b/wp-mailinglist-plugin.php
@@ -1938 +1938 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $records )   /* never interpolate raw */
 $records = $wpdb -> get_results($query);
```

### 🟡 SQLI — `wp-mailinglist-plugin.php:1953` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist-plugin.php
+++ b/wp-mailinglist-plugin.php
@@ -1953 +1953 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $records )   /* never interpolate raw */
 $records = $wpdb -> get_results($query);
```

### 🟡 SQLI — `wp-mailinglist-plugin.php:1968` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist-plugin.php
+++ b/wp-mailinglist-plugin.php
@@ -1968 +1968 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $records )   /* never interpolate raw */
 $records = $wpdb -> get_results($query);
```

### 🟡 SQLI — `wp-mailinglist-plugin.php:1983` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist-plugin.php
+++ b/wp-mailinglist-plugin.php
@@ -1983 +1983 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $records )   /* never interpolate raw */
 $records = $wpdb -> get_results($query);
```

### 🟡 SQLI — `wp-mailinglist-plugin.php:1998` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist-plugin.php
+++ b/wp-mailinglist-plugin.php
@@ -1998 +1998 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $records )   /* never interpolate raw */
 $records = $wpdb -> get_results($query);
```

### 🟡 SQLI — `wp-mailinglist-plugin.php:2013` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist-plugin.php
+++ b/wp-mailinglist-plugin.php
@@ -2013 +2013 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $records )   /* never interpolate raw */
 $records = $wpdb -> get_results($query);
```

### 🟡 LFI — `wp-mailinglist-plugin.php:2566` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist-plugin.php
+++ b/wp-mailinglist-plugin.php
@@ -2566 +2566 @@
+// FIX: use an allowlist; validate_file($fp) and restrict to a known base dir
 if ($fp = fopen($exportfilefull, "a")) {
```

### 🟡 SQLI — `wp-mailinglist-plugin.php:5475` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist-plugin.php
+++ b/wp-mailinglist-plugin.php
@@ -5475 +5475 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $subscribers )   /* never interpolate raw */
 $subscribers = $wpdb -> get_results($query);
```

### 🟡 SQLI — `wp-mailinglist-plugin.php:7197` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist-plugin.php
+++ b/wp-mailinglist-plugin.php
@@ -7197 +7197 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $list )   /* never interpolate raw */
 $list = $wpdb -> get_row($listquery);
```

### 🟡 XSS — `wp-mailinglist.php:1640` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist.php
+++ b/wp-mailinglist.php
@@ -1640 +1640 @@
+// FIX: esc_html( $fh )   /* or esc_attr / wp_kses_post depending on context */
 print fread( $fh, 1024 * 8 );
```

### 🟡 SQLI — `wp-mailinglist.php:4078` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist.php
+++ b/wp-mailinglist.php
@@ -4078 +4078 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $mlnlist )   /* never interpolate raw */
 if ($mlnlist = $wpdb -> get_results($querymalnlist)) {
```

### 🟡 SQLI — `wp-mailinglist.php:4101` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist.php
+++ b/wp-mailinglist.php
@@ -4101 +4101 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $subscribers )   /* never interpolate raw */
 $subscribers = $wpdb->get_results($query);
```

### 🟡 SQLI — `wp-mailinglist.php:6442` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist.php
+++ b/wp-mailinglist.php
@@ -6442 +6442 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $ae )   /* never interpolate raw */
 if ($ae = $wpdb -> get_row($query)) {
```

### 🟡 SQLI — `wp-mailinglist.php:6451` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist.php
+++ b/wp-mailinglist.php
@@ -6451 +6451 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $history )   /* never interpolate raw */
 $history = $wpdb -> get_row($query);
```

### 🟡 LFI — `wp-mailinglist.php:9360` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist.php
+++ b/wp-mailinglist.php
@@ -9360 +9360 @@
+// FIX: use an allowlist; validate_file($fh) and restrict to a known base dir
 if ($fh = fopen($exportfull, "w")) {
```

### 🟡 DESERIALIZE — `wp-mailinglist.php:9385` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist.php
+++ b/wp-mailinglist.php
@@ -9385 +9385 @@
+// FIX: json_decode($lists) OR unserialize($lists, ['allowed_classes' => false])
 if ($lists = maybe_unserialize($email -> mailinglists)) {
```

### 🟡 LFI — `wp-mailinglist.php:9718` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist.php
+++ b/wp-mailinglist.php
@@ -9718 +9718 @@
+// FIX: use an allowlist; validate_file($fh) and restrict to a known base dir
 if ($fh = fopen($exportfull, "w")) {
```

### 🟡 SQLI — `wp-mailinglist.php:10282` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist.php
+++ b/wp-mailinglist.php
@@ -10282 +10282 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $field )   /* never interpolate raw */
 if ($field = $wpdb -> get_row($fieldquery)) {
```

### 🟢 SQLI — `models/fields_list.php:249` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $list_id)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/models/fields_list.php
+++ b/models/fields_list.php
@@ -249 +249 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $fieldslists )   /* never interpolate raw */
 if ($fieldslists = $wpdb -> get_results($query)) {
```

### 🟢 SQLI — `models/fields_list.php:292` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $list_id)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/models/fields_list.php
+++ b/models/fields_list.php
@@ -292 +292 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $fieldslists )   /* never interpolate raw */
 $fieldslists = $wpdb -> get_results($query);
```

### 🟢 SQLI — `wp-mailinglist-plugin.php:5118` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [second-order stored->read]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist-plugin.php
+++ b/wp-mailinglist-plugin.php
@@ -5118 +5118 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $total_subscribers )   /* never interpolate raw */
 $total_subscribers = (!empty($subscribercount_query)) ? (count($wpdb -> get_results($subscribercount_query))) : 0;
```

### 🟢 SQLI — `wp-mailinglist-plugin.php:5130` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [second-order stored->read]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist-plugin.php
+++ b/wp-mailinglist-plugin.php
@@ -5130 +5130 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $subscribers_only )   /* never interpolate raw */
 $subscribers_only = $wpdb -> get_results($subscribercount_query);
```

### 🟢 XSS — `wp-mailinglist-plugin.php:5183` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist-plugin.php
+++ b/wp-mailinglist-plugin.php
@@ -5183 +5183 @@
+// FIX: esc_html( $realstart )   /* or esc_attr / wp_kses_post depending on context */
 <p><?php echo sprintf(__('Showing %s - %s of %s subscribers', 'wp-mailinglist'), $realstart, $realend, $total_subscribers); ?></p>
```

### 🟢 LFI — `wp-mailinglist-plugin.php:14054` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $template_content); second-order stored->read]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist-plugin.php
+++ b/wp-mailinglist-plugin.php
@@ -14054 +14054 @@
+// FIX: use an allowlist; validate_file($filefull) and restrict to a known base dir
 include($filefull);
```

### 🟢 XSS — `wp-mailinglist-plugin.php:14067` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $template_content); second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist-plugin.php
+++ b/wp-mailinglist-plugin.php
@@ -14067 +14067 @@
+// FIX: esc_html( $filefull )   /* or esc_attr / wp_kses_post depending on context */
 echo sprintf(__('Rendering of %s has failed!', 'wp-mailinglist'), '"' . $filefull . '"');
```

### 🟢 LFI — `wp-mailinglist-plugin.php:14111` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [second-order stored->read]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist-plugin.php
+++ b/wp-mailinglist-plugin.php
@@ -14111 +14111 @@
+// FIX: use an allowlist; validate_file($functions_path_original) and restrict to a known base dir
 require_once($functions_path_original);
```

### 🔵 XSS — `views/admin/forms/index.php:8` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/views/admin/forms/index.php
+++ b/views/admin/forms/index.php
@@ -8 +8 @@
+			// FIX: esc_html( $_GET['showall'] )   /* or esc_attr / wp_kses_post depending on context */
 			<li><?php echo (empty($_GET['showall'])) ? (!empty($paginate) ? $paginate -> allcount : '') : (!empty($forms) ? count($forms) : 0 );  ?> <?php _e('forms', 'wp-mailinglist'); ?> |</li>
```

### 🔵 XSS — `views/admin/forms/save.php:165` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/views/admin/forms/save.php
+++ b/views/admin/forms/save.php
@@ -165 +165 @@
+						// FIX: esc_html( $_POST['ishistory'] )   /* or esc_attr / wp_kses_post depending on context */
 						<div id="edit-slug-box" class="hide-if-no-js" style="display:<?php echo (!empty($_POST['ishistory'])) ? 'block' : 'none'; ?>;">
```

### 🔵 XSS — `views/admin/import-export.php:192` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/views/admin/import-export.php
+++ b/views/admin/import-export.php
@@ -192 +192 @@
-				<div id="csvdiv" style="display:<?php echo (empty($_POST['filetype']) || (!empty($_POST['filetype']) && $_POST['filetype'] == "csv")) ? 'block' : 'none'; ?>;">		
+				// FIX: esc_html( $_POST['filetype'] )   /* or esc_attr / wp_kses_post depending on context */
+				<div id="csvdiv" style="display:<?php echo (empty($_POST['filetype']) || (!empty($_POST['filetype']) && $_POST['filetype'] == "csv")) ? 'block' : 'none'; ?>;">
```

### 🔵 XSS — `views/admin/import-export.php:209` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/views/admin/import-export.php
+++ b/views/admin/import-export.php
@@ -209 +209 @@
+										// FIX: esc_html( $_POST['fields'] )   /* or esc_attr / wp_kses_post depending on context */
 										<th style="padding:15px 0;"><label><input <?php if(!empty($_POST['fields'])) {echo $fieldemailcheck = ($_POST['fields']['mailinglists'] == "Y") ? 'checked="checked"' : ''; } ?> onclick="jQuery('#mailinglistscolumn').toggle();" type="checkbox" name="fields[mailinglists]" value="Y" /> <?php _e('Mailing List/s', 'wp-mailinglist'); ?></label></th>
```

### 🔵 XSS — `views/admin/import-export.php:211` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/views/admin/import-export.php
+++ b/views/admin/import-export.php
@@ -211 +211 @@
+											// FIX: esc_html( $_POST['fields'] )   /* or esc_attr / wp_kses_post depending on context */
 											<span id="mailinglistscolumn" style="display:<?php if(!empty($_POST['fields'])) { echo $fieldemaildisplay = ($_POST['fields']['mailinglists'] == "Y") ? 'block' : 'none'; } ?>;">
```

### 🔵 XSS — `views/admin/import-export.php:226` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/views/admin/import-export.php
+++ b/views/admin/import-export.php
@@ -226 +226 @@
+				// FIX: esc_html( $_POST['filetype'] )   /* or esc_attr / wp_kses_post depending on context */
 				<div id="macdiv" style="display:<?php echo (!empty($_POST['filetype']) && $_POST['filetype'] == "mac") ? 'block' : 'none'; ?>;">
```

### 🔵 LFI — `views/admin/import-export.php:262` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/views/admin/import-export.php
+++ b/views/admin/import-export.php
@@ -262 +262 @@
+								// FIX: use an allowlist; validate_file($_POST['activation']) and restrict to a known base dir
 								<label><input onclick="jQuery('#activation_div').show();" <?php echo (!empty($_POST['activation']) && $_POST['activation'] == "Y") ? 'checked="checked"' : ''; ?> type="radio" name="activation" value="Y" id="activation_Y" /> <?php esc_html_e('Yes, require activation', 'wp-mailinglist'); ?></label>
```

### 🔵 XSS — `views/admin/import-export.php:270` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/views/admin/import-export.php
+++ b/views/admin/import-export.php
@@ -270 +270 @@
-				<div id="activation_div" style="display:<?php echo (!empty($_POST['activation']) && $_POST['activation'] == "Y") ? 'block' : 'none'; ?>;">			
+				// FIX: esc_html( $_POST['activation'] )   /* or esc_attr / wp_kses_post depending on context */
+				<div id="activation_div" style="display:<?php echo (!empty($_POST['activation']) && $_POST['activation'] == "Y") ? 'block' : 'none'; ?>;">
```

### 🔵 XSS — `views/admin/import-export.php:389` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/views/admin/import-export.php
+++ b/views/admin/import-export.php
@@ -389 +389 @@
+		                		// FIX: esc_html( $_POST['export_purpose'] )   /* or esc_attr / wp_kses_post depending on context */
 		                		<label><input <?php echo (empty($_POST['export_purpose']) || (!empty($_POST['export_purpose']) && $_POST['export_purpose'] == "newsletters")) ? 'checked="checked"' : ''; ?> type="radio" name="export_purpose" value="newsletters" id="export_purpose_newsletters" /> <?php _e('Tribulant Newsletter plugin', 'wp-mailinglist'); ?></label>
```

### 🔵 XSS — `views/admin/import-export.php:466` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/views/admin/import-export.php
+++ b/views/admin/import-export.php
@@ -466 +466 @@
+				// FIX: esc_html( $_POST['filetype'] )   /* or esc_attr / wp_kses_post depending on context */
 				<div id="macdiv" style="display:<?php echo (!empty($_POST['filetype']) && $_POST['filetype'] == "mac") ? 'block' : 'none'; ?>;">
```

### 🔵 XSS — `views/admin/import-export.php:469` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/views/admin/import-export.php
+++ b/views/admin/import-export.php
@@ -469 +469 @@
-				<div id="activation_div" style="display:<?php echo (!empty($_POST['activation']) && $_POST['activation'] == "Y") ? 'block' : 'none'; ?>;">			
+				// FIX: esc_html( $_POST['activation'] )   /* or esc_attr / wp_kses_post depending on context */
+				<div id="activation_div" style="display:<?php echo (!empty($_POST['activation']) && $_POST['activation'] == "Y") ? 'block' : 'none'; ?>;">
```

### 🔵 XSS — `views/admin/metaboxes/block-editor/mailinglists.php:152` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/block-editor/mailinglists.php
+++ b/views/admin/metaboxes/block-editor/mailinglists.php
@@ -152 +152 @@
+	                // FIX: esc_html( $newsletters_dofieldsconditions )   /* or esc_attr / wp_kses_post depending on context */
 	                <div id="fieldsconditions" style="display:<?php echo (!empty($newsletters_dofieldsconditions) && !empty($_POST['conditions'])) ? 'block' : 'none'; ?>;">
```

### 🔵 XSS — `views/admin/metaboxes/send-mailinglists.php:67` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/send-mailinglists.php
+++ b/views/admin/metaboxes/send-mailinglists.php
@@ -67 +67 @@
+	        	// FIX: esc_html( $_POST['daterange'] )   /* or esc_attr / wp_kses_post depending on context */
 	        	<div id="daterange_div" style="display:<?php echo (!empty($_POST['daterange']) && $_POST['daterange'] == "Y") ? 'block' : 'none'; ?>;">
```

### 🔵 XSS — `views/admin/metaboxes/send-mailinglists.php:94` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/send-mailinglists.php
+++ b/views/admin/metaboxes/send-mailinglists.php
@@ -94 +94 @@
+		        	// FIX: esc_html( $_POST['countries'] )   /* or esc_attr / wp_kses_post depending on context */
 		        	<div id="countries_div" style="display:<?php echo (!empty($_POST['countries'])) ? 'block' : 'none'; ?>;">
```

### 🔵 XSS — `views/admin/metaboxes/send-mailinglists.php:137` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/send-mailinglists.php
+++ b/views/admin/metaboxes/send-mailinglists.php
@@ -137 +137 @@
+	                // FIX: esc_html( $_POST['dofieldsconditions'] )   /* or esc_attr / wp_kses_post depending on context */
 	                <div id="fieldsconditions" style="display:<?php echo (!empty($_POST['dofieldsconditions']) && !empty($_POST['conditions'])) ? 'block' : 'none'; ?>;">
```

### 🔵 XSS — `views/admin/orders/index.php:7` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/views/admin/orders/index.php
+++ b/views/admin/orders/index.php
@@ -7 +7 @@
+            // FIX: esc_html( $_GET['showall'] )   /* or esc_attr / wp_kses_post depending on context */
             <li><?php echo (empty($_GET['showall'])) ? (!empty($paginate) ? $paginate -> allcount : '') : count($orders);  ?> <?php _e('subscription orders', 'wp-mailinglist'); ?> |</li>
```

### 🔵 XSS — `views/admin/send%20copy.php:60` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/views/admin/send%20copy.php
+++ b/views/admin/send%20copy.php
@@ -60 +60 @@
+						// FIX: esc_html( $_POST['ishistory'] )   /* or esc_attr / wp_kses_post depending on context */
 						<div id="edit-slug-box" class="hide-if-no-js" style="display:<?php echo (!empty($_POST['ishistory'])) ? 'block' : 'none'; ?>;">
```

### 🔵 XSS — `views/admin/send.php:96` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/views/admin/send.php
+++ b/views/admin/send.php
@@ -96 +96 @@
+						// FIX: esc_html( $_POST['ishistory'] )   /* or esc_attr / wp_kses_post depending on context */
 						<div id="edit-slug-box" class="hide-if-no-js" style="display:<?php echo (!empty($_POST['ishistory'])) ? 'block' : 'none'; ?>;">
```

### 🔵 XSS — `views/admin/themes/loop.php:261` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/views/admin/themes/loop.php
+++ b/views/admin/themes/loop.php
@@ -261 +261 @@
+                        // FIX: esc_html( $_COOKIE[ $this->pre . 'themesperpage' ] )   /* or esc_attr / wp_kses_post depending on context */
                         <option <?php echo ( ! empty( $_COOKIE[ $this->pre . 'themesperpage' ] ) && $_COOKIE[ $this->pre . 'themesperpage' ] == $p ) ? 'selected="selected"' : ''; ?>
```

### 🔵 XSS — `wp-mailinglist-plugin.php:4208` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches die/exit, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist-plugin.php
+++ b/wp-mailinglist-plugin.php
@@ -4208 +4208 @@
+	    	// FIX: esc_html( $_POST['content'] )   /* or esc_attr / wp_kses_post depending on context */
 	    	if (empty($_POST['content'])) { exit(); }
```

### 🔵 XSS — `wp-mailinglist-plugin.php:4209` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches die/exit, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist-plugin.php
+++ b/wp-mailinglist-plugin.php
@@ -4209 +4209 @@
+	    	// FIX: esc_html( $_POST['subject'] )   /* or esc_attr / wp_kses_post depending on context */
 	    	if (empty($_POST['subject']) || $_POST['subject'] == __('Enter email subject here', 'wp-mailinglist')) { exit(); }
```

### 🔵 FILE_UPLOAD — `wp-mailinglist.php:10526` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches move_uploaded_file, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist.php
+++ b/wp-mailinglist.php
@@ -10526 +10526 @@
+                                                    // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
                                                     if (move_uploaded_file($_FILES['tracking_image_file']['tmp_name'], $tracking_image_full)) {
```

### ⚪ SQLI — `models/mailinglist.php:278` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/mailinglist.php
+++ b/models/mailinglist.php
@@ -278 +278 @@
+		        // FIX: $wpdb->prepare( "... WHERE col = %s", $lists )   /* never interpolate raw */
 		        $lists = $wpdb -> get_results($query);
```

### ⚪ SQLI — `models/mailinglist.php:367` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/models/mailinglist.php
+++ b/models/mailinglist.php
@@ -367 +367 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $lists )   /* never interpolate raw */
 			if ($lists = $wpdb -> get_results($query)) {
```

### ⚪ LFI — `vendors/mailapis/mandrill/Mandrill.php:142` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/vendors/mailapis/mandrill/Mandrill.php
+++ b/vendors/mailapis/mandrill/Mandrill.php
@@ -142 +142 @@
+                // FIX: use an allowlist; validate_file($apikey) and restrict to a known base dir
                 $apikey = trim(file_get_contents($path));
```

### ⚪ XSS — `views/admin/autoresponders/index.php:31` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/admin/autoresponders/index.php
+++ b/views/admin/autoresponders/index.php
@@ -31 +31 @@
+            // FIX: esc_html( $_GET['showall'] )   /* or esc_attr / wp_kses_post depending on context */
             <li><?php echo (empty($_GET['showall'])) ? (!empty($paginate) ? (is_array($paginate -> allcount) ? $paginate -> allcount : '') : '') : (isset($autoresponders) && (is_array($autoresponders)) ?   count($autoresponders) : 0); ?> <?php _e('autoresponders', 'wp-mailinglist'); ?> |</li>
```

### ⚪ XSS — `views/admin/autoresponders/loop.php:265` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/admin/autoresponders/loop.php
+++ b/views/admin/autoresponders/loop.php
@@ -265 +265 @@
+							// FIX: esc_html( $_COOKIE[$this -> pre . 'autorespondersperpage'] )   /* or esc_attr / wp_kses_post depending on context */
 							<option selected="selected" value="<?php echo $_COOKIE[$this -> pre . 'autorespondersperpage']; ?>"><?php echo $_COOKIE[$this -> pre . 'autorespondersperpage']; ?></option>
```

### ⚪ XSS — `views/admin/import-post.php:68` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/admin/import-post.php
+++ b/views/admin/import-post.php
@@ -68 +68 @@
+            // FIX: esc_html( $_POST['import_preventbu'] )   /* or esc_attr / wp_kses_post depending on context */
             var import_preventbu = "<?php echo !empty($_POST['import_preventbu']) ? 'Y' : 'N'; ?>";
```

### ⚪ XSS — `views/admin/import-post.php:69` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/admin/import-post.php
+++ b/views/admin/import-post.php
@@ -69 +69 @@
+            // FIX: esc_html( $_POST['import_overwrite'] )   /* or esc_attr / wp_kses_post depending on context */
             var import_overwrite = "<?php echo !empty($_POST['import_overwrite']) ? 'Y' : 'N'; ?>";
```

### ⚪ XSS — `views/admin/metaboxes/block-editor/attachment.php:22` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/block-editor/attachment.php
+++ b/views/admin/metaboxes/block-editor/attachment.php
@@ -22 +22 @@
+// FIX: esc_html( $_POST['attachments'] )   /* or esc_attr / wp_kses_post depending on context */
 <div id="attachmentdivinside" style="display:<?php echo (!empty($_POST['attachments'])) ? 'block' : 'none'; ?>;">
```

### ⚪ XSS — `views/admin/metaboxes/send-attachment.php:16` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/send-attachment.php
+++ b/views/admin/metaboxes/send-attachment.php
@@ -16 +16 @@
+// FIX: esc_html( $_POST['attachments'] )   /* or esc_attr / wp_kses_post depending on context */
 <div id="attachmentdivinside" style="display:<?php echo (!empty($_POST['attachments'])) ? 'block' : 'none'; ?>;">
```

### ⚪ XSS — `views/admin/metaboxes/send-multimime.php:19` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/send-multimime.php
+++ b/views/admin/metaboxes/send-multimime.php
@@ -19 +19 @@
+		// FIX: esc_html( $_POST['customtexton'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input onclick="if (jQuery(this).is(':checked')) { jQuery('#multimime_div').show(); } else { jQuery('#multimime_div').hide(); }" <?php echo (!empty($_POST['customtexton']) || !empty($defaulttexton)) ? 'checked="checked"' : ''; ?> type="checkbox" name="customtexton" value="1" id="customtexton" />
```

### ⚪ XSS — `views/admin/metaboxes/send-multimime.php:24` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/send-multimime.php
+++ b/views/admin/metaboxes/send-multimime.php
@@ -24 +24 @@
+// FIX: esc_html( $_POST['customtext'] )   /* or esc_attr / wp_kses_post depending on context */
 <div id="multimime_div" style="display:<?php echo (!empty($_POST['customtext']) || !empty($defaulttexton)) ? 'block' : 'none'; ?>;">
```

### ⚪ XSS — `views/admin/metaboxes/send-publish.php:25` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/send-publish.php
+++ b/views/admin/metaboxes/send-publish.php
@@ -25 +25 @@
+// FIX: esc_html( $_POST['post_id'] )   /* or esc_attr / wp_kses_post depending on context */
 <div id="publishpostdiv" style="display:<?php echo (!empty($_POST['post_id']) || (!empty($_POST['publishpost']) && $_POST['publishpost'] == "Y")) ? 'block' : 'none'; ?>;">
```

### ⚪ XSS — `views/admin/metaboxes/send-submit.php:106` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/send-submit.php
+++ b/views/admin/metaboxes/send-submit.php
@@ -106 +106 @@
+					// FIX: esc_html( $_POST['sendrecurring'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="hidden" name="sendrecurring" id="sendrecurringfield" value="<?php echo (!empty($_POST['sendrecurring']) && $_POST['sendrecurring'] == "Y") ? 'Y' : ''; ?>" />
```

### ⚪ XSS — `views/admin/metaboxes/send-theme.php:7` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/send-theme.php
+++ b/views/admin/metaboxes/send-theme.php
@@ -7 +7 @@
+            // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
             <?php if (apply_filters($this -> pre . '_admin_nonetheme', true)) : ?><div><label><input <?php echo ((isset($_POST['theme_id']) && $_POST['theme_id'] == 0) || ((isset($_POST['theme_id']) && empty($_POST['theme_id']))  && $this -> default_theme_id('sending') == "")) ? 'checked="checked"' : ''; ?> type="radio" name="theme_id" value="0" id="theme0" /> <?php _e('NONE', 'wp-mailinglist'); ?></label></div><?php endif; ?>
```

### ⚪ XSS — `views/admin/offsite-wizard.php:22` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/admin/offsite-wizard.php
+++ b/views/admin/offsite-wizard.php
@@ -22 +22 @@
+		// FIX: esc_html( $_POST['subscribe'] )   /* or esc_attr / wp_kses_post depending on context */
 		<div id="subscribe_form_div" style="display:<?php echo (!empty($_POST['subscribe']) && $_POST['subscribe'] == "form") ? 'block' : 'none'; ?>;">
```

### ⚪ XSS — `views/admin/offsite-wizard.php:44` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/admin/offsite-wizard.php
+++ b/views/admin/offsite-wizard.php
@@ -44 +44 @@
+		// FIX: esc_html( $_POST['subscribe'] )   /* or esc_attr / wp_kses_post depending on context */
 		<div id="subscribe_list_div" style="display:<?php echo (empty($_POST['subscribe']) || (!empty($_POST['subscribe']) && $_POST['subscribe'] == "list")) ? 'block' : 'none'; ?>;">
```

### ⚪ XSS — `views/admin/offsite-wizard.php:66` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/admin/offsite-wizard.php
+++ b/views/admin/offsite-wizard.php
@@ -66 +66 @@
+		// FIX: esc_html( $_POST['formtype'] )   /* or esc_attr / wp_kses_post depending on context */
 		<div id="formtype_html_div" style="display:<?php echo (!empty($_POST['formtype']) && $_POST['formtype'] == "html") ? 'block' : 'none'; ?>;">
```

### ⚪ XSS — `views/admin/offsite-wizard.php:81` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/admin/offsite-wizard.php
+++ b/views/admin/offsite-wizard.php
@@ -81 +81 @@
+		// FIX: esc_html( $_POST['formtype'] )   /* or esc_attr / wp_kses_post depending on context */
 		<div id="formtype_popup_div" style="display:<?php echo (empty($_POST['formtype']) || $_POST['formtype'] == "popup") ? 'block' : 'none'; ?>;">
```

### ⚪ XSS — `views/admin/templates/index.php:6` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/admin/templates/index.php
+++ b/views/admin/templates/index.php
@@ -6 +6 @@
+            // FIX: esc_html( $_GET['showall'] )   /* or esc_attr / wp_kses_post depending on context */
             <li><?php echo (empty($_GET['showall'])) ? (!empty($paginate) ? $paginate -> allcount : '') : count($templates);  ?> <?php _e('email snippets', 'wp-mailinglist'); ?> |</li>
```

### ⚪ DESERIALIZE — `wp-mailinglist-plugin.php:8480` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist-plugin.php
+++ b/wp-mailinglist-plugin.php
@@ -8480 +8480 @@
+						// FIX: json_decode($form_styling) OR unserialize($form_styling, ['allowed_classes' => false])
 						$form_styling = maybe_unserialize($form -> styling);
```

### ⚪ DESERIALIZE — `wp-mailinglist-plugin.php:12745` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist-plugin.php
+++ b/wp-mailinglist-plugin.php
@@ -12745 +12745 @@
+							// FIX: json_decode($formstyling) OR unserialize($formstyling, ['allowed_classes' => false])
 							$formstyling = maybe_unserialize($form -> styling);
```

### ⚪ XSS — `wp-mailinglist.php:2873` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist.php
+++ b/wp-mailinglist.php
@@ -2873 +2873 @@
+                                        // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
                                         echo do_shortcode(wp_unslash($message));
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/checkinit.php:257` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:newsletters_api`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler api_init() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/checkinit.php:261` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:newsletters_managementactivate`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler ajax_managementactivate() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['managementactivate'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/checkinit.php:256` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:newsletters_api`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax api_init() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/checkinit.php:260` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:newsletters_managementactivate`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_managementactivate() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `wp-mailinglist-api.php:50` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist-api.php
+++ b/wp-mailinglist-api.php
@@ -50 +50 @@
+		// FIX: use an allowlist; validate_file($input) and restrict to a known base dir
 		$input = file_get_contents('php://input');
```

### ⚫ XSS — `wp-mailinglist-plugin.php:3986` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist-plugin.php
+++ b/wp-mailinglist-plugin.php
@@ -3986 +3986 @@
+// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode($response);
```

### ⚫ DESERIALIZE — `wp-mailinglist.php:5210` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist.php
+++ b/wp-mailinglist.php
@@ -5210 +5210 @@
+// FIX: json_decode($history) OR unserialize($history, ['allowed_classes' => false])
 'roles'				=>	maybe_unserialize($history -> roles),
```

### ⚫ DESERIALIZE — `wp-mailinglist.php:5214` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist.php
+++ b/wp-mailinglist.php
@@ -5214 +5214 @@
+// FIX: json_decode($history) OR unserialize($history, ['allowed_classes' => false])
 'condquery'			=>	maybe_unserialize($history -> condquery),
```

### ⚫ DESERIALIZE — `wp-mailinglist.php:5219` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist.php
+++ b/wp-mailinglist.php
@@ -5219 +5219 @@
+// FIX: json_decode($history) OR unserialize($history, ['allowed_classes' => false])
 'selectedcountries'	=>	maybe_unserialize($history -> selectedcountries),
```

### ⚫ LFI — `wp-mailinglist.php:7991` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist.php
+++ b/wp-mailinglist.php
@@ -7991 +7991 @@
+// FIX: use an allowlist; validate_file($fh) and restrict to a known base dir
 if ($fh = fopen($fileFull, "r")) {
```

### ⚫ SQLI — `wp-mailinglist.php:8082` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist.php
+++ b/wp-mailinglist.php
@@ -8082 +8082 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $mailinglist_id )   /* never interpolate raw */
 if ($mailinglist_id = $wpdb -> get_var($checkquery)) {
```

### ⚫ LFI — `wp-mailinglist.php:2053` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist.php
+++ b/wp-mailinglist.php
@@ -2053 +2053 @@
+                            // FIX: use an allowlist; validate_file($raw_post_data) and restrict to a known base dir
                             $raw_post_data = file_get_contents('php://input');
```

### ⚫ LFI — `wp-mailinglist.php:2417` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist.php
+++ b/wp-mailinglist.php
@@ -2417 +2417 @@
+                                    // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
                                     $json = json_decode(file_get_contents("php://input"));
```

### ⚫ SQLI — `wp-mailinglist.php:8014` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist.php
+++ b/wp-mailinglist.php
@@ -8014 +8014 @@
+                                                // FIX: $wpdb->prepare( "... WHERE col = %s", $mailinglist )   /* never interpolate raw */
                                                 $mailinglist = $wpdb -> get_row($query);
```

### ⚫ SQLI — `wp-mailinglist.php:8110` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist.php
+++ b/wp-mailinglist.php
@@ -8110 +8110 @@
+                                                                                // FIX: $wpdb->prepare( "... WHERE col = %s", $mailinglist )   /* never interpolate raw */
                                                                                 $mailinglist = $wpdb -> get_row($query);
```

### ⚫ LFI — `wp-mailinglist.php:1396` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist.php
+++ b/wp-mailinglist.php
@@ -1396 +1396 @@
+                                    // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
                                     $json = json_decode(file_get_contents("php://input"));
```

### ⚫ LFI — `wp-mailinglist.php:1530` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist.php
+++ b/wp-mailinglist.php
@@ -1530 +1530 @@
+                                    // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
                                     $json = json_decode(file_get_contents("php://input"));
```

### ⚫ XSS — `vendors/wp_list_table/newsletter.php:422` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/vendors/wp_list_table/newsletter.php
+++ b/vendors/wp_list_table/newsletter.php
@@ -422 +422 @@
+	    					// FIX: esc_html( $_GET['list'] )   /* or esc_attr / wp_kses_post depending on context */
 	    					<option <?php echo (!empty($_GET['list']) && $_GET['list'] == $list_id) ? 'selected="selected"' : ''; ?> value="<?php echo esc_attr($list_id); ?>"><?php echo esc_html($list_title); ?></option>
```

### ⚫ XSS — `vendors/wp_list_table/newsletter.php:436` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/vendors/wp_list_table/newsletter.php
+++ b/vendors/wp_list_table/newsletter.php
@@ -436 +436 @@
+	    					// FIX: esc_html( $_GET['theme_id'] )   /* or esc_attr / wp_kses_post depending on context */
 	    					<option <?php echo (!empty($_GET['theme_id']) && $_GET['theme_id'] == $theme_id) ? 'selected="selected"' : ''; ?> value="<?php echo esc_attr($theme_id); ?>"><?php echo $theme_title; ?></option>
```

### ⚫ XSS — `views/admin/autoresponderemails/index.php:10` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/autoresponderemails/index.php
+++ b/views/admin/autoresponderemails/index.php
@@ -10 +10 @@
+            // FIX: esc_html( $_COOKIE[$this -> pre . 'autoresponderemailsfilter_status'] )   /* or esc_attr / wp_kses_post depending on context */
             <option <?php echo (!isset($_COOKIE[$this -> pre . 'autoresponderemailsfilter_status']) || $_COOKIE[$this -> pre . 'autoresponderemailsfilter_status'] == "" || empty($_COOKIE[$this -> pre . 'autoresponderemailsfilter_status']) || (!empty($_COOKIE[$this -> pre . 'autoresponderemailsfilter_status']) && $_COOKIE[$this -> pre . 'autoresponderemailsfilter_status'] == "all")) ? 'selected="selected"' : ''; ?> value="all"><?php esc_html_e('All Autoresponder Emails', 'wp-mailinglist'); ?></option>
```

### ⚫ XSS — `views/admin/autoresponderemails/index.php:11` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/autoresponderemails/index.php
+++ b/views/admin/autoresponderemails/index.php
@@ -11 +11 @@
+            // FIX: esc_html( $_COOKIE[$this -> pre . 'autoresponderemailsfilter_status'] )   /* or esc_attr / wp_kses_post depending on context */
             <option <?php echo (!empty($_COOKIE[$this -> pre . 'autoresponderemailsfilter_status']) && $_COOKIE[$this -> pre . 'autoresponderemailsfilter_status'] == "unsent") ? 'selected="selected"' : ''; ?> value="unsent"><?php esc_html_e('Unsent Autoresponder Emails', 'wp-mailinglist'); ?></option>
```

### ⚫ XSS — `views/admin/autoresponderemails/index.php:12` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/autoresponderemails/index.php
+++ b/views/admin/autoresponderemails/index.php
@@ -12 +12 @@
+            // FIX: esc_html( $_COOKIE[$this -> pre . 'autoresponderemailsfilter_status'] )   /* or esc_attr / wp_kses_post depending on context */
             <option <?php echo (!empty($_COOKIE[$this -> pre . 'autoresponderemailsfilter_status']) && $_COOKIE[$this -> pre . 'autoresponderemailsfilter_status'] == "sent") ? 'selected="selected"' : ''; ?> value="sent"><?php esc_html_e('Sent Autoresponder Emails', 'wp-mailinglist'); ?></option>
```

### ⚫ XSS — `views/admin/autoresponderemails/index.php:18` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/autoresponderemails/index.php
+++ b/views/admin/autoresponderemails/index.php
@@ -18 +18 @@
+                	// FIX: esc_html( $_COOKIE[$this -> pre . 'autoresponderemailsfilter_autoresponder_id'] )   /* or esc_attr / wp_kses_post depending on context */
                 	<option <?php echo (isset($_COOKIE[$this -> pre . 'autoresponderemailsfilter_autoresponder_id']) && $_COOKIE[$this -> pre . 'autoresponderemailsfilter_autoresponder_id'] == $akey) ? 'selected="selected"' : ''; ?> value="<?php echo esc_attr(wp_unslash($akey)); ?>"><?php echo esc_attr($aval); ?></option>
```

### ⚫ XSS — `views/admin/autoresponderemails/index.php:28` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/autoresponderemails/index.php
+++ b/views/admin/autoresponderemails/index.php
@@ -28 +28 @@
+			// FIX: esc_html( $_GET['showall'] )   /* or esc_attr / wp_kses_post depending on context */
 			<li><?php echo (empty($_GET['showall'])) ? $paginate -> allcount : count($autoresponderemails); ?> <?php esc_html_e('autoresponder emails', 'wp-mailinglist'); ?> |</li>
```

### ⚫ XSS — `views/admin/autoresponderemails/index.php:47` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/autoresponderemails/index.php
+++ b/views/admin/autoresponderemails/index.php
@@ -47 +47 @@
+				// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 				changefilter('autoresponder_id', '<?php echo esc_js(sanitize_text_field(wp_unslash($_GET['id']))); ?>');
```

### ⚫ XSS — `views/admin/autoresponderemails/index.php:50` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/autoresponderemails/index.php
+++ b/views/admin/autoresponderemails/index.php
@@ -50 +50 @@
+				// FIX: esc_html( $_GET['status'] )   /* or esc_attr / wp_kses_post depending on context */
 				changefilter('status', '<?php echo esc_js(sanitize_text_field(wp_unslash($_GET['status']))); ?>');
```

### ⚫ XSS — `views/admin/autoresponderemails/loop.php:191` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/autoresponderemails/loop.php
+++ b/views/admin/autoresponderemails/loop.php
@@ -191 +191 @@
+							// FIX: esc_html( $_COOKIE[$this -> pre . 'autoresponderemailsperpage'] )   /* or esc_attr / wp_kses_post depending on context */
 							<option <?php echo (!empty($_COOKIE[$this -> pre . 'autoresponderemailsperpage']) && $_COOKIE[$this -> pre . 'autoresponderemailsperpage'] == $p) ? 'selected="selected"' : ''; ?> value="<?php echo esc_html( $p); ?>"><?php echo wp_kses_post($p); ?> <?php esc_html_e('per page', 'wp-mailinglist'); ?></option>
```

### ⚫ XSS — `views/admin/autoresponderemails/loop.php:195` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/autoresponderemails/loop.php
+++ b/views/admin/autoresponderemails/loop.php
@@ -195 +195 @@
+							// FIX: esc_html( $_COOKIE[$this -> pre . 'autoresponderemailsperpage'] )   /* or esc_attr / wp_kses_post depending on context */
 							<option selected="selected" value="<?php echo (int) $_COOKIE[$this -> pre . 'autoresponderemailsperpage']; ?>"><?php echo (int) $_COOKIE[$this -> pre . 'autoresponderemailsperpage']; ?></option>
```

### ⚫ XSS — `views/admin/autoresponderemails/loop.php:204` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/autoresponderemails/loop.php
+++ b/views/admin/autoresponderemails/loop.php
@@ -204 +204 @@
+						// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 						window.location = "<?php echo preg_replace("/\&?" . $this -> pre . "page\=(.*)?/si", "", wp_kses_post(sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])))); ?>";
```

### ⚫ XSS — `views/admin/autoresponderemails/loop.php:211` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/autoresponderemails/loop.php
+++ b/views/admin/autoresponderemails/loop.php
@@ -211 +211 @@
+					// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 					window.location = "<?php echo preg_replace("/\&?" . $this -> pre . "page\=(.*)?/si", "", wp_kses_post(sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])))); ?>";
```

### ⚫ XSS — `views/admin/autoresponders/index.php:39` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/autoresponders/index.php
+++ b/views/admin/autoresponders/index.php
@@ -39 +39 @@
+			// FIX: esc_html( $_POST['searchterm'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input id="post-search-input" class="search-input" type="text" name="searchterm" value="<?php echo (!empty($_POST['searchterm'])) ? sanitize_text_field(esc_attr($_POST['searchterm'])) : (isset($_GET[$this -> pre . 'searchterm']) ? sanitize_text_field(esc_attr($_GET[$this -> pre . 'searchterm'])) : ''); ?>" />
```

### ⚫ XSS — `views/admin/autoresponders/index.php:51` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/autoresponders/index.php
+++ b/views/admin/autoresponders/index.php
@@ -51 +51 @@
+    		// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
     		<input type="hidden" name="<?php echo esc_html($this -> pre); ?>searchterm" value="<?php echo esc_attr(sanitize_text_field(wp_unslash($_GET[$this -> pre . 'searchterm']))); ?>" />
```

### ⚫ XSS — `views/admin/autoresponders/index.php:57` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/autoresponders/index.php
+++ b/views/admin/autoresponders/index.php
@@ -57 +57 @@
+    			// FIX: esc_html( $_GET['list'] )   /* or esc_attr / wp_kses_post depending on context */
     			<option <?php echo (!empty($_GET['list']) && $_GET['list'] == "all") ? 'selected="selected"' : ''; ?> value="all"><?php esc_html_e('All Mailing Lists', 'wp-mailinglist'); ?></option>
```

### ⚫ XSS — `views/admin/autoresponders/index.php:58` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/autoresponders/index.php
+++ b/views/admin/autoresponders/index.php
@@ -58 +58 @@
+    			// FIX: esc_html( $_GET['list'] )   /* or esc_attr / wp_kses_post depending on context */
     			<option <?php echo (!empty($_GET['list']) && $_GET['list'] == "none") ? 'selected="selected"' : ''; ?> value="none"><?php esc_html_e('No Mailing Lists', 'wp-mailinglist'); ?></option>
```

### ⚫ XSS — `views/admin/autoresponders/index.php:61` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/autoresponders/index.php
+++ b/views/admin/autoresponders/index.php
@@ -61 +61 @@
+    					// FIX: esc_html( $_GET['list'] )   /* or esc_attr / wp_kses_post depending on context */
     					<option <?php echo (!empty($_GET['list']) && $_GET['list'] == $list_id) ? 'selected="selected"' : ''; ?> value="<?php echo esc_html( $list_id); ?>"><?php echo esc_html($list_title); ?></option>
```

### ⚫ XSS — `views/admin/autoresponders/index.php:66` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/autoresponders/index.php
+++ b/views/admin/autoresponders/index.php
@@ -66 +66 @@
+    			// FIX: esc_html( $_GET['status'] )   /* or esc_attr / wp_kses_post depending on context */
     			<option <?php echo (!empty($_GET['status']) && $_GET['status'] == "all") ? 'selected="selected"' : ''; ?> value="all"><?php esc_html_e('All Status', 'wp-mailinglist'); ?></option>
```

### ⚫ XSS — `views/admin/autoresponders/index.php:67` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/autoresponders/index.php
+++ b/views/admin/autoresponders/index.php
@@ -67 +67 @@
+    			// FIX: esc_html( $_GET['status'] )   /* or esc_attr / wp_kses_post depending on context */
     			<option <?php echo (!empty($_GET['status']) && $_GET['status'] == "active") ? 'selected="selected"' : ''; ?> value="active"><?php esc_html_e('Active', 'wp-mailinglist'); ?></option>
```

### ⚫ XSS — `views/admin/autoresponders/index.php:68` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/autoresponders/index.php
+++ b/views/admin/autoresponders/index.php
@@ -68 +68 @@
+    			// FIX: esc_html( $_GET['status'] )   /* or esc_attr / wp_kses_post depending on context */
     			<option <?php echo (!empty($_GET['status']) && $_GET['status'] == "inactive") ? 'selected="selected"' : ''; ?> value="inactive"><?php esc_html_e('Inactive', 'wp-mailinglist'); ?></option>
```

### ⚫ XSS — `views/admin/autoresponders/loop.php:261` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/autoresponders/loop.php
+++ b/views/admin/autoresponders/loop.php
@@ -261 +261 @@
+							// FIX: esc_html( $_COOKIE[$this -> pre . 'autorespondersperpage'] )   /* or esc_attr / wp_kses_post depending on context */
 							<option <?php echo (!empty($_COOKIE[$this -> pre . 'autorespondersperpage']) && $_COOKIE[$this -> pre . 'autorespondersperpage'] == $p) ? 'selected="selected"' : ''; ?> value="<?php echo esc_html( $p); ?>"><?php echo wp_kses_post($p); ?> <?php esc_html_e('per page', 'wp-mailinglist'); ?></option>
```

### ⚫ XSS — `views/admin/autoresponders/loop.php:274` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/autoresponders/loop.php
+++ b/views/admin/autoresponders/loop.php
@@ -274 +274 @@
+						// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 						window.location = "<?php echo preg_replace("/\&?" . $this -> pre . "page\=(.*)?/si", "", wp_kses_post(sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])))); ?>";
```

### ⚫ XSS — `views/admin/autoresponders/loop.php:281` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/autoresponders/loop.php
+++ b/views/admin/autoresponders/loop.php
@@ -281 +281 @@
+					// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 					window.location = "<?php echo preg_replace("/\&?" . $this -> pre . "page\=(.*)?/si", "", wp_kses_post(sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])))); ?>";
```

### ⚫ XSS — `views/admin/autoresponders/save.php:263` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/autoresponders/save.php
+++ b/views/admin/autoresponders/save.php
@@ -263 +263 @@
+				// FIX: esc_html( $_REQUEST['continueediting'] )   /* or esc_attr / wp_kses_post depending on context */
 				<label><input <?php echo (!empty($_REQUEST['continueediting'])) ? 'checked="checked"' : ''; ?> type="checkbox" name="continueediting" value="1" id="continueediting" /> <?php esc_html_e('Continue editing', 'wp-mailinglist'); ?></label>
```

### ⚫ XSS — `views/admin/clicks/index.php:9` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/clicks/index.php
+++ b/views/admin/clicks/index.php
@@ -9 +9 @@
+	// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 	<form id="posts-filter" action="<?php echo wp_kses_post(sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI']))); ?>" method="post">
```

### ⚫ XSS — `views/admin/clicks/index.php:13` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/clicks/index.php
+++ b/views/admin/clicks/index.php
@@ -13 +13 @@
+                // FIX: esc_html( $_GET['showall'] )   /* or esc_attr / wp_kses_post depending on context */
                 <li><?php echo (empty($_GET['showall'])) ? $paginate -> allcount : count($clicks); ?> <?php esc_html_e('clicks', 'wp-mailinglist'); ?> |</li>
```

### ⚫ XSS — `views/admin/clicks/index.php:22` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/clicks/index.php
+++ b/views/admin/clicks/index.php
@@ -22 +22 @@
+			// FIX: esc_html( $_POST['searchterm'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input id="post-search-input" class="search-input" type="text" name="searchterm" value="<?php echo (!empty($_POST['searchterm'])) ? sanitize_text_field(esc_attr($_POST['searchterm'])) : sanitize_text_field(esc_attr($_GET[$this -> pre . 'searchterm'])); ?>" />
```

### ⚫ XSS — `views/admin/clicks/loop.php:155` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/clicks/loop.php
+++ b/views/admin/clicks/loop.php
@@ -155 +155 @@
+							// FIX: esc_html( $_COOKIE[$this -> pre . 'clicksperpage'] )   /* or esc_attr / wp_kses_post depending on context */
 							<option <?php echo (!empty($_COOKIE[$this -> pre . 'clicksperpage']) && $_COOKIE[$this -> pre . 'clicksperpage'] == $p) ? 'selected="selected"' : ''; ?> value="<?php echo esc_html($p); ?>"><?php echo esc_html($p); ?> <?php esc_html_e('per page', 'wp-mailinglist'); ?></option>
```

### ⚫ XSS — `views/admin/clicks/loop.php:159` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/clicks/loop.php
+++ b/views/admin/clicks/loop.php
@@ -159 +159 @@
+							// FIX: esc_html( $_COOKIE[$this -> pre . 'clicksperpage'] )   /* or esc_attr / wp_kses_post depending on context */
 							<option selected="selected" value="<?php echo (int) $_COOKIE[$this -> pre . 'clicksperpage']; ?>"><?php echo (int) $_COOKIE[$this -> pre . 'clicksperpage']; ?></option>
```

### ⚫ XSS — `views/admin/clicks/loop.php:168` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/clicks/loop.php
+++ b/views/admin/clicks/loop.php
@@ -168 +168 @@
+						// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 						window.location = "<?php echo preg_replace("/\&?" . $this -> pre . "page\=(.*)?/si", "", wp_kses_post(sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])))); ?>";
```

### ⚫ XSS — `views/admin/emails/loop.php:26` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/emails/loop.php
+++ b/views/admin/emails/loop.php
@@ -26 +26 @@
+	    		// FIX: esc_html( $_GET['order'] )   /* or esc_attr / wp_kses_post depending on context */
 	    		<input type="hidden" name="order" value="<?php echo esc_attr(sanitize_text_field(wp_unslash($_GET['order']))); ?>" />
```

### ⚫ XSS — `views/admin/emails/loop.php:27` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/emails/loop.php
+++ b/views/admin/emails/loop.php
@@ -27 +27 @@
+	    		// FIX: esc_html( $_GET['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
 	    		<input type="hidden" name="orderby" value="<?php echo esc_attr(sanitize_text_field(wp_unslash($_GET['orderby']))); ?>" />
```

### ⚫ XSS — `views/admin/emails/loop.php:31` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/emails/loop.php
+++ b/views/admin/emails/loop.php
@@ -31 +31 @@
+	    		// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 	    		<input type="hidden" name="<?php echo esc_html($this -> pre); ?>searchterm" value="<?php echo esc_attr(sanitize_text_field(wp_unslash($_GET[$this -> pre . 'searchterm']))); ?>" />
```

### ⚫ XSS — `views/admin/emails/loop.php:37` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/emails/loop.php
+++ b/views/admin/emails/loop.php
@@ -37 +37 @@
+		    		// FIX: esc_html( $_GET['status'] )   /* or esc_attr / wp_kses_post depending on context */
 		    		<option <?php echo (!empty($_GET['status']) && $_GET['status'] == "all") ? 'selected="selected"' : ''; ?> value="all"><?php esc_html_e('All sent/unsent', 'wp-mailinglist'); ?></option>
```

### ⚫ XSS — `views/admin/emails/loop.php:38` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/emails/loop.php
+++ b/views/admin/emails/loop.php
@@ -38 +38 @@
+		    		// FIX: esc_html( $_GET['status'] )   /* or esc_attr / wp_kses_post depending on context */
 		    		<option <?php echo (!empty($_GET['status']) && $_GET['status'] == "sent") ? 'selected="selected"' : ''; ?> value="sent"><?php esc_html_e('Sent emails', 'wp-mailinglist'); ?></option>
```

### ⚫ XSS — `views/admin/emails/loop.php:39` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/emails/loop.php
+++ b/views/admin/emails/loop.php
@@ -39 +39 @@
+		    		// FIX: esc_html( $_GET['status'] )   /* or esc_attr / wp_kses_post depending on context */
 		    		<option <?php echo (!empty($_GET['status']) && $_GET['status'] == "unsent") ? 'selected="selected"' : ''; ?> value="unsent"><?php esc_html_e('Unsent emails', 'wp-mailinglist'); ?></option>
```

### ⚫ XSS — `views/admin/emails/loop.php:42` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/emails/loop.php
+++ b/views/admin/emails/loop.php
@@ -42 +42 @@
+		    		// FIX: esc_html( $_GET['read'] )   /* or esc_attr / wp_kses_post depending on context */
 		    		<option <?php echo (!empty($_GET['read']) && $_GET['read'] == "all") ? 'selected="selected"' : ''; ?> value="all"><?php esc_html_e('All read/unread', 'wp-mailinglist'); ?></option>
```

### ⚫ XSS — `views/admin/emails/loop.php:43` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/emails/loop.php
+++ b/views/admin/emails/loop.php
@@ -43 +43 @@
+		    		// FIX: esc_html( $_GET['read'] )   /* or esc_attr / wp_kses_post depending on context */
 		    		<option <?php echo (!empty($_GET['read']) && $_GET['read'] == "Y") ? 'selected="selected"' : ''; ?> value="Y"><?php esc_html_e('Read', 'wp-mailinglist'); ?></option>
```

### ⚫ XSS — `views/admin/emails/loop.php:44` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/emails/loop.php
+++ b/views/admin/emails/loop.php
@@ -44 +44 @@
+		    		// FIX: esc_html( $_GET['read'] )   /* or esc_attr / wp_kses_post depending on context */
 		    		<option <?php echo (!empty($_GET['read']) && $_GET['read'] == "N") ? 'selected="selected"' : ''; ?> value="N"><?php esc_html_e('Unread', 'wp-mailinglist'); ?></option>
```

### ⚫ XSS — `views/admin/emails/loop.php:47` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/emails/loop.php
+++ b/views/admin/emails/loop.php
@@ -47 +47 @@
+		    		// FIX: esc_html( $_GET['clicked'] )   /* or esc_attr / wp_kses_post depending on context */
 		    		<option <?php echo (!empty($_GET['clicked']) && $_GET['clicked'] == "all") ? 'selected="selected"' : ''; ?> value="all"><?php esc_html_e('All clicked/unclicked', 'wp-mailinglist'); ?></option>
```

### ⚫ XSS — `views/admin/emails/loop.php:48` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/emails/loop.php
+++ b/views/admin/emails/loop.php
@@ -48 +48 @@
+		    		// FIX: esc_html( $_GET['clicked'] )   /* or esc_attr / wp_kses_post depending on context */
 		    		<option <?php echo (!empty($_GET['clicked']) && $_GET['clicked'] == "Y") ? 'selected="selected"' : ''; ?> value="Y"><?php esc_html_e('Clicked', 'wp-mailinglist'); ?></option>
```

### ⚫ XSS — `views/admin/emails/loop.php:49` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/emails/loop.php
+++ b/views/admin/emails/loop.php
@@ -49 +49 @@
+		    		// FIX: esc_html( $_GET['clicked'] )   /* or esc_attr / wp_kses_post depending on context */
 		    		<option <?php echo (!empty($_GET['clicked']) && $_GET['clicked'] == "N") ? 'selected="selected"' : ''; ?> value="N"><?php esc_html_e('Unclicked', 'wp-mailinglist'); ?></option>
```

### ⚫ XSS — `views/admin/emails/loop.php:52` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/emails/loop.php
+++ b/views/admin/emails/loop.php
@@ -52 +52 @@
+		    		// FIX: esc_html( $_GET['bounced'] )   /* or esc_attr / wp_kses_post depending on context */
 		    		<option <?php echo (!empty($_GET['bounced']) && $_GET['bounced'] == "all") ? 'selected="selected"' : ''; ?> value="all"><?php esc_html_e('All bounced/unbounced', 'wp-mailinglist'); ?></option>
```

### ⚫ XSS — `views/admin/emails/loop.php:53` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/emails/loop.php
+++ b/views/admin/emails/loop.php
@@ -53 +53 @@
+		    		// FIX: esc_html( $_GET['bounced'] )   /* or esc_attr / wp_kses_post depending on context */
 		    		<option <?php echo (!empty($_GET['bounced']) && $_GET['bounced'] == "Y") ? 'selected="selected"' : ''; ?> value="Y"><?php esc_html_e('Bounced', 'wp-mailinglist'); ?></option>
```

### ⚫ XSS — `views/admin/emails/loop.php:54` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/emails/loop.php
+++ b/views/admin/emails/loop.php
@@ -54 +54 @@
+		    		// FIX: esc_html( $_GET['bounced'] )   /* or esc_attr / wp_kses_post depending on context */
 		    		<option <?php echo (!empty($_GET['bounced']) && $_GET['bounced'] == "N") ? 'selected="selected"' : ''; ?> value="N"><?php esc_html_e('Unbounced', 'wp-mailinglist'); ?></option>
```

### ⚫ XSS — `views/admin/emails/loop.php:425` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/emails/loop.php
+++ b/views/admin/emails/loop.php
@@ -425 +425 @@
+							// FIX: esc_html( $_COOKIE[$this -> pre . 'emailsperpage'] )   /* or esc_attr / wp_kses_post depending on context */
 							<option <?php echo (isset($_COOKIE[$this -> pre . 'emailsperpage']) && $_COOKIE[$this -> pre . 'emailsperpage'] == $s) ? 'selected="selected"' : ''; ?> value="<?php echo esc_attr($s); ?>"><?php echo wp_kses_post($s); ?> <?php esc_html_e('emails', 'wp-mailinglist'); ?></option>
```

### ⚫ XSS — `views/admin/emails/loop.php:429` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/emails/loop.php
+++ b/views/admin/emails/loop.php
@@ -429 +429 @@
+                        // FIX: esc_html( $_COOKIE[$this -> pre . 'emailsperpage'] )   /* or esc_attr / wp_kses_post depending on context */
                         <option selected="selected" value="<?php echo esc_attr($_COOKIE[$this -> pre . 'emailsperpage']); ?>"><?php echo esc_html($_COOKIE[$this -> pre . 'emailsperpage']); ?></option>
```

### ⚫ XSS — `views/admin/emails/loop.php:441` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/emails/loop.php
+++ b/views/admin/emails/loop.php
@@ -441 +441 @@
+				// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 				window.location = "<?php echo preg_replace("/\&?" . $this -> pre . "page\=(.*)?/si", "", wp_kses_post(sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])))); ?>";
```

### ⚫ XSS — `views/admin/extensions/navigation.php:6` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/extensions/navigation.php
+++ b/views/admin/extensions/navigation.php
@@ -6 +6 @@
+		// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 		<li><a class="<?php echo ($_GET['page'] == $this -> sections -> extensions) ? 'current' : ''; ?>" href="?page=<?php echo esc_html( $this -> sections -> extensions); ?>"><?php esc_html_e('Manage', 'wp-mailinglist'); ?></a></li>
```

### ⚫ XSS — `views/admin/extensions/navigation.php:8` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/extensions/navigation.php
+++ b/views/admin/extensions/navigation.php
@@ -8 +8 @@
+			// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 			<li><a class="<?php echo ($_GET['page'] == $this -> sections -> extensions_settings) ? 'current' : ''; ?>" href="?page=<?php echo esc_html( $this -> sections -> extensions_settings); ?>"><?php esc_html_e('Settings', 'wp-mailinglist'); ?></a></li>
```

### ⚫ XSS — `views/admin/extensions/settings-navigation.php:4` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/extensions/settings-navigation.php
+++ b/views/admin/extensions/settings-navigation.php
@@ -4 +4 @@
+        // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
         <li <?php echo (!empty($_GET['page']) && $_GET['page'] == $this -> sections -> settings) ? 'class="active"' : ''; ?>><span class="border-left"></span><a href="?page=<?php echo esc_html( $this -> sections -> settings); ?>"><?php esc_html_e('General', 'wp-mailinglist'); ?></a><span class="border-right"></span></li>
```

### ⚫ XSS — `views/admin/extensions/settings-navigation.php:5` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/extensions/settings-navigation.php
+++ b/views/admin/extensions/settings-navigation.php
@@ -5 +5 @@
+        // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
         <li <?php echo (!empty($_GET['page']) && $_GET['page'] == $this -> sections -> settings_subscribers) ? 'class="active"' : ''; ?>><span class="border-left"></span><a href="?page=<?php echo esc_html( $this -> sections -> settings_subscribers); ?>"><?php esc_html_e('Subscribers', 'wp-mailinglist'); ?></a><span class="border-right"></span></li>
```

### ⚫ XSS — `views/admin/extensions/settings-navigation.php:6` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/extensions/settings-navigation.php
+++ b/views/admin/extensions/settings-navigation.php
@@ -6 +6 @@
+        // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
         <li <?php echo (!empty($_GET['page']) && $_GET['page'] == $this -> sections -> settings_templates) ? 'class="active"' : ''; ?>><span class="border-left"></span><a href="?page=<?php echo esc_html( $this -> sections -> settings_templates); ?>"><?php esc_html_e('System Emails', 'wp-mailinglist'); ?></a><span class="border-right"></span></li>
```

### ⚫ XSS — `views/admin/extensions/settings-navigation.php:7` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/extensions/settings-navigation.php
+++ b/views/admin/extensions/settings-navigation.php
@@ -7 +7 @@
+        // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
         <li <?php echo (!empty($_GET['page']) && $_GET['page'] == $this -> sections -> settings_system) ? 'class="active"' : ''; ?>><span class="border-left"></span><a href="?page=<?php echo esc_html( $this -> sections -> settings_system); ?>"><?php esc_html_e('System', 'wp-mailinglist'); ?></a><span class="border-right"></span></li>
```

### ⚫ XSS — `views/admin/extensions/settings-navigation.php:8` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/extensions/settings-navigation.php
+++ b/views/admin/extensions/settings-navigation.php
@@ -8 +8 @@
+        // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
         <li <?php echo (!empty($_GET['page']) && $_GET['page'] == $this -> sections -> settings_tasks) ? 'class="active"' : ''; ?>><span class="border-left"></span><a href="?page=<?php echo esc_html( $this -> sections -> settings_tasks); ?>"><?php esc_html_e('Scheduled Tasks', 'wp-mailinglist'); ?></a><span class="border-right"></span></li>
```

### ⚫ XSS — `views/admin/extensions/settings-navigation.php:9` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/extensions/settings-navigation.php
+++ b/views/admin/extensions/settings-navigation.php
@@ -9 +9 @@
+        // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
         <li <?php echo (!empty($_GET['page']) && $_GET['page'] == $this -> sections -> settings_updates) ? 'class="active"' : ''; ?>><span class="border-left"></span><a href="?page=<?php echo esc_html( $this -> sections -> settings_updates); ?>"><?php esc_html_e('Updates', 'wp-mailinglist'); ?><?php echo esc_html( $update_icon); ?></a><span class="border-right"></span></li>
```

### ⚫ XSS — `views/admin/fields/index.php:17` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/fields/index.php
+++ b/views/admin/fields/index.php
@@ -17 +17 @@
+			// FIX: esc_html( $_GET['showall'] )   /* or esc_attr / wp_kses_post depending on context */
 			<li><?php echo (empty($_GET['showall'])) ? $paginate -> allcount : count($fields); ?> <?php esc_html_e('custom fields', 'wp-mailinglist'); ?> |</li>
```

### ⚫ XSS — `views/admin/fields/index.php:25` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/fields/index.php
+++ b/views/admin/fields/index.php
@@ -25 +25 @@
+            // FIX: esc_html( $_POST['searchterm'] )   /* or esc_attr / wp_kses_post depending on context */
             <input id="post-search-input" class="search-input" type="text" name="searchterm" value="<?php echo (!empty($_POST['searchterm'])) ? esc_attr($_POST['searchterm']) : (isset($_GET[$this -> pre . 'searchterm']) ? esc_attr($_GET[$this -> pre . 'searchterm']) : '' ) ; ?>" />
```

### ⚫ XSS — `views/admin/fields/loop.php:239` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/fields/loop.php
+++ b/views/admin/fields/loop.php
@@ -239 +239 @@
+							// FIX: esc_html( $_COOKIE[$this -> pre . 'fieldsperpage'] )   /* or esc_attr / wp_kses_post depending on context */
 							<option <?php echo (!empty($_COOKIE[$this -> pre . 'fieldsperpage']) && $_COOKIE[$this -> pre . 'fieldsperpage'] == $p) ? 'selected="selected"' : ''; ?> value="<?php echo esc_html( $p); ?>"><?php echo wp_kses_post($p); ?> <?php esc_html_e('per page', 'wp-mailinglist'); ?></option>
```

### ⚫ XSS — `views/admin/fields/loop.php:243` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/fields/loop.php
+++ b/views/admin/fields/loop.php
@@ -243 +243 @@
+							// FIX: esc_html( $_COOKIE[$this -> pre . 'fieldsperpage'] )   /* or esc_attr / wp_kses_post depending on context */
 							<option selected="selected" value="<?php echo (int) $_COOKIE[$this -> pre . 'fieldsperpage']; ?>"><?php echo (int) $_COOKIE[$this -> pre . 'fieldsperpage']; ?></option>
```

### ⚫ XSS — `views/admin/fields/loop.php:252` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/fields/loop.php
+++ b/views/admin/fields/loop.php
@@ -252 +252 @@
+						// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 						window.location = "<?php echo preg_replace("/\&?" . $this -> pre . "page\=(.*)?/si", "", wp_kses_post(sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])))); ?>";
```

### ⚫ XSS — `views/admin/fields/loop.php:259` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/fields/loop.php
+++ b/views/admin/fields/loop.php
@@ -259 +259 @@
+					// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 					window.location = "<?php echo preg_replace("/\&?" . $this -> pre . "page\=(.*)?/si", "", wp_kses_post(sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])))); ?>";
```

### ⚫ XSS — `views/admin/fields/save.php:553` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/fields/save.php
+++ b/views/admin/fields/save.php
@@ -553 +553 @@
+				// FIX: esc_html( $_REQUEST['continueediting'] )   /* or esc_attr / wp_kses_post depending on context */
 				<label><input <?php echo (!empty($_REQUEST['continueediting'])) ? 'checked="checked"' : ''; ?> type="checkbox" name="continueediting" value="1" id="continueediting" /> <?php esc_html_e('Continue editing', 'wp-mailinglist'); ?></label>
```

### ⚫ XSS — `views/admin/forms/index.php:16` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/forms/index.php
+++ b/views/admin/forms/index.php
@@ -16 +16 @@
+            // FIX: esc_html( $_POST['searchterm'] )   /* or esc_attr / wp_kses_post depending on context */
             <input id="post-search-input" class="search-input" type="text" name="searchterm" value="<?php echo (!empty($_POST['searchterm'])) ? esc_attr($_POST['searchterm']) : (isset($_GET[$this -> pre . 'searchterm']) ? esc_attr($_GET[$this -> pre . 'searchterm']) : '' ) ; ?>" />
```

### ⚫ XSS — `views/admin/forms/loop.php:127` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/forms/loop.php
+++ b/views/admin/forms/loop.php
@@ -127 +127 @@
+						// FIX: esc_html( $_COOKIE[$this -> pre . 'formsperpage'] )   /* or esc_attr / wp_kses_post depending on context */
 						<option <?php echo (!empty($_COOKIE[$this -> pre . 'formsperpage']) && $_COOKIE[$this -> pre . 'formsperpage'] == $p) ? 'selected="selected"' : ''; ?> value="<?php echo esc_attr($p); ?>"><?php echo wp_kses_post($p); ?> <?php esc_html_e('per page', 'wp-mailinglist'); ?></option>
```

### ⚫ XSS — `views/admin/forms/loop.php:131` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/forms/loop.php
+++ b/views/admin/forms/loop.php
@@ -131 +131 @@
+						// FIX: esc_html( $_COOKIE[$this -> pre . 'formsperpage'] )   /* or esc_attr / wp_kses_post depending on context */
 						<option selected="selected" value="<?php echo esc_attr((int) $_COOKIE[$this -> pre . 'formsperpage']); ?>"><?php echo esc_attr((int) $_COOKIE[$this -> pre . 'formsperpage']); ?></option>
```

### ⚫ XSS — `views/admin/forms/loop.php:140` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/forms/loop.php
+++ b/views/admin/forms/loop.php
@@ -140 +140 @@
+					// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 					window.location = "<?php echo preg_replace("/\&?" . $this -> pre . "page\=(.*)?/si", "", wp_kses_post(sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])))); ?>";
```

### ⚫ XSS — `views/admin/forms/loop.php:147` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/forms/loop.php
+++ b/views/admin/forms/loop.php
@@ -147 +147 @@
+				// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 				window.location = "<?php echo preg_replace("/\&?" . $this -> pre . "page\=(.*)?/si", "", wp_kses_post(sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])))); ?>";
```

### ⚫ XSS — `views/admin/groups/index.php:16` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/groups/index.php
+++ b/views/admin/groups/index.php
@@ -16 +16 @@
+                // FIX: esc_html( $groupsCount )   /* or esc_attr / wp_kses_post depending on context */
                 echo esc_html($groupsCount . ' groups', 'wp-mailinglist');
```

### ⚫ XSS — `views/admin/groups/index.php:26` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/groups/index.php
+++ b/views/admin/groups/index.php
@@ -26 +26 @@
+            // FIX: esc_html( $_POST['searchterm'] )   /* or esc_attr / wp_kses_post depending on context */
             <input id="post-search-input" class="search-input" type="text" name="searchterm" value="<?php echo (!empty($_POST['searchterm'])) ? esc_attr($_POST['searchterm']) : (isset($_GET[$this -> pre . 'searchterm']) ? esc_attr($_GET[$this -> pre . 'searchterm']) : '' ) ; ?>" />
```

### ⚫ XSS — `views/admin/groups/loop.php:112` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/groups/loop.php
+++ b/views/admin/groups/loop.php
@@ -112 +112 @@
+							// FIX: esc_html( $_COOKIE[$this -> pre . 'groupsperpage'] )   /* or esc_attr / wp_kses_post depending on context */
 							<option <?php echo (!empty($_COOKIE[$this -> pre . 'groupsperpage']) && $_COOKIE[$this -> pre . 'groupsperpage'] == $p) ? 'selected="selected"' : ''; ?> value="<?php echo esc_html( $p); ?>"><?php echo wp_kses_post($p); ?> <?php esc_html_e('per page', 'wp-mailinglist'); ?></option>
```

### ⚫ XSS — `views/admin/groups/loop.php:116` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/groups/loop.php
+++ b/views/admin/groups/loop.php
@@ -116 +116 @@
+							// FIX: esc_html( $_COOKIE[$this -> pre . 'groupsperpage'] )   /* or esc_attr / wp_kses_post depending on context */
 							<option selected="selected" value="<?php echo (int) $_COOKIE[$this -> pre . 'groupsperpage']; ?>"><?php echo (int) $_COOKIE[$this -> pre . 'groupsperpage']; ?></option>
```

### ⚫ XSS — `views/admin/groups/loop.php:125` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/groups/loop.php
+++ b/views/admin/groups/loop.php
@@ -125 +125 @@
+						// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 						window.location = "<?php echo preg_replace("/\&?" . $this -> pre . "page\=(.*)?/si", "", wp_kses_post(sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])))); ?>";
```

### ⚫ XSS — `views/admin/groups/loop.php:132` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/groups/loop.php
+++ b/views/admin/groups/loop.php
@@ -132 +132 @@
+					// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 					window.location = "<?php echo preg_replace("/\&?" . $this -> pre . "page\=(.*)?/si", "", wp_kses_post(sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])))); ?>";
```

### ⚫ XSS — `views/admin/groups/save.php:54` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/groups/save.php
+++ b/views/admin/groups/save.php
@@ -54 +54 @@
+				// FIX: esc_html( $_REQUEST['continueediting'] )   /* or esc_attr / wp_kses_post depending on context */
 				<label><input <?php echo (!empty($_REQUEST['continueediting'])) ? 'checked="checked"' : ''; ?> type="checkbox" name="continueediting" value="1" id="continueediting" /> <?php esc_html_e('Continue editing', 'wp-mailinglist'); ?></label>
```

### ⚫ XSS — `views/admin/import-export.php:77` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/import-export.php
+++ b/views/admin/import-export.php
@@ -77 +77 @@
+								// FIX: esc_html( $_POST['filetype'] )   /* or esc_attr / wp_kses_post depending on context */
 								<label><input onclick="jQuery('#csvdiv').show(); jQuery('#macdiv').hide();" <?php echo (empty($_POST['filetype']) || (!empty($_POST['filetype']) && $_POST['filetype'] == "csv")) ? 'checked="checked"' : ''; ?> type="radio" name="filetype" value="csv" /> <?php esc_html_e('CSV Spreadsheet', 'wp-mailinglist'); ?></label><br/>
```

### ⚫ XSS — `views/admin/import-export.php:78` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/import-export.php
+++ b/views/admin/import-export.php
@@ -78 +78 @@
+								// FIX: esc_html( $_POST['filetype'] )   /* or esc_attr / wp_kses_post depending on context */
 								<label><input onclick="jQuery('#csvdiv').hide(); jQuery('#macdiv').show();" <?php echo (!empty($_POST['filetype']) && $_POST['filetype'] == "mac") ? 'checked="checked"' : ''; ?> type="radio" name="filetype" value="mac" /> <?php esc_html_e('Mac OS Address Book (vCard file)', 'wp-mailinglist'); ?></label>
```

### ⚫ XSS — `views/admin/import-export.php:198` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/import-export.php
+++ b/views/admin/import-export.php
@@ -198 +198 @@
+									// FIX: esc_html( $_POST['delimiter'] )   /* or esc_attr / wp_kses_post depending on context */
 									<input class="widefat" style="width:45px;" type="text" name="delimiter" value="<?php echo (empty($_POST['delimiter'])) ? $csvdelimiter : esc_attr(sanitize_text_field(wp_unslash($_POST['delimiter']))); ?>" id="delimiter" />
```

### ⚫ XSS — `views/admin/import-export.php:212` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/import-export.php
+++ b/views/admin/import-export.php
@@ -212 +212 @@
+												// FIX: esc_html( $_POST['mailinglistscolumn'] )   /* or esc_attr / wp_kses_post depending on context */
 												<b><?php _e('Column Number:', 'wp-mailinglist'); ?></b> <input type="text" class="widefat" style="width:45px;" name="mailinglistscolumn" value="<?php if(!empty($_POST['mailinglistscolumn']))  { echo esc_attr($_POST['mailinglistscolumn']); } ?>" />
```

### ⚫ XSS — `views/admin/import-export.php:213` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/import-export.php
+++ b/views/admin/import-export.php
@@ -213 +213 @@
+												// FIX: esc_html( $_POST['autocreatemailinglists'] )   /* or esc_attr / wp_kses_post depending on context */
 												<br/><label><input <?php echo (!empty($_POST['autocreatemailinglists']) && $_POST['autocreatemailinglists'] == "Y") ? 'checked="checked"' : ''; ?> type="checkbox" name="autocreatemailinglists" value="Y" id="autocreatemailinglists" /> <?php esc_html_e('Auto create these lists by title if they do not exist', 'wp-mailinglist'); ?></label>
```

### ⚫ XSS — `views/admin/import-export.php:240` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/import-export.php
+++ b/views/admin/import-export.php
@@ -240 +240 @@
+											// FIX: esc_html( $_POST['importlists'] )   /* or esc_attr / wp_kses_post depending on context */
 											<label><input <?php echo (!empty($_POST['importlists']) && in_array($id, $_POST['importlists'])) ? 'checked="checked"' : ''; ?> type="checkbox" name="importlists[]" value="<?php echo esc_html($id); ?>" id="checklist<?php echo esc_html($id); ?>" /> <?php echo esc_html( $title); ?> (<?php echo esc_html( $Db -> count(array('list_id' => $id))); ?> <?php esc_html_e('subscribers', 'wp-mailinglist'); ?>)</label><br/>
```

### ⚫ XSS — `views/admin/import-export.php:262` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/import-export.php
+++ b/views/admin/import-export.php
@@ -262 +262 @@
+								// FIX: esc_html( $_POST['activation'] )   /* or esc_attr / wp_kses_post depending on context */
 								<label><input onclick="jQuery('#activation_div').show();" <?php echo (!empty($_POST['activation']) && $_POST['activation'] == "Y") ? 'checked="checked"' : ''; ?> type="radio" name="activation" value="Y" id="activation_Y" /> <?php esc_html_e('Yes, require activation', 'wp-mailinglist'); ?></label>
```

### ⚫ XSS — `views/admin/import-export.php:263` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/import-export.php
+++ b/views/admin/import-export.php
@@ -263 +263 @@
+								// FIX: esc_html( $_POST['activation'] )   /* or esc_attr / wp_kses_post depending on context */
 								<label><input onclick="jQuery('#activation_div').hide();" <?php echo (empty($_POST['activation']) || (!empty($_POST['activation']) && $_POST['activation'] == "N")) ? 'checked="checked"' : ''; ?> type="radio" name="activation" value="N" id="activation_N" /> <?php esc_html_e('No, activate immediately', 'wp-mailinglist'); ?></label>
```

### ⚫ XSS — `views/admin/import-export.php:318` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/import-export.php
+++ b/views/admin/import-export.php
@@ -318 +318 @@
+								// FIX: esc_html( $_POST['import_progress'] )   /* or esc_attr / wp_kses_post depending on context */
 								<label><input <?php echo (!empty($_POST['import_progress']) && (!empty($_POST['import_progress']) && $_POST['import_progress'] == "Y")) ? 'checked="checked"' : ''; ?> type="radio" name="import_progress" value="Y" id="import_progress_Y" /> <?php esc_html_e('Yes and show progress', 'wp-mailinglist'); ?></label><br/>
```

### ⚫ XSS — `views/admin/import-export.php:319` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/import-export.php
+++ b/views/admin/import-export.php
@@ -319 +319 @@
+								// FIX: esc_html( $_POST['import_progress'] )   /* or esc_attr / wp_kses_post depending on context */
 								<label><input <?php echo (empty($_POST['import_progress']) || $_POST['import_progress'] == "N") ? 'checked="checked"' : ''; ?> type="radio" name="import_progress" value="N" id="import_progress_N" /> <?php esc_html_e('No, import in the background (recommended and better for large lists)', 'wp-mailinglist'); ?></label>
```

### ⚫ XSS — `views/admin/import-export.php:369` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/import-export.php
+++ b/views/admin/import-export.php
@@ -369 +369 @@
+											// FIX: esc_html( $_POST['export_lists'] )   /* or esc_attr / wp_kses_post depending on context */
 											<div><label><input <?php echo (!empty($_POST['export_lists']) && in_array($list_id, $_POST['export_lists'])) ? 'checked="checked"' : ''; ?> type="checkbox" name="export_lists[]" value="<?php echo esc_html( $list_id); ?>" id="export_lists_<?php echo esc_html( $list_id); ?>" /> <?php echo esc_html( $list_title); ?> (<?php echo esc_html( $Db -> count(array('list_id' => $list_id))); ?> <?php esc_html_e('subscribers', 'wp-mailinglist'); ?>)</label></div>
```

### ⚫ XSS — `views/admin/import-export.php:381` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/import-export.php
+++ b/views/admin/import-export.php
@@ -381 +381 @@
+		                        // FIX: esc_html( $_POST['export_status'] )   /* or esc_attr / wp_kses_post depending on context */
 		                        <label><input <?php echo (empty($_POST['export_status']) || (!empty($_POST['export_status']) && $_POST['export_status'] == "all")) ? 'checked="checked"' : ''; ?> type="radio" name="export_status" value="all" id="export_status_all" /> <?php esc_html_e('All Subscriptions', 'wp-mailinglist'); ?></label><br/>
```

### ⚫ XSS — `views/admin/import-export.php:382` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/import-export.php
+++ b/views/admin/import-export.php
@@ -382 +382 @@
+		                        // FIX: esc_html( $_POST['export_status'] )   /* or esc_attr / wp_kses_post depending on context */
 		                        <label><input <?php echo (!empty($_POST['export_status']) && $_POST['export_status'] == "active") ? 'checked="checked"' : ''; ?> type="radio" name="export_status" value="active" id="export_status_active" /> <?php esc_html_e('Active Subscriptions Only', 'wp-mailinglist'); ?></label><br/>
```

### ⚫ XSS — `views/admin/import-export.php:383` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/import-export.php
+++ b/views/admin/import-export.php
@@ -383 +383 @@
+		                        // FIX: esc_html( $_POST['export_status'] )   /* or esc_attr / wp_kses_post depending on context */
 		                        <label><input <?php echo (!empty($_POST['export_status']) && $_POST['export_status'] == "inactive") ? 'checked="checked"' : ''; ?> type="radio" name="export_status" value="inactive" id="export_status_inactive" /> <?php esc_html_e('Inactive Subscriptions Only', 'wp-mailinglist'); ?></label>
```

### ⚫ XSS — `views/admin/import-export.php:390` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/import-export.php
+++ b/views/admin/import-export.php
@@ -390 +390 @@
+		                		// FIX: esc_html( $_POST['export_purpose'] )   /* or esc_attr / wp_kses_post depending on context */
 		                		<label><input <?php echo (!empty($_POST['export_purpose']) && $_POST['export_purpose'] == "other") ? 'checked="checked"' : ''; ?> type="radio" name="export_purpose" value="other" id="export_purpose_other" /> <?php esc_html_e('3rd Party Software', 'wp-mailinglist'); ?></label>
```

### ⚫ XSS — `views/admin/import-export.php:397` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/import-export.php
+++ b/views/admin/import-export.php
@@ -397 +397 @@
+		                		// FIX: esc_html( $_POST['export_delimiter'] )   /* or esc_attr / wp_kses_post depending on context */
 		                		<input type="text" class="widefat" style="width:45px;" name="export_delimiter" value="<?php echo (!empty($_POST['export_delimiter'])) ? esc_attr(sanitize_text_field(wp_unslash($_POST['export_delimiter']))) : $csvdelimiter; ?>" id="export_delimiter" />
```

### ⚫ XSS — `views/admin/import-export.php:404` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/import-export.php
+++ b/views/admin/import-export.php
@@ -404 +404 @@
+		                		// FIX: esc_html( $_POST['export_progress'] )   /* or esc_attr / wp_kses_post depending on context */
 		                		<label><input <?php echo (empty($_POST['export_progress']) || (!empty($_POST['export_progress']) && $_POST['export_progress'] == "Y")) ? 'checked="checked"' : ''; ?> type="radio" name="export_progress" value="Y" id="export_progress_Y" /> <?php esc_html_e('Yes', 'wp-mailinglist'); ?></label>
```

### ⚫ XSS — `views/admin/import-export.php:405` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/import-export.php
+++ b/views/admin/import-export.php
@@ -405 +405 @@
+		                		// FIX: esc_html( $_POST['export_progress'] )   /* or esc_attr / wp_kses_post depending on context */
 		                		<label><input <?php echo (!empty($_POST['export_progress']) && $_POST['export_progress'] == "N") ? 'checked="checked"' : ''; ?> type="radio" name="export_progress" value="N" id="export_progress_N" /> <?php esc_html_e('No', 'wp-mailinglist'); ?></label>
```

### ⚫ XSS — `views/admin/links/index.php:5` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/links/index.php
+++ b/views/admin/links/index.php
@@ -5 +5 @@
+	// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 	<form id="posts-filter" action="<?php echo wp_kses_post(sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI']))); ?>" method="post">
```

### ⚫ XSS — `views/admin/links/index.php:9` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/links/index.php
+++ b/views/admin/links/index.php
@@ -9 +9 @@
+                // FIX: esc_html( $_GET['showall'] )   /* or esc_attr / wp_kses_post depending on context */
                 <li><?php echo (empty($_GET['showall'])) ? $paginate -> allcount : count($links); ?> <?php esc_html_e('links', 'wp-mailinglist'); ?> |</li>
```

### ⚫ XSS — `views/admin/links/index.php:18` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/links/index.php
+++ b/views/admin/links/index.php
@@ -18 +18 @@
+            // FIX: esc_html( $_POST['searchterm'] )   /* or esc_attr / wp_kses_post depending on context */
             <input id="post-search-input" class="search-input" type="text" name="searchterm" value="<?php echo (!empty($_POST['searchterm'])) ? esc_attr($_POST['searchterm']) : (isset($_GET[$this -> pre . 'searchterm']) ?  esc_attr($_GET[$this -> pre . 'searchterm']) : ''); ?>" />
```

### ⚫ XSS — `views/admin/links/loop.php:102` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/links/loop.php
+++ b/views/admin/links/loop.php
@@ -102 +102 @@
+							// FIX: esc_html( $_COOKIE[$this -> pre . 'linksperpage'] )   /* or esc_attr / wp_kses_post depending on context */
 							<option <?php echo (!empty($_COOKIE[$this -> pre . 'linksperpage']) && $_COOKIE[$this -> pre . 'linksperpage'] == $p) ? 'selected="selected"' : ''; ?> value="<?php echo esc_html( $p); ?>"><?php echo esc_html( $p); ?> <?php esc_html_e('per page', 'wp-mailinglist'); ?></option>
```

### ⚫ XSS — `views/admin/links/loop.php:106` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/links/loop.php
+++ b/views/admin/links/loop.php
@@ -106 +106 @@
+							// FIX: esc_html( $_COOKIE[$this -> pre . 'linksperpage'] )   /* or esc_attr / wp_kses_post depending on context */
 							<option selected="selected" value="<?php echo esc_atr(sanitize_text_field(wp_unslash($_COOKIE[$this -> pre . 'linksperpage']))); ?>"><?php echo esc_attr(sanitize_text_field(wp_unslash($_COOKIE[$this -> pre . 'linksperpage']))); ?></option>
```

### ⚫ XSS — `views/admin/links/loop.php:115` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/links/loop.php
+++ b/views/admin/links/loop.php
@@ -115 +115 @@
+						// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 						window.location = "<?php echo preg_replace("/\&?" . $this -> pre . "page\=(.*)?/si", "", wp_unslash(sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])))); ?>";
```

### ⚫ XSS — `views/admin/mailinglists/index.php:28` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/mailinglists/index.php
+++ b/views/admin/mailinglists/index.php
@@ -28 +28 @@
+			// FIX: esc_html( $_GET['showall'] )   /* or esc_attr / wp_kses_post depending on context */
 			<li><?php echo (empty($_GET['showall'])) ? $paginate -> allcount : count($mailinglists); ?> <?php esc_html_e('mailing lists', 'wp-mailinglist'); ?> |</li>
```

### ⚫ XSS — `views/admin/mailinglists/index.php:36` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/mailinglists/index.php
+++ b/views/admin/mailinglists/index.php
@@ -36 +36 @@
+            // FIX: esc_html( $_POST['searchterm'] )   /* or esc_attr / wp_kses_post depending on context */
             <input id="post-search-input" class="search-input" type="text" name="searchterm" value="<?php echo (!empty($_POST['searchterm'])) ? esc_attr($_POST['searchterm']) : (isset($_GET[$this -> pre . 'searchterm']) ? esc_attr($_GET[$this -> pre . 'searchterm']) : '' ) ; ?>" />
```

### ⚫ XSS — `views/admin/mailinglists/loop.php:256` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/mailinglists/loop.php
+++ b/views/admin/mailinglists/loop.php
@@ -256 +256 @@
+							// FIX: esc_html( $_COOKIE[$this -> pre . 'listsperpage'] )   /* or esc_attr / wp_kses_post depending on context */
 							<option <?php echo (!empty($_COOKIE[$this -> pre . 'listsperpage']) && $_COOKIE[$this -> pre . 'listsperpage'] == $p) ? 'selected="selected"' : ''; ?> value="<?php echo esc_attr($p); ?>"><?php echo wp_kses_post($p); ?> <?php esc_html_e('per page', 'wp-mailinglist'); ?></option>
```

### ⚫ XSS — `views/admin/mailinglists/loop.php:260` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/mailinglists/loop.php
+++ b/views/admin/mailinglists/loop.php
@@ -260 +260 @@
+							// FIX: esc_html( $_COOKIE[$this -> pre . 'listsperpage'] )   /* or esc_attr / wp_kses_post depending on context */
 							<option selected="selected" value="<?php echo esc_attr((int) $_COOKIE[$this -> pre . 'listsperpage']); ?>"><?php echo (int) $_COOKIE[$this -> pre . 'listsperpage']; ?></option>
```

### ⚫ XSS — `views/admin/mailinglists/loop.php:269` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/mailinglists/loop.php
+++ b/views/admin/mailinglists/loop.php
@@ -269 +269 @@
+						// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 						window.location = "<?php echo preg_replace("/\&?" . $this -> pre . "page\=(.*)?/si", "", wp_kses_post(sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])))); ?>";
```

### ⚫ XSS — `views/admin/mailinglists/loop.php:276` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/mailinglists/loop.php
+++ b/views/admin/mailinglists/loop.php
@@ -276 +276 @@
+					// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 					window.location = "<?php echo preg_replace("/\&?" . $this -> pre . "page\=(.*)?/si", "", wp_kses_post(sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])))); ?>";
```

### ⚫ XSS — `views/admin/mailinglists/save.php:234` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/mailinglists/save.php
+++ b/views/admin/mailinglists/save.php
@@ -234 +234 @@
+				// FIX: esc_html( $_REQUEST['continueediting'] )   /* or esc_attr / wp_kses_post depending on context */
 				<label><input <?php echo (!empty($_REQUEST['continueediting'])) ? 'checked="checked"' : ''; ?> type="checkbox" name="continueediting" value="1" id="continueediting" /> <?php esc_html_e('Continue editing', 'wp-mailinglist'); ?></label>
```

### ⚫ XSS — `views/admin/metaboxes/block-editor/attachment.php:15` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/block-editor/attachment.php
+++ b/views/admin/metaboxes/block-editor/attachment.php
@@ -15 +15 @@
+				// FIX: esc_html( $_POST['attachments'] )   /* or esc_attr / wp_kses_post depending on context */
 				<label><input <?php echo (!empty($_POST['attachments'])) ? 'checked="checked"' : ''; ?> onclick="if (jQuery(this).is(':checked')) { jQuery('#attachmentdivinside').show(); } else { jQuery('#attachmentdivinside').hide(); }" type="checkbox" name="sendattachment" value="1" id="sendattachment" /> <?php esc_html_e('Yes, I want to attach files to this email', 'wp-mailinglist'); ?></label>
```

### ⚫ XSS — `views/admin/metaboxes/block-editor/mailinglists.php:149` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/block-editor/mailinglists.php
+++ b/views/admin/metaboxes/block-editor/mailinglists.php
@@ -149 +149 @@
+	                // FIX: esc_html( $newsletters_dofieldsconditions )   /* or esc_attr / wp_kses_post depending on context */
 	                <h4><label><input <?php echo (!empty($newsletters_dofieldsconditions) && !empty($_POST['conditions'])) ? 'checked="checked"' : ''; ?> type="checkbox" name="newsletters_dofieldsconditions" value="1" id="dofieldsconditions" onclick="update_subscribers(); if (this.checked == true) { jQuery('#fieldsconditions').show(); } else { jQuery('#fieldsconditions').hide(); }" /> <?php esc_html_e('Filter by custom fields', 'wp-mailinglist'); ?></label>
```

### ⚫ XSS — `views/admin/metaboxes/block-editor/spamscore.php:4` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/block-editor/spamscore.php
+++ b/views/admin/metaboxes/block-editor/spamscore.php
@@ -4 +4 @@
+		// FIX: esc_html( $_POST['spamscore'] )   /* or esc_attr / wp_kses_post depending on context */
 		<iframe width="100%" style="width:100%;" frameborder="0" scrolling="no" class="autoHeight widefat" src="<?php echo esc_url_raw( admin_url('admin-ajax.php?action=newsletters_gauge&value=' . sanitize_text_field(wp_unslash($_POST['spamscore'])) . '&security=' . wp_create_nonce('gauge'))) ?>"></iframe>
```

### ⚫ XSS — `views/admin/metaboxes/forms/submit.php:17` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/forms/submit.php
+++ b/views/admin/metaboxes/forms/submit.php
@@ -17 +17 @@
+				// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 				<a href="<?php echo esc_url_raw( admin_url('admin.php?page=' . $this -> sections -> forms . '&method=delete&id=' . sanitize_text_field(wp_unslash($_GET['id'])))) ?>" onclick="if (!confirm('<?php esc_html_e('Are you sure you want to delete this?', 'wp-mailinglist'); ?>')) { return false; }" class="submitdelete deletion"><?php esc_html_e('Delete Form', 'wp-mailinglist'); ?></a>
```

### ⚫ XSS — `views/admin/metaboxes/send-attachment.php:9` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/send-attachment.php
+++ b/views/admin/metaboxes/send-attachment.php
@@ -9 +9 @@
+				// FIX: esc_html( $_POST['attachments'] )   /* or esc_attr / wp_kses_post depending on context */
 				<label><input <?php echo (!empty($_POST['attachments'])) ? 'checked="checked"' : ''; ?> onclick="if (jQuery(this).is(':checked')) { jQuery('#attachmentdivinside').show(); } else { jQuery('#attachmentdivinside').hide(); }" type="checkbox" name="sendattachment" value="1" id="sendattachment" /> <?php esc_html_e('Yes, I want to attach files to this email', 'wp-mailinglist'); ?></label>
```

### ⚫ XSS — `views/admin/metaboxes/send-mailinglists.php:25` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/send-mailinglists.php
+++ b/views/admin/metaboxes/send-mailinglists.php
@@ -25 +25 @@
+                        // FIX: esc_html( $_POST['groups'] )   /* or esc_attr / wp_kses_post depending on context */
                         <div><label class="selectit"><input onclick="update_subscribers();" <?php echo (!empty($_POST['groups']) && is_array($_POST['groups']) && in_array($group_id, $_POST['groups'])) ? 'checked="checked"' : ''; ?> type="checkbox" name="groups[]" id="checklist<?php echo esc_html( $group_id); ?>" value="<?php echo esc_attr($group_id); ?>" /> <?php echo esc_html($group_title); ?> (<?php echo esc_html( $Mailinglist -> count(array('group_id' => $group_id))); ?> <?php esc_html_e('lists', 'wp-mailinglist'); ?>)</label></div>
```

### ⚫ XSS — `views/admin/metaboxes/send-mailinglists.php:38` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/send-mailinglists.php
+++ b/views/admin/metaboxes/send-mailinglists.php
@@ -38 +38 @@
+                        // FIX: esc_html( $_POST['mailinglists'] )   /* or esc_attr / wp_kses_post depending on context */
                         <div><label class="selectit"><input onclick="update_subscribers();" <?php echo (!empty($_POST['mailinglists']) && is_array($_POST['mailinglists']) && in_array($list_id, $_POST['mailinglists'])) ? 'checked="checked"' : ''; ?> type="checkbox" name="mailinglists[]" id="checklist<?php echo esc_attr($list_id); ?>" value="<?php echo esc_html( $list_id); ?>" /> <?php echo esc_html( $list_title); ?> (<?php echo esc_html( $SubscribersList -> count(array('list_id' => $list_id, 'active' => "Y"))); ?> <?php esc_html_e('active', 'wp-mailinglist'); ?>)</label></div>
```

### ⚫ XSS — `views/admin/metaboxes/send-mailinglists.php:52` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/send-mailinglists.php
+++ b/views/admin/metaboxes/send-mailinglists.php
@@ -52 +52 @@
+	        				// FIX: esc_html( $_POST['roles'] )   /* or esc_attr / wp_kses_post depending on context */
 	        				<div><label class="selectit"><input onclick="update_subscribers();" <?php echo (!empty($_POST['roles']) && is_array($_POST['roles']) && in_array($role_key, $_POST['roles'])) ? 'checked="checked"' : ''; ?> type="checkbox" name="roles[]" value="<?php echo esc_attr($role_key); ?>" id="roles_<?php echo esc_html( $role_key); ?>" /> <?php echo esc_html($role_name); ?><?php echo (!empty($count_users['avail_roles'][$role_key])) ? ' (' . sprintf(__('%s users'), $count_users['avail_roles'][$role_key]) . ')' : ''; ?></label></div>
```

### ⚫ XSS — `views/admin/metaboxes/send-mailinglists.php:64` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/send-mailinglists.php
+++ b/views/admin/metaboxes/send-mailinglists.php
@@ -64 +64 @@
+	        	// FIX: esc_html( $_POST['daterange'] )   /* or esc_attr / wp_kses_post depending on context */
 	        	<h4><label><input onclick="update_subscribers(); if (this.checked == true) { jQuery('#daterange_div').show(); } else { jQuery('#daterange_div').hide(); }" <?php echo (!empty($_POST['daterange']) && $_POST['daterange'] == "Y") ? 'checked="checked"' : ''; ?> type="checkbox" name="daterange" value="Y" id="daterange" /> <?php esc_html_e('Filter by date', 'wp-mailinglist'); ?></label>
```

### ⚫ XSS — `views/admin/metaboxes/send-mailinglists.php:70` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/send-mailinglists.php
+++ b/views/admin/metaboxes/send-mailinglists.php
@@ -70 +70 @@
+                        // FIX: esc_html( $Html )   /* or esc_attr / wp_kses_post depending on context */
                         <input placeholder="<?php echo esc_attr(wp_unslash($Html -> gen_date("Y-m-d", strtotime("-1 month")))); ?>" onblur="update_subscribers();" onkeyup="update_subscribers();" type="text" name="daterangefrom" value="<?php echo isset($_POST['daterangefrom']) ? esc_attr(wp_unslash($_POST['daterangefrom'])) : ''; ?>" id="daterangefrom" class="widefat" style="width:120px;" />
```

### ⚫ XSS — `views/admin/metaboxes/send-mailinglists.php:74` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/send-mailinglists.php
+++ b/views/admin/metaboxes/send-mailinglists.php
@@ -74 +74 @@
+                        // FIX: esc_html( $Html )   /* or esc_attr / wp_kses_post depending on context */
                         <input placeholder="<?php echo esc_attr(wp_unslash($Html -> gen_date("Y-m-d"))); ?>" onblur="update_subscribers();" onkeyup="update_subscribers();" type="text" name="daterangeto" value="<?php echo isset($_POST['daterangeto']) ? esc_attr(wp_unslash($_POST['daterangeto'])) : ''; ?>" id="daterangeto" class="widefat" style="width:120px;" />
```

### ⚫ XSS — `views/admin/metaboxes/send-mailinglists.php:80` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/send-mailinglists.php
+++ b/views/admin/metaboxes/send-mailinglists.php
@@ -80 +80 @@
+                        // FIX: esc_html( $_POST['daterangefrom'] )   /* or esc_attr / wp_kses_post depending on context */
                         jQuery('#daterangefrom').datepicker({showButtonPanel:true, numberOfMonths:1, changeMonth:true, changeYear:true, defaultDate:"<?php echo isset($_POST['daterangefrom']) ? esc_js($_POST['daterangefrom']) : '' ; ?>", dateFormat:"yy-mm-dd"});
```

### ⚫ XSS — `views/admin/metaboxes/send-mailinglists.php:81` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/send-mailinglists.php
+++ b/views/admin/metaboxes/send-mailinglists.php
@@ -81 +81 @@
+                        // FIX: esc_html( $_POST['daterangeto'] )   /* or esc_attr / wp_kses_post depending on context */
                         jQuery('#daterangeto').datepicker({showButtonPanel:true, numberOfMonths:1, changeMonth:true, changeYear:true, defaultDate:"<?php echo isset($_POST['daterangeto']) ? esc_js($_POST['daterangeto']) : ''; ?>", dateFormat:"yy-mm-dd"});
```

### ⚫ XSS — `views/admin/metaboxes/send-mailinglists.php:91` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/send-mailinglists.php
+++ b/views/admin/metaboxes/send-mailinglists.php
@@ -91 +91 @@
+		        	// FIX: esc_html( $_POST['countries'] )   /* or esc_attr / wp_kses_post depending on context */
 		        	<h4><label><input onclick="update_subscribers(); if (this.checked == true) { jQuery('#countries_div').show(); } else { jQuery('#countries_div').hide(); }" <?php echo (!empty($_POST['countries'])) ? 'checked="checked"' : ''; ?> type="checkbox" name="countries" value="1" id="countries" /> <?php esc_html_e('Filter by Country', 'wp-mailinglist'); ?></label>
```

### ⚫ XSS — `views/admin/metaboxes/send-mailinglists.php:98` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/send-mailinglists.php
+++ b/views/admin/metaboxes/send-mailinglists.php
@@ -98 +98 @@
+			        				// FIX: esc_html( $_POST['selectedcountries'] )   /* or esc_attr / wp_kses_post depending on context */
 			        				<option <?php echo (!empty($_POST['selectedcountries']) && in_array($country_code, $_POST['selectedcountries'])) ? 'selected="selected"' : ''; ?> value="<?php echo esc_attr($country_code); ?>"><?php echo esc_html( $country_name); ?></option>
```

### ⚫ XSS — `views/admin/metaboxes/send-mailinglists.php:134` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/send-mailinglists.php
+++ b/views/admin/metaboxes/send-mailinglists.php
@@ -134 +134 @@
+	                // FIX: esc_html( $_POST['dofieldsconditions'] )   /* or esc_attr / wp_kses_post depending on context */
 	                <h4><label><input <?php echo (!empty($_POST['dofieldsconditions']) && !empty($_POST['conditions'])) ? 'checked="checked"' : ''; ?> type="checkbox" name="dofieldsconditions" value="1" id="dofieldsconditions" onclick="update_subscribers(); if (this.checked == true) { jQuery('#fieldsconditions').show(); } else { jQuery('#fieldsconditions').hide(); }" /> <?php esc_html_e('Filter by custom fields', 'wp-mailinglist'); ?></label>
```

### ⚫ XSS — `views/admin/metaboxes/send-mailinglists.php:141` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/send-mailinglists.php
+++ b/views/admin/metaboxes/send-mailinglists.php
@@ -141 +141 @@
+		                		// FIX: esc_html( $_POST['conditionsscope'] )   /* or esc_attr / wp_kses_post depending on context */
 		                		<option <?php echo (empty($_POST['conditionsscope']) || $_POST['conditionsscope'] == "all") ? 'selected="selected"' : ''; ?> value="all"><?php esc_html_e('all', 'wp-mailinglist'); ?></option>
```

### ⚫ XSS — `views/admin/metaboxes/send-mailinglists.php:142` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/send-mailinglists.php
+++ b/views/admin/metaboxes/send-mailinglists.php
@@ -142 +142 @@
+		                		// FIX: esc_html( $_POST['conditionsscope'] )   /* or esc_attr / wp_kses_post depending on context */
 		                		<option <?php echo (!empty($_POST['conditionsscope']) && $_POST['conditionsscope'] == "any") ? 'selected="selected"' : ''; ?> value="any"><?php esc_html_e('any', 'wp-mailinglist'); ?></option>
```

### ⚫ XSS — `views/admin/metaboxes/send-mailinglists.php:201` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/send-mailinglists.php
+++ b/views/admin/metaboxes/send-mailinglists.php
@@ -201 +201 @@
+		                                            // FIX: esc_html( $_POST['fields'] )   /* or esc_attr / wp_kses_post depending on context */
 		                                            <label><input <?php echo (empty($_POST['fields'][$field -> slug])) ? 'checked="checked"' : ''; ?> type="radio" name="fields[<?php echo esc_html( $field -> slug); ?>]" value="" onclick="update_subscribers();" id="fields_<?php echo esc_html( $field -> id); ?>-0" /> <?php esc_html_e('ALL', 'wp-mailinglist'); ?></label><br/>
```

### ⚫ XSS — `views/admin/metaboxes/send-mailinglists.php:204` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/send-mailinglists.php
+++ b/views/admin/metaboxes/send-mailinglists.php
@@ -204 +204 @@
+		                                            		// FIX: esc_html( $_POST['fields'] )   /* or esc_attr / wp_kses_post depending on context */
 		                                            		<label><input <?php echo (!empty($_POST['fields'][$field -> slug]) && $_POST['fields'][$field -> slug] == $fieldoption_key) ? 'checked="checked"' : ''; ?> onclick="update_subscribers();" type="radio" name="fields[<?php echo esc_html( $field -> slug); ?>]" value="<?php echo esc_html( $fieldoption_key); ?>" id="fields_<?php echo esc_html( $field -> id); ?>-<?php echo $r; ?>"  /> <?php echo esc_html($fieldoption_val); ?></label><br/>
```

### ⚫ XSS — `views/admin/metaboxes/send-mailinglists.php:218` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/send-mailinglists.php
+++ b/views/admin/metaboxes/send-mailinglists.php
@@ -218 +218 @@
+														// FIX: esc_html( $_POST['fields'] )   /* or esc_attr / wp_kses_post depending on context */
 														<label><input onclick="update_subscribers();" <?php echo (!empty($_POST['fields'][$field -> slug]) && in_array($option_id, $_POST['fields'][$field -> slug])) ? 'checked="checked"' : ''; ?>  type="checkbox" name="fields[<?php echo esc_html( $field -> slug); ?>][]" value="<?php echo esc_html( $option_id); ?>" id="fields_<?php echo esc_html( $field -> id); ?>" /> <?php echo esc_attr($option_value); ?></label><br/>
```

### ⚫ XSS — `views/admin/metaboxes/send-mailinglists.php:233` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/send-mailinglists.php
+++ b/views/admin/metaboxes/send-mailinglists.php
@@ -233 +233 @@
+			                                            // FIX: esc_html( $_POST['fields'] )   /* or esc_attr / wp_kses_post depending on context */
 			                                            ?><option <?php echo (!empty($_POST['fields'][$field -> slug]) && $_POST['fields'][$field -> slug] == $fieldoption_key) ? 'selected="selected"' : ''; ?> value="<?php echo esc_html( $fieldoption_key); ?>"><?php echo esc_html($fieldoption_val); ?></option><?php
```

### ⚫ XSS — `views/admin/metaboxes/send-mailinglists.php:247` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/send-mailinglists.php
+++ b/views/admin/metaboxes/send-mailinglists.php
@@ -247 +247 @@
+		                                                	// FIX: esc_html( $_POST['fields'] )   /* or esc_attr / wp_kses_post depending on context */
 		                                                	<option <?php echo (!empty($_POST['fields'][$field -> slug]) && $_POST['fields'][$field -> slug] == $country_id) ? 'selected="selected"' : ''; ?> value="<?php echo esc_html( $country_id); ?>"><?php echo esc_html( $country_name); ?></option>
```

### ⚫ XSS — `views/admin/metaboxes/send-mailinglists.php:259` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/send-mailinglists.php
+++ b/views/admin/metaboxes/send-mailinglists.php
@@ -259 +259 @@
+		                                            // FIX: esc_html( $_POST['fields'] )   /* or esc_attr / wp_kses_post depending on context */
 		                                            <option <?php echo (!empty($_POST['fields'][$field -> slug]) && $_POST['fields'][$field -> slug] == "male") ? 'selected="selected"' : ''; ?> value="male"><?php esc_html_e('Male', 'wp-mailinglist'); ?></option>
```

### ⚫ XSS — `views/admin/metaboxes/send-mailinglists.php:260` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/send-mailinglists.php
+++ b/views/admin/metaboxes/send-mailinglists.php
@@ -260 +260 @@
+		                                            // FIX: esc_html( $_POST['fields'] )   /* or esc_attr / wp_kses_post depending on context */
 		                                            <option <?php echo (!empty($_POST['fields'][$field -> slug]) && $_POST['fields'][$field -> slug] == "female") ? 'selected="selected"' : ''; ?> value="female"><?php esc_html_e('Female', 'wp-mailinglist'); ?></option>
```

### ⚫ XSS — `views/admin/metaboxes/send-mailinglists.php:284` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/send-mailinglists.php
+++ b/views/admin/metaboxes/send-mailinglists.php
@@ -284 +284 @@
+				// FIX: esc_html( $_POST['status'] )   /* or esc_attr / wp_kses_post depending on context */
 				<label class="newsletters_success"><input <?php echo (empty($_POST['status']) || $_POST['status'] == "active") ? 'checked="checked"' : ''; ?> onclick="update_subscribers();" type="radio" name="status" value="active" id="status_active" /> <?php esc_html_e('Active', 'wp-mailinglist'); ?></label><br/>
```

### ⚫ XSS — `views/admin/metaboxes/send-mailinglists.php:285` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/send-mailinglists.php
+++ b/views/admin/metaboxes/send-mailinglists.php
@@ -285 +285 @@
+				// FIX: esc_html( $_POST['status'] )   /* or esc_attr / wp_kses_post depending on context */
 				<label class="newsletters_error"><input <?php echo (!empty($_POST['status']) && $_POST['status'] == "inactive") ? 'checked="checked"' : ''; ?> onclick="update_subscribers();" type="radio" name="status" value="inactive" id="status_inactive" /> <?php esc_html_e('Inactive', 'wp-mailinglist'); ?></label><br/>
```

### ⚫ XSS — `views/admin/metaboxes/send-mailinglists.php:286` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/send-mailinglists.php
+++ b/views/admin/metaboxes/send-mailinglists.php
@@ -286 +286 @@
+				// FIX: esc_html( $_POST['status'] )   /* or esc_attr / wp_kses_post depending on context */
 				<label class="newsletters_warning"><input <?php echo (!empty($_POST['status']) && $_POST['status'] == "all") ? 'checked="checked"' : ''; ?> onclick="update_subscribers();" type="radio" name="status" value="all" id="status_active" /> <?php esc_html_e('All/Both', 'wp-mailinglist'); ?></label>
```

### ⚫ XSS — `views/admin/metaboxes/send-publish.php:7` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/send-publish.php
+++ b/views/admin/metaboxes/send-publish.php
@@ -7 +7 @@
+				// FIX: esc_html( $_POST['post_id'] )   /* or esc_attr / wp_kses_post depending on context */
 				<label><input <?php echo (!empty($_POST['post_id'])) ? 'disabled="disabled"' : ''; ?> <?php echo (!empty($_POST['post_id']) || (!empty($_POST['publishpost']) && $_POST['publishpost'] == "Y")) ? 'checked="checked"' : ''; ?> type="radio" onclick="jQuery('#publishpostdiv').show();" name="publishpost" value="Y" id="<?php echo esc_html($this -> pre); ?>publishpostY" /> <?php esc_html_e('Yes', 'wp-mailinglist'); ?></label>
```

### ⚫ XSS — `views/admin/metaboxes/send-publish.php:8` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/send-publish.php
+++ b/views/admin/metaboxes/send-publish.php
@@ -8 +8 @@
+				// FIX: esc_html( $_POST['post_id'] )   /* or esc_attr / wp_kses_post depending on context */
 				<label><input <?php echo (!empty($_POST['post_id'])) ? 'disabled="disabled"' : ''; ?> <?php echo (empty($_POST['post_id']) && (empty($_POST['publishpost']) || $_POST['publishpost'] == "N")) ? 'checked="checked"' : ''; ?> type="radio" onclick="jQuery('#publishpostdiv').hide();" name="publishpost" value="N" id="<?php echo esc_html($this -> pre); ?>publishpostN" /> <?php esc_html_e('No', 'wp-mailinglist'); ?></label>
```

### ⚫ XSS — `views/admin/metaboxes/send-publish.php:18` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/send-publish.php
+++ b/views/admin/metaboxes/send-publish.php
@@ -18 +18 @@
+					// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 					<a class="" href="<?php echo esc_url_raw( admin_url('admin.php?page=' . $this -> sections -> history . '&method=unlinkpost&id=' . sanitize_text_field(wp_unslash($_POST['ishistory'])))) ?>" onclick="if (!confirm('<?php esc_html_e('Are you sure you want to unlink this post from this newsletter?', 'wp-mailinglist'); ?>')) { return false; }"><i class="fa fa-unlink"></i></a>
```

### ⚫ XSS — `views/admin/metaboxes/send-publish.php:40` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/send-publish.php
+++ b/views/admin/metaboxes/send-publish.php
@@ -40 +40 @@
+								// FIX: esc_html( $check )   /* or esc_attr / wp_kses_post depending on context */
 								<label><input <?php echo $check = ($isthiscat) ? 'checked="checked"' : ''; ?> type="checkbox" name="cat[]" value="<?php echo esc_attr($category -> cat_ID); ?>" /> <?php echo esc_html( $category -> cat_name); ?></label><br/>
```

### ⚫ XSS — `views/admin/metaboxes/send-publish.php:61` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/send-publish.php
+++ b/views/admin/metaboxes/send-publish.php
@@ -61 +61 @@
+                        // FIX: esc_html( $sel )   /* or esc_attr / wp_kses_post depending on context */
                         <option <?php echo $sel; ?> value="<?php echo esc_html($key); ?>"><?php echo $val; ?></option>
```

### ⚫ XSS — `views/admin/metaboxes/send-publish.php:72` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/send-publish.php
+++ b/views/admin/metaboxes/send-publish.php
@@ -72 +72 @@
+								// FIX: esc_html( $_POST['newsletters_post_type'] )   /* or esc_attr / wp_kses_post depending on context */
 								<option <?php echo (!empty($_POST['newsletters_post_type']) && $_POST['newsletters_post_type'] == $ptypekey) ? 'selected="selected"' : ''; ?> value="<?php echo esc_attr($ptypekey); ?>"><?php echo esc_html( $ptype -> labels -> name); ?></option>
```

### ⚫ XSS — `views/admin/metaboxes/send-publish.php:81` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/send-publish.php
+++ b/views/admin/metaboxes/send-publish.php
@@ -81 +81 @@
+                // FIX: esc_html( $_POST['post_slug'] )   /* or esc_attr / wp_kses_post depending on context */
                 <input class="widefat" type="text" size="25" name="post_slug" value="<?php echo isset($_POST['post_slug']) ?  esc_attr(wp_unslash($_POST['post_slug'])) : ''; ?>" />
```

### ⚫ XSS — `views/admin/metaboxes/send-submit.php:112` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/send-submit.php
+++ b/views/admin/metaboxes/send-submit.php
@@ -112 +112 @@
+								// FIX: esc_html( $_POST['sendrecurringvalue'] )   /* or esc_attr / wp_kses_post depending on context */
 								<?php echo sprintf(__('Send every %s %s', 'wp-mailinglist'), sanitize_text_field(wp_unslash($_POST['sendrecurringvalue'])), sanitize_text_field(wp_unslash($_POST['sendrecurringinterval']), sanitize_text_field(wp_unslash($_POST['sendrecurringlimit'])))); ?>
```

### ⚫ XSS — `views/admin/metaboxes/send-submit.php:113` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/send-submit.php
+++ b/views/admin/metaboxes/send-submit.php
@@ -113 +113 @@
+								// FIX: esc_html( $_POST['sendrecurringlimit'] )   /* or esc_attr / wp_kses_post depending on context */
 								<?php if (!empty($_POST['sendrecurringlimit'])) : ?><?php echo sprintf(__(', %s times', 'wp-mailinglist'), sanitize_text_field(wp_unslash($_POST['sendrecurringlimit']))); ?><?php endif; ?>
```

### ⚫ XSS — `views/admin/metaboxes/send-submit.php:125` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/send-submit.php
+++ b/views/admin/metaboxes/send-submit.php
@@ -125 +125 @@
+                            // FIX: esc_html( $_POST['sendrecurringvalue'] )   /* or esc_attr / wp_kses_post depending on context */
                             <input type="text" name="sendrecurringvalue" value="<?php echo isset($_POST['sendrecurringvalue']) ? esc_attr(wp_unslash($_POST['sendrecurringvalue'])) : ""; ?>" id="sendrecurringvalue" class="widefat" style="width:45px;" />
```

### ⚫ XSS — `views/admin/metaboxes/send-submit.php:127` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/send-submit.php
+++ b/views/admin/metaboxes/send-submit.php
@@ -127 +127 @@
+								// FIX: esc_html( $_POST['sendrecurringinterval'] )   /* or esc_attr / wp_kses_post depending on context */
 								<option <?php echo (!empty($_POST['sendrecurringinterval']) && $_POST['sendrecurringinterval'] == "minutes") ? 'selected="selected"' : ''; ?> value="minutes"><?php esc_html_e('Minutes', 'wp-mailinglist'); ?></option>
```

### ⚫ XSS — `views/admin/metaboxes/send-submit.php:128` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/send-submit.php
+++ b/views/admin/metaboxes/send-submit.php
@@ -128 +128 @@
+								// FIX: esc_html( $_POST['sendrecurringinterval'] )   /* or esc_attr / wp_kses_post depending on context */
 								<option <?php echo (!empty($_POST['sendrecurringinterval']) && $_POST['sendrecurringinterval'] == "hours") ? 'selected="selected"' : ''; ?> value="hours"><?php esc_html_e('Hours', 'wp-mailinglist'); ?></option>
```

### ⚫ XSS — `views/admin/metaboxes/send-submit.php:129` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/send-submit.php
+++ b/views/admin/metaboxes/send-submit.php
@@ -129 +129 @@
+								// FIX: esc_html( $_POST['sendrecurringinterval'] )   /* or esc_attr / wp_kses_post depending on context */
 								<option <?php echo (!empty($_POST['sendrecurringinterval']) && $_POST['sendrecurringinterval'] == "days") ? 'selected="selected"' : ''; ?> value="days"><?php esc_html_e('Days', 'wp-mailinglist'); ?></option>
```

### ⚫ XSS — `views/admin/metaboxes/send-submit.php:130` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/send-submit.php
+++ b/views/admin/metaboxes/send-submit.php
@@ -130 +130 @@
+								// FIX: esc_html( $_POST['sendrecurringinterval'] )   /* or esc_attr / wp_kses_post depending on context */
 								<option <?php echo (!empty($_POST['sendrecurringinterval']) && $_POST['sendrecurringinterval'] == "weeks") ? 'selected="selected"' : ''; ?> value="weeks"><?php esc_html_e('Weeks', 'wp-mailinglist'); ?></option>
```

### ⚫ XSS — `views/admin/metaboxes/send-submit.php:131` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/send-submit.php
+++ b/views/admin/metaboxes/send-submit.php
@@ -131 +131 @@
+								// FIX: esc_html( $_POST['sendrecurringinterval'] )   /* or esc_attr / wp_kses_post depending on context */
 								<option <?php echo (!empty($_POST['sendrecurringinterval']) && $_POST['sendrecurringinterval'] == "months") ? 'selected="selected"' : ''; ?> value="months"><?php esc_html_e('Months', 'wp-mailinglist'); ?></option>
```

### ⚫ XSS — `views/admin/metaboxes/send-submit.php:132` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/send-submit.php
+++ b/views/admin/metaboxes/send-submit.php
@@ -132 +132 @@
+								// FIX: esc_html( $_POST['sendrecurringinterval'] )   /* or esc_attr / wp_kses_post depending on context */
 								<option <?php echo (!empty($_POST['sendrecurringinterval']) && $_POST['sendrecurringinterval'] == "years") ? 'selected="selected"' : ''; ?> value="years"><?php esc_html_e('Years', 'wp-mailinglist'); ?></option>
```

### ⚫ XSS — `views/admin/metaboxes/send-submit.php:143` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/send-submit.php
+++ b/views/admin/metaboxes/send-submit.php
@@ -143 +143 @@
+							// FIX: esc_html( $_POST['sendrecurringlimit'] )   /* or esc_attr / wp_kses_post depending on context */
 							<?php echo sprintf(__('Repeat %s times', 'wp-mailinglist'), '<input type="text" name="sendrecurringlimit" value="' . esc_attr(wp_unslash(sanitize_text_field(wp_unslash($_POST['sendrecurringlimit'])))) . '" id="sendrecurringlimit" class="widefat" style="width:45px;" />'); ?>
```

### ⚫ XSS — `views/admin/metaboxes/send-submit.php:216` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/send-submit.php
+++ b/views/admin/metaboxes/send-submit.php
@@ -216 +216 @@
+						// FIX: esc_html( $_POST['format'] )   /* or esc_attr / wp_kses_post depending on context */
 						<option <?php echo (!empty($_POST['format']) && $_POST['format'] == "html") ? 'selected="selected"' : ''; ?> value="html"><?php esc_html_e('HTML', 'wp-mailinglist'); ?></option>
```

### ⚫ XSS — `views/admin/metaboxes/send-submit.php:217` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/send-submit.php
+++ b/views/admin/metaboxes/send-submit.php
@@ -217 +217 @@
+						// FIX: esc_html( $_POST['format'] )   /* or esc_attr / wp_kses_post depending on context */
 						<option <?php echo (!empty($_POST['format']) && $_POST['format'] == "text") ? 'selected="selected"' : ''; ?> value="text"><?php esc_html_e('TEXT', 'wp-mailinglist'); ?></option>
```

### ⚫ XSS — `views/admin/metaboxes/send-submit.php:314` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/send-submit.php
+++ b/views/admin/metaboxes/send-submit.php
@@ -314 +314 @@
+				// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 				<a href="<?php echo esc_url(wp_nonce_url('?page=' . esc_html($this->sections->history) . '&method=delete&id=' . sanitize_text_field(wp_unslash($_POST['ishistory'])), $this->sections->history . '_delete')); ?>" onclick="if (!confirm('<?php echo esc_js(__('Are you sure you wish to remove this newsletter from your history?', 'wp-mailinglist')); ?>')) { return false; }" title="<?php echo esc_attr(__('Remove this newsletter from your history', 'wp-mailinglist')); ?>" class="submitdelete deletion"><?php esc_html_e('Delete Email', 'wp-mailinglist'); ?></a>
```

### ⚫ XSS — `views/admin/metaboxes/send-theme.php:11` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/send-theme.php
+++ b/views/admin/metaboxes/send-theme.php
@@ -11 +11 @@
+                    // FIX: esc_html( $_POST['theme_id'] )   /* or esc_attr / wp_kses_post depending on context */
                     <div><label><input <?php echo ((isset($_POST['theme_id']) && (!empty($_POST['theme_id']) && $_POST['theme_id'] == $theme_id)) || ((empty($_POST['theme_id']) && $_POST['theme_id'] != "0" && $theme_id == $default_theme_id))) ? 'checked="checked"' : ''; ?> type="radio" name="theme_id" value="<?php echo esc_attr($theme_id); ?>" id="theme<?php echo $theme_id; ?>" /> <?php echo __($theme_title); ?></label>
```

### ⚫ XSS — `views/admin/metaboxes/send/spamscore.php:3` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/send/spamscore.php
+++ b/views/admin/metaboxes/send/spamscore.php
@@ -3 +3 @@
+		// FIX: esc_html( $_POST['spamscore'] )   /* or esc_attr / wp_kses_post depending on context */
 		<iframe width="100%" style="width:100%;" frameborder="0" scrolling="no" class="autoHeight widefat" src="<?php echo esc_url_raw( admin_url('admin-ajax.php?action=newsletters_gauge&value=' . sanitize_text_field(wp_unslash($_POST['spamscore'])) . '&security=' . wp_create_nonce('gauge'))) ?>"></iframe>
```

### ⚫ XSS — `views/admin/metaboxes/settings-general.php:450` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/settings-general.php
+++ b/views/admin/metaboxes/settings-general.php
@@ -450 +450 @@
+                    // FIX: esc_html( $_SERVER['HTTP_HOST'] )   /* or esc_attr / wp_kses_post depending on context */
                     <input class="widefat" type="text" placeholder="<?php echo esc_attr(sanitize_text_field(wp_unslash($_SERVER['HTTP_HOST']))); ?>" name="mailapi_mailgun_domain" value="<?php echo esc_attr(wp_unslash($mailgun_domain)); ?>" id="mailapi_mailgun_domain" />
```

### ⚫ XSS — `views/admin/metaboxes/templates-submit.php:17` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/templates-submit.php
+++ b/views/admin/metaboxes/templates-submit.php
@@ -17 +17 @@
+			// FIX: esc_html( $_REQUEST['continueediting'] )   /* or esc_attr / wp_kses_post depending on context */
 			<label><input style="min-width:0;" <?php echo (!empty($_REQUEST['continueediting'])) ? 'checked="checked"' : ''; ?> type="checkbox" name="continueediting" value="1" id="continueediting" /> <?php esc_html_e('Continue editing?', 'wp-mailinglist'); ?></label>
```

### ⚫ XSS — `views/admin/metaboxes/themes/submit.php:17` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/metaboxes/themes/submit.php
+++ b/views/admin/metaboxes/themes/submit.php
@@ -17 +17 @@
+			// FIX: esc_html( $_REQUEST['continueediting'] )   /* or esc_attr / wp_kses_post depending on context */
 			<label><input style="min-width:0;" <?php echo (!empty($_REQUEST['continueediting'])) ? 'checked="checked"' : ''; ?> type="checkbox" name="continueediting" value="1" id="continueediting" /> <?php esc_html_e('Continue editing?', 'wp-mailinglist'); ?></label>
```

### ⚫ XSS — `views/admin/offsite-wizard.php:10` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/offsite-wizard.php
+++ b/views/admin/offsite-wizard.php
@@ -10 +10 @@
+						// FIX: esc_html( $_POST['formtype'] )   /* or esc_attr / wp_kses_post depending on context */
 						<label><input onclick="jQuery('#formtype_popup_div').show(); jQuery('#formtype_html_div').hide();" <?php echo (empty($_POST['formtype']) || $_POST['formtype'] == "popup") ? 'checked="checked"' : ''; ?> type="radio" name="formtype" value="popup" id="formtype_popup" /> <?php esc_html_e('Popup', 'wp-mailinglist'); ?></label>
```

### ⚫ XSS — `views/admin/offsite-wizard.php:11` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/offsite-wizard.php
+++ b/views/admin/offsite-wizard.php
@@ -11 +11 @@
+						// FIX: esc_html( $_POST['formtype'] )   /* or esc_attr / wp_kses_post depending on context */
 						<label><input onclick="jQuery('#formtype_popup_div').hide(); jQuery('#formtype_html_div').hide();" <?php echo (!empty($_POST['formtype']) && $_POST['formtype'] == "iframe") ? 'checked="checked"' : ''; ?> type="radio" name="formtype" value="iframe" id="formtype_iframe" /> <?php esc_html_e('iFrame', 'wp-mailinglist'); ?></label>
```

### ⚫ XSS — `views/admin/offsite-wizard.php:12` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/offsite-wizard.php
+++ b/views/admin/offsite-wizard.php
@@ -12 +12 @@
+						// FIX: esc_html( $_POST['formtype'] )   /* or esc_attr / wp_kses_post depending on context */
 						<label><input onclick="jQuery('#formtype_popup_div').hide(); jQuery('#formtype_html_div').show();" <?php echo (!empty($_POST['formtype']) && $_POST['formtype'] == "html") ? 'checked="checked"' : ''; ?> type="radio" name="formtype" value="html" id="formtype_html" /> <?php esc_html_e('HTML', 'wp-mailinglist'); ?></label>
```

### ⚫ XSS — `views/admin/offsite-wizard.php:72` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/offsite-wizard.php
+++ b/views/admin/offsite-wizard.php
@@ -72 +72 @@
+							// FIX: esc_html( $_POST['html_fields'] )   /* or esc_attr / wp_kses_post depending on context */
 							<label><input <?php echo (empty($_POST['html_fields']) || (!empty($_POST['html_fields']) && $_POST['html_fields'] == "Y")) ? 'checked="checked"' : ''; ?> type="radio" name="html_fields" value="Y" id="html_fields_Y" /> <?php esc_html_e('Yes', 'wp-mailinglist'); ?></label>
```

### ⚫ XSS — `views/admin/offsite-wizard.php:73` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/offsite-wizard.php
+++ b/views/admin/offsite-wizard.php
@@ -73 +73 @@
+							// FIX: esc_html( $_POST['html_fields'] )   /* or esc_attr / wp_kses_post depending on context */
 							<label><input <?php echo (!empty($_POST['html_fields']) && $_POST['html_fields'] == "N") ? 'checked="checked"' : ''; ?> type="radio" name="html_fields" value="N" id="html_fields_N" /> <?php esc_html_e('No', 'wp-mailinglist'); ?></label>
```

### ⚫ XSS — `views/admin/offsite-wizard.php:87` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/offsite-wizard.php
+++ b/views/admin/offsite-wizard.php
@@ -87 +87 @@
+							// FIX: esc_html( $_POST['fields'] )   /* or esc_attr / wp_kses_post depending on context */
 							<label><input <?php echo (empty($_POST['fields']) || (!empty($_POST['fields']) && $_POST['fields'] == "Y")) ? 'checked="checked"' : ''; ?> type="radio" name="fields" value="Y" id="fieldsY" /> <?php esc_html_e('Yes', 'wp-mailinglist'); ?></label>
```

### ⚫ XSS — `views/admin/offsite-wizard.php:88` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/offsite-wizard.php
+++ b/views/admin/offsite-wizard.php
@@ -88 +88 @@
+							// FIX: esc_html( $_POST['fields'] )   /* or esc_attr / wp_kses_post depending on context */
 							<label><input <?php echo (!empty($_POST['fields']) && $_POST['fields'] == "N") ? 'checked="checked"' : ''; ?> type="radio" name="fields" value="N" id="fieldsN" /> <?php esc_html_e('No', 'wp-mailinglist'); ?></label>
```

### ⚫ XSS — `views/admin/offsite-wizard.php:119` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/offsite-wizard.php
+++ b/views/admin/offsite-wizard.php
@@ -119 +119 @@
+							// FIX: esc_html( $_POST['stylesheet'] )   /* or esc_attr / wp_kses_post depending on context */
 							<label><input <?php echo (empty($_POST['stylesheet']) || (!empty($_POST['stylesheet']) && $_POST['stylesheet'] == "Y")) ? 'checked="checked"' : ''; ?> type="radio" name="stylesheet" value="Y" id="stylesheetY" /> <?php esc_html_e('Yes', 'wp-mailinglist'); ?></label>
```

### ⚫ XSS — `views/admin/offsite-wizard.php:120` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/offsite-wizard.php
+++ b/views/admin/offsite-wizard.php
@@ -120 +120 @@
+							// FIX: esc_html( $_POST['stylesheet'] )   /* or esc_attr / wp_kses_post depending on context */
 							<label><input <?php echo (!empty($_POST['stylesheet']) && $_POST['stylesheet'] == "N") ? 'checked="checked"' : ''; ?> type="radio" name="stylesheet" value="N" id="stylesheetN" /> <?php esc_html_e('No', 'wp-mailinglist'); ?></label>
```

### ⚫ XSS — `views/admin/orders/index.php:15` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/orders/index.php
+++ b/views/admin/orders/index.php
@@ -15 +15 @@
+            // FIX: esc_html( $_POST['searchterm'] )   /* or esc_attr / wp_kses_post depending on context */
             <input id="post-search-input" class="search-input" type="text" name="searchterm" value="<?php echo (!empty($_POST['searchterm'])) ? esc_attr($_POST['searchterm']) : (isset($_GET[$this -> pre . 'searchterm']) ? esc_attr($_GET[$this -> pre . 'searchterm']) : '' ) ; ?>" />
```

### ⚫ XSS — `views/admin/orders/loop.php:155` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/orders/loop.php
+++ b/views/admin/orders/loop.php
@@ -155 +155 @@
+							// FIX: esc_html( $_COOKIE[$this -> pre . 'ordersperpage'] )   /* or esc_attr / wp_kses_post depending on context */
 							<option <?php echo (isset($_COOKIE[$this -> pre . 'ordersperpage']) && $_COOKIE[$this -> pre . 'ordersperpage'] == $s) ? 'selected="selected"' : ''; ?> value="<?php echo wp_kses_post($s); ?>"><?php echo wp_kses_post($s); ?> <?php esc_html_e('orders', 'wp-mailinglist'); ?></option>
```

### ⚫ XSS — `views/admin/orders/loop.php:159` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/orders/loop.php
+++ b/views/admin/orders/loop.php
@@ -159 +159 @@
+							// FIX: esc_html( $_COOKIE[$this -> pre . 'ordersperpage'] )   /* or esc_attr / wp_kses_post depending on context */
 							<option selected="selected" value="<?php echo (int) $_COOKIE[$this -> pre . 'ordersperpage']; ?>"><?php echo (int) $_COOKIE[$this -> pre . 'ordersperpage']; ?></option>
```

### ⚫ XSS — `views/admin/orders/loop.php:171` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/orders/loop.php
+++ b/views/admin/orders/loop.php
@@ -171 +171 @@
+				// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 				window.location = "<?php echo preg_replace("/\&?" . $this -> pre . "page\=(.*)?/si", "", wp_kses_post(sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])))); ?>";
```

### ⚫ XSS — `views/admin/orders/loop.php:178` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/orders/loop.php
+++ b/views/admin/orders/loop.php
@@ -178 +178 @@
+			// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 			window.location = "<?php echo preg_replace("/\&?" . $this -> pre . "page\=(.*)?/si", "", wp_kses_post(sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])))); ?>";
```

### ⚫ XSS — `views/admin/orders/save.php:64` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/orders/save.php
+++ b/views/admin/orders/save.php
@@ -64 +64 @@
+				// FIX: esc_html( $_REQUEST['continueediting'] )   /* or esc_attr / wp_kses_post depending on context */
 				<label><input <?php echo (!empty($_REQUEST['continueediting'])) ? 'checked="checked"' : ''; ?> type="checkbox" name="continueediting" value="1" id="continueediting" /> <?php esc_html_e('Continue editing', 'wp-mailinglist'); ?></label>
```

### ⚫ XSS — `views/admin/queues/loop.php:269` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/queues/loop.php
+++ b/views/admin/queues/loop.php
@@ -269 +269 @@
+							// FIX: esc_html( $_COOKIE[$this -> pre . 'queuesperpage'] )   /* or esc_attr / wp_kses_post depending on context */
 							<option <?php echo (isset($_COOKIE[$this -> pre . 'queuesperpage']) && $_COOKIE[$this -> pre . 'queuesperpage'] == $s) ? 'selected="selected"' : ''; ?> value="<?php echo wp_kses_post($s); ?>"><?php echo wp_kses_post($s); ?> <?php esc_html_e('emails', 'wp-mailinglist'); ?></option>
```

### ⚫ XSS — `views/admin/queues/loop.php:273` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/queues/loop.php
+++ b/views/admin/queues/loop.php
@@ -273 +273 @@
+							// FIX: esc_html( $_COOKIE[$this -> pre . 'queuesperpage'] )   /* or esc_attr / wp_kses_post depending on context */
 							<option selected="selected" value="<?php echo (int) $_COOKIE[$this -> pre . 'queuesperpage']; ?>"><?php echo (int) $_COOKIE[$this -> pre . 'queuesperpage']; ?></option>
```

### ⚫ XSS — `views/admin/queues/loop.php:285` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/queues/loop.php
+++ b/views/admin/queues/loop.php
@@ -285 +285 @@
+				// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 				window.location = "<?php echo preg_replace("/\&?" . $this -> pre . "page\=(.*)?/si", "", wp_kses_post(sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])))); ?>";
```

### ⚫ XSS — `views/admin/queues/loop.php:292` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/queues/loop.php
+++ b/views/admin/queues/loop.php
@@ -292 +292 @@
+			// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 			window.location = "<?php echo preg_replace("/\&?" . $this -> pre . "page\=(.*)?/si", "", wp_kses_post(sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])))); ?>";
```

### ⚫ XSS — `views/admin/send%20copy.php:33` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/send%20copy.php
+++ b/views/admin/send%20copy.php
@@ -33 +33 @@
+		// FIX: esc_html( $_POST['ishistory'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="hidden" id="ishistory" name="ishistory" value="<?php echo sanitize_text_field(wp_unslash($_POST['ishistory'])); ?>" />
```

### ⚫ XSS — `views/admin/send%20copy.php:34` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/send%20copy.php
+++ b/views/admin/send%20copy.php
@@ -34 +34 @@
+		// FIX: esc_html( $_POST['p_id'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="hidden" id="p_id" name="p_id" value="<?php echo sanitize_text_field(wp_unslash($_POST['p_id'])); ?>" />
```

### ⚫ XSS — `views/admin/send%20copy.php:35` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/send%20copy.php
+++ b/views/admin/send%20copy.php
@@ -35 +35 @@
+		// FIX: esc_html( $_POST['inctemplate'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="hidden" name="inctemplate" value="<?php echo sanitize_text_field(wp_unslash($_POST['inctemplate'])); ?>" />
```

### ⚫ XSS — `views/admin/send%20copy.php:36` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/send%20copy.php
+++ b/views/admin/send%20copy.php
@@ -36 +36 @@
+		// FIX: esc_html( $_POST['sendrecurringsent'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="hidden" name="recurringsent" value="<?php echo sanitize_text_field(wp_unslash($_POST['sendrecurringsent'])); ?>" />
```

### ⚫ XSS — `views/admin/send%20copy.php:37` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/send%20copy.php
+++ b/views/admin/send%20copy.php
@@ -37 +37 @@
+		// FIX: esc_html( $_POST['post_id'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="hidden" name="post_id" value="<?php echo sanitize_text_field(wp_unslash($_POST['post_id'])); ?>" />
```

### ⚫ XSS — `views/admin/send%20copy.php:45` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/send%20copy.php
+++ b/views/admin/send%20copy.php
@@ -45 +45 @@
+							// FIX: esc_html( $_POST['subject'] )   /* or esc_attr / wp_kses_post depending on context */
 							<input onclick="jQuery('iframe#content_ifr').attr('tabindex', '2');" tabindex="1" id="title" autocomplete="off" type="text" placeholder="<?php echo esc_attr(wp_unslash(__('Enter email subject here', 'wp-mailinglist'))); ?>" name="subject" value="<?php echo esc_attr(sanitize_text_field(wp_unslash($_POST['subject']))); ?>" />
```

### ⚫ XSS — `views/admin/send-navigation.php:12` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/send-navigation.php
+++ b/views/admin/send-navigation.php
@@ -12 +12 @@
+		// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 		<li><a class="<?php echo ($_GET['page'] == $this -> sections -> settings) ? 'current' : ''; ?>" href="?page=<?php echo esc_html( $this -> sections -> settings); ?>"><?php esc_html_e('General', 'wp-mailinglist'); ?></a></li>
```

### ⚫ XSS — `views/admin/send-navigation.php:13` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/send-navigation.php
+++ b/views/admin/send-navigation.php
@@ -13 +13 @@
+		// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 		<li><a class="<?php echo ($_GET['page'] == $this -> sections -> settings_subscribers) ? 'current' : ''; ?>" href="?page=<?php echo esc_html( $this -> sections -> settings_subscribers); ?>"><?php esc_html_e('Subscribers', 'wp-mailinglist'); ?></a></li>
```

### ⚫ XSS — `views/admin/send-navigation.php:14` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/send-navigation.php
+++ b/views/admin/send-navigation.php
@@ -14 +14 @@
+		// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 		<li><a class="<?php echo ($_GET['page'] == $this -> sections -> settings_templates) ? 'current' : ''; ?>" href="?page=<?php echo esc_html( $this -> sections -> settings_templates); ?>"><?php esc_html_e('System Emails', 'wp-mailinglist'); ?></a></li>
```

### ⚫ XSS — `views/admin/send-navigation.php:15` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/send-navigation.php
+++ b/views/admin/send-navigation.php
@@ -15 +15 @@
+		// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 		<li><a class="<?php echo ($_GET['page'] == $this -> sections -> settings_system) ? 'current' : ''; ?>" href="?page=<?php echo esc_html( $this -> sections -> settings_system); ?>"><?php esc_html_e('System', 'wp-mailinglist'); ?></a></li>
```

### ⚫ XSS — `views/admin/send-navigation.php:16` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/send-navigation.php
+++ b/views/admin/send-navigation.php
@@ -16 +16 @@
+		// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 		<li><a class="<?php echo ($_GET['page'] == $this -> sections -> settings_tasks) ? 'current' : ''; ?>" href="?page=<?php echo esc_html( $this -> sections -> settings_tasks); ?>"><?php esc_html_e('Scheduled Tasks', 'wp-mailinglist'); ?></a></li>
```

### ⚫ XSS — `views/admin/send-navigation.php:17` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/send-navigation.php
+++ b/views/admin/send-navigation.php
@@ -17 +17 @@
+		// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 		<li><a class="<?php echo ($_GET['page'] == $this -> sections -> settings_api) ? 'current' : ''; ?>" href="?page=<?php echo esc_html( $this -> sections -> settings_api); ?>"><?php esc_html_e('API', 'wp-mailinglist'); ?></a></li>
```

### ⚫ XSS — `views/admin/send-post.php:31` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/send-post.php
+++ b/views/admin/send-post.php
@@ -31 +31 @@
+				// FIX: esc_html( $_POST['senddate'] )   /* or esc_attr / wp_kses_post depending on context */
 				<?php esc_html_e('This newsletter will be scheduled for:', 'wp-mailinglist'); ?> <strong><?php echo esc_attr(sanitize_text_field(wp_unslash($_POST['senddate']))); ?></strong>
```

### ⚫ XSS — `views/admin/send-post.php:117` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/send-post.php
+++ b/views/admin/send-post.php
@@ -117 +117 @@
+			// FIX: esc_html( $_POST['sendtype'] )   /* or esc_attr / wp_kses_post depending on context */
 			sendtype = "<?php echo esc_js(sanitize_text_field(wp_unslash($_POST['sendtype']))); ?>";
```

### ⚫ XSS — `views/admin/send-post.php:344` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/send-post.php
+++ b/views/admin/send-post.php
@@ -344 +344 @@
+				// FIX: esc_html( $_POST['senddate'] )   /* or esc_attr / wp_kses_post depending on context */
 				senddate:'<?php echo esc_js(sanitize_text_field(wp_unslash($_POST['senddate']))); ?>'
```

### ⚫ XSS — `views/admin/send.php:74` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/send.php
+++ b/views/admin/send.php
@@ -74 +74 @@
+        // FIX: esc_html( $_POST['ishistory'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" id="ishistory" name="ishistory" value="<?php echo isset($_POST['ishistory']) ? esc_attr($_POST['ishistory']) : ''; ?>" />
```

### ⚫ XSS — `views/admin/send.php:75` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/send.php
+++ b/views/admin/send.php
@@ -75 +75 @@
+        // FIX: esc_html( $_POST['p_id'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" id="p_id" name="p_id" value="<?php echo isset($_POST['p_id']) ? esc_attr($_POST['p_id']) : ''; ?>" />
```

### ⚫ XSS — `views/admin/send.php:76` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/send.php
+++ b/views/admin/send.php
@@ -76 +76 @@
+        // FIX: esc_html( $_POST['inctemplate'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="inctemplate" value="<?php echo isset($_POST['inctemplate']) ? esc_attr($_POST['inctemplate']) : ""; ?>" />
```

### ⚫ XSS — `views/admin/send.php:79` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/send.php
+++ b/views/admin/send.php
@@ -79 +79 @@
+        // FIX: esc_html( $_POST['sendrecurringsent'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="recurringsent" value="<?php echo isset($_POST['sendrecurringsent']) ? esc_attr(wp_unslash($_POST['sendrecurringsent'])) : ""; ?>" />
```

### ⚫ XSS — `views/admin/send.php:80` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/send.php
+++ b/views/admin/send.php
@@ -80 +80 @@
+        // FIX: esc_html( $_POST['post_id'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="post_id" value="<?php echo isset($_POST['post_id']) ? esc_attr(wp_unslash($_POST['post_id'])) : ''; ?>" />
```

### ⚫ XSS — `views/admin/send.php:88` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/send.php
+++ b/views/admin/send.php
@@ -88 +88 @@
+                            // FIX: esc_html( $_POST['subject'] )   /* or esc_attr / wp_kses_post depending on context */
                             <input onclick="jQuery('iframe#content_ifr').attr('tabindex', '2');" tabindex="1" id="title" autocomplete="off" type="text" placeholder="<?php echo esc_attr(wp_unslash(__('Enter email subject here', 'wp-mailinglist'))); ?>" name="subject" value="<?php echo isset($_POST['subject']) ? esc_attr(wp_unslash($_POST['subject'])) : '' ; ?>" />
```

### ⚫ XSS — `views/admin/send.php:221` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/send.php
+++ b/views/admin/send.php
@@ -221 +221 @@
+                                        // FIX: esc_html( $_POST['ishistory'] )   /* or esc_attr / wp_kses_post depending on context */
                                         id: 'newsletters-builder-<?php echo esc_js($_POST['ishistory']); ?>',
```

### ⚫ XSS — `views/admin/settings-navigation.php:6` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/settings-navigation.php
+++ b/views/admin/settings-navigation.php
@@ -6 +6 @@
+		// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 		<li><a class="<?php echo ($_GET['page'] == $this -> sections -> settings) ? 'current' : ''; ?>" href="?page=<?php echo esc_html( $this -> sections -> settings); ?>"><i class="fa fa-cogs"></i> <?php esc_html_e('General', 'wp-mailinglist'); ?></a></li>
```

### ⚫ XSS — `views/admin/settings-navigation.php:7` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/settings-navigation.php
+++ b/views/admin/settings-navigation.php
@@ -7 +7 @@
+		// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 		<li><a class="<?php echo ($_GET['page'] == $this -> sections -> settings_subscribers) ? 'current' : ''; ?>" href="?page=<?php echo esc_html( $this -> sections -> settings_subscribers); ?>"><i class="fa fa-users"></i> <?php esc_html_e('Subscribers', 'wp-mailinglist'); ?></a></li>
```

### ⚫ XSS — `views/admin/settings-navigation.php:8` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/settings-navigation.php
+++ b/views/admin/settings-navigation.php
@@ -8 +8 @@
+		// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 		<li><a class="<?php echo ($_GET['page'] == $this -> sections -> settings_templates) ? 'current' : ''; ?>" href="?page=<?php echo esc_html( $this -> sections -> settings_templates); ?>"><i class="fa fa-envelope"></i> <?php esc_html_e('System Emails', 'wp-mailinglist'); ?></a></li>
```

### ⚫ XSS — `views/admin/settings-navigation.php:9` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/settings-navigation.php
+++ b/views/admin/settings-navigation.php
@@ -9 +9 @@
+		// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 		<li><a class="<?php echo ($_GET['page'] == $this -> sections -> settings_system) ? 'current' : ''; ?>" href="?page=<?php echo esc_html( $this -> sections -> settings_system); ?>"><i class="fa fa-wordpress"></i> <?php esc_html_e('System', 'wp-mailinglist'); ?></a></li>
```

### ⚫ XSS — `views/admin/settings-navigation.php:10` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/settings-navigation.php
+++ b/views/admin/settings-navigation.php
@@ -10 +10 @@
+		// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 		<li><a class="<?php echo ($_GET['page'] == $this -> sections -> settings_tasks) ? 'current' : ''; ?>" href="?page=<?php echo esc_html( $this -> sections -> settings_tasks); ?>"><i class="fa fa-clock-o"></i> <?php esc_html_e('Scheduled Tasks', 'wp-mailinglist'); ?></a></li>
```

### ⚫ XSS — `views/admin/settings-navigation.php:11` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/settings-navigation.php
+++ b/views/admin/settings-navigation.php
@@ -11 +11 @@
+		// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 		<li><a class="<?php echo ($_GET['page'] == $this -> sections -> settings_api) ? 'current' : ''; ?>" href="?page=<?php echo esc_html( $this -> sections -> settings_api); ?>"><i class="fa fa-code"></i> <?php esc_html_e('API', 'wp-mailinglist'); ?></a></li>
```

### ⚫ XSS — `views/admin/settings-navigation.php:12` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/settings-navigation.php
+++ b/views/admin/settings-navigation.php
@@ -12 +12 @@
+        // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
         <li><a class="<?php echo ($_GET['page'] == $this -> sections -> view_logs) ? 'current' : ''; ?>" href="?page=<?php echo esc_html( $this -> sections -> view_logs); ?>"><i class="fa fa-bug"></i> <?php esc_html_e('View Logs', 'wp-mailinglist'); ?></a></li>
```

### ⚫ XSS — `views/admin/settings-submitserial.php:19` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/settings-submitserial.php
+++ b/views/admin/settings-submitserial.php
@@ -19 +19 @@
+						// FIX: esc_html( $_POST['serial'] )   /* or esc_attr / wp_kses_post depending on context */
 						<input style="width:320px;" class="widefat" type="text" name="serial" value="<?php echo esc_attr(sanitize_text_field(wp_unslash($_POST['serial']))); ?>" id="serial" />
```

### ⚫ XSS — `views/admin/submitserial.php:36` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/submitserial.php
+++ b/views/admin/submitserial.php
@@ -36 +36 @@
+                // FIX: esc_html( $_POST['serialkey'] )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="text" class="widefat" style="width:400px;" name="serialkey" value="<?php echo esc_attr(sanitize_text_field(wp_unslash($_POST['serialkey']))); ?>" /><br/>
```

### ⚫ XSS — `views/admin/subscribers/bounces.php:10` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/subscribers/bounces.php
+++ b/views/admin/subscribers/bounces.php
@@ -10 +10 @@
+	// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 	<form id="posts-filter" action="<?php echo wp_kses_post(sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI']))); ?>" method="post">
```

### ⚫ XSS — `views/admin/subscribers/bounces.php:13` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/subscribers/bounces.php
+++ b/views/admin/subscribers/bounces.php
@@ -13 +13 @@
+                // FIX: esc_html( $_GET['showall'] )   /* or esc_attr / wp_kses_post depending on context */
                 <li><?php echo (empty($_GET['showall'])) ? $paginate -> allcount : count($bounces); ?> <?php esc_html_e('bounces', 'wp-mailinglist'); ?> |</li>
```

### ⚫ XSS — `views/admin/subscribers/bounces.php:22` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/subscribers/bounces.php
+++ b/views/admin/subscribers/bounces.php
@@ -22 +22 @@
+			// FIX: esc_html( $_POST['searchterm'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input id="post-search-input" class="search-input" type="text" name="searchterm" value="<?php echo (!empty($_POST['searchterm'])) ? esc_attr(sanitize_text_field(wp_unslash($_POST['searchterm']))) : esc_attr(sanitize_text_field(wp_unslash($_GET[$this -> pre . 'searchterm']))); ?>" />
```

### ⚫ XSS — `views/admin/subscribers/bounces.php:62` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/subscribers/bounces.php
+++ b/views/admin/subscribers/bounces.php
@@ -62 +62 @@
+    		// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
     		<input type="hidden" name="<?php echo esc_html($this -> pre); ?>searchterm" value="<?php echo esc_attr(sanitize_text_field($_GET[$this -> pre . 'searchterm'])); ?>" />
```

### ⚫ XSS — `views/admin/subscribers/bounces.php:279` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/subscribers/bounces.php
+++ b/views/admin/subscribers/bounces.php
@@ -279 +279 @@
+							// FIX: esc_html( $_COOKIE[$this -> pre . 'bouncesperpage'] )   /* or esc_attr / wp_kses_post depending on context */
 							<option <?php echo (isset($_COOKIE[$this -> pre . 'bouncesperpage']) && $_COOKIE[$this -> pre . 'bouncesperpage'] == $s) ? 'selected="selected"' : ''; ?> value="<?php echo wp_kses_post($s); ?>"><?php echo wp_kses_post($s); ?> <?php esc_html_e('bounces', 'wp-mailinglist'); ?></option>
```

### ⚫ XSS — `views/admin/subscribers/bounces.php:283` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/subscribers/bounces.php
+++ b/views/admin/subscribers/bounces.php
@@ -283 +283 @@
+							// FIX: esc_html( $_COOKIE[$this -> pre . 'bouncesperpage'] )   /* or esc_attr / wp_kses_post depending on context */
 							<option selected="selected" value="<?php echo (int) $_COOKIE[$this -> pre . 'bouncesperpage']; ?>"><?php echo (int) $_COOKIE[$this -> pre . 'bouncesperpage']; ?></option>
```

### ⚫ XSS — `views/admin/subscribers/bounces.php:295` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/subscribers/bounces.php
+++ b/views/admin/subscribers/bounces.php
@@ -295 +295 @@
+				// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 				window.location = "<?php echo preg_replace("/\&?" . $this -> pre . "page\=(.*)?/si", "", wp_kses_post(sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])))); ?>";
```

### ⚫ XSS — `views/admin/subscribers/index.php:18` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/subscribers/index.php
+++ b/views/admin/subscribers/index.php
@@ -18 +18 @@
+	// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 	<form id="posts-filter" action="<?php echo wp_kses_post(sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI']))); ?>" method="post">
```

### ⚫ XSS — `views/admin/subscribers/index.php:22` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/subscribers/index.php
+++ b/views/admin/subscribers/index.php
@@ -22 +22 @@
+                // FIX: esc_html( $_GET['showall'] )   /* or esc_attr / wp_kses_post depending on context */
                 <li><?php echo (empty($_GET['showall'])) ? $paginate -> allcount : count($subscribers); ?> <?php esc_html_e('subscribers', 'wp-mailinglist'); ?> |</li>
```

### ⚫ XSS — `views/admin/subscribers/index.php:31` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/subscribers/index.php
+++ b/views/admin/subscribers/index.php
@@ -31 +31 @@
+			// FIX: esc_html( $_POST['searchterm'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input id="post-search-input" class="search-input" type="text" name="searchterm" value="<?php echo (!empty($_POST['searchterm'])) ? sanitize_text_field(esc_attr($_POST['searchterm'])) : (isset($_GET[$this -> pre . 'searchterm']) ? sanitize_text_field(esc_attr($_GET[$this -> pre . 'searchterm'])) : ''); ?>" />
```

### ⚫ XSS — `views/admin/subscribers/index.php:42` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/subscribers/index.php
+++ b/views/admin/subscribers/index.php
@@ -42 +42 @@
+    		// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
     		<input type="hidden" name="<?php echo esc_html($this -> pre); ?>searchterm" value="<?php echo esc_attr(sanitize_text_field(wp_unslash($_GET[$this -> pre . 'searchterm']))); ?>" />
```

### ⚫ XSS — `views/admin/subscribers/loop.php:841` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/subscribers/loop.php
+++ b/views/admin/subscribers/loop.php
@@ -841 +841 @@
+							// FIX: esc_html( $_COOKIE[$this -> pre . 'subscribersperpage'] )   /* or esc_attr / wp_kses_post depending on context */
 							<option <?php echo (isset($_COOKIE[$this -> pre . 'subscribersperpage']) && $_COOKIE[$this -> pre . 'subscribersperpage'] == $s) ? 'selected="selected"' : ''; ?> value="<?php echo esc_html($s); ?>"><?php echo esc_html($s); ?> <?php _e('subscribers', 'wp-mailinglist'); ?></option>
```

### ⚫ XSS — `views/admin/subscribers/loop.php:845` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/subscribers/loop.php
+++ b/views/admin/subscribers/loop.php
@@ -845 +845 @@
+							// FIX: esc_html( $_COOKIE[$this -> pre . 'subscribersperpage'] )   /* or esc_attr / wp_kses_post depending on context */
 							<option selected="selected" value="<?php echo (int) $_COOKIE[$this -> pre . 'subscribersperpage']; ?>"><?php echo (int) $_COOKIE[$this -> pre . 'subscribersperpage']; ?></option>
```

### ⚫ XSS — `views/admin/subscribers/loop.php:857` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/subscribers/loop.php
+++ b/views/admin/subscribers/loop.php
@@ -857 +857 @@
+				// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 				window.location = "<?php echo preg_replace("/\&?" . $this -> pre . "page\=(.*)?/si", "", wp_kses_post(sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])))); ?>";
```

### ⚫ XSS — `views/admin/subscribers/loop.php:864` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/subscribers/loop.php
+++ b/views/admin/subscribers/loop.php
@@ -864 +864 @@
+			// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 			window.location = "<?php echo preg_replace("/\&?" . $this -> pre . "page\=(.*)?/si", "", wp_kses_post(sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])))); ?>";
```

### ⚫ XSS — `views/admin/subscribers/save.php:190` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/subscribers/save.php
+++ b/views/admin/subscribers/save.php
@@ -190 +190 @@
+				// FIX: esc_html( $_REQUEST['continueediting'] )   /* or esc_attr / wp_kses_post depending on context */
 				<label><input <?php echo (!empty($_REQUEST['continueediting'])) ? 'checked="checked"' : ''; ?> type="checkbox" name="continueediting" value="1" id="continueediting" /> <?php esc_html_e('Continue editing', 'wp-mailinglist'); ?></label>
```

### ⚫ XSS — `views/admin/subscribers/unsubscribes.php:7` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/subscribers/unsubscribes.php
+++ b/views/admin/subscribers/unsubscribes.php
@@ -7 +7 @@
+	// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 	<form id="posts-filter" action="<?php echo wp_kses_post(sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI']))); ?>" method="post">
```

### ⚫ XSS — `views/admin/subscribers/unsubscribes.php:10` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/subscribers/unsubscribes.php
+++ b/views/admin/subscribers/unsubscribes.php
@@ -10 +10 @@
+                // FIX: esc_html( $_GET['showall'] )   /* or esc_attr / wp_kses_post depending on context */
                 <li><?php echo (empty($_GET['showall'])) ? $paginate -> allcount : count($unsubscribes); ?> <?php esc_html_e('unsubscribes', 'wp-mailinglist'); ?> |</li>
```

### ⚫ XSS — `views/admin/subscribers/unsubscribes.php:19` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/subscribers/unsubscribes.php
+++ b/views/admin/subscribers/unsubscribes.php
@@ -19 +19 @@
+			// FIX: esc_html( $_POST['searchterm'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input id="post-search-input" class="search-input" type="text" name="searchterm" value="<?php echo (!empty($_POST['searchterm'])) ? esc_html_e(sanitize_text_field(wp_unslash($_POST['searchterm']))) : esc_html_e(sanitize_text_field(wp_unslash($_GET[$this -> pre . 'searchterm']))); ?>" />
```

### ⚫ XSS — `views/admin/subscribers/unsubscribes.php:201` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/subscribers/unsubscribes.php
+++ b/views/admin/subscribers/unsubscribes.php
@@ -201 +201 @@
+							// FIX: esc_html( $_COOKIE[$this -> pre . 'unsubscribesperpage'] )   /* or esc_attr / wp_kses_post depending on context */
 							<option <?php echo (isset($_COOKIE[$this -> pre . 'unsubscribesperpage']) && $_COOKIE[$this -> pre . 'unsubscribesperpage'] == $s) ? 'selected="selected"' : ''; ?> value="<?php echo wp_kses_post($s); ?>"><?php echo wp_kses_post($s); ?> <?php esc_html_e('unsubscribes', 'wp-mailinglist'); ?></option>
```

### ⚫ XSS — `views/admin/subscribers/unsubscribes.php:205` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/subscribers/unsubscribes.php
+++ b/views/admin/subscribers/unsubscribes.php
@@ -205 +205 @@
+							// FIX: esc_html( $_COOKIE[$this -> pre . 'unsubscribesperpage'] )   /* or esc_attr / wp_kses_post depending on context */
 							<option selected="selected" value="<?php echo (int) $_COOKIE[$this -> pre . 'unsubscribesperpage']; ?>"><?php echo (int) $_COOKIE[$this -> pre . 'unsubscribesperpage']; ?></option>
```

### ⚫ XSS — `views/admin/subscribers/unsubscribes.php:217` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/subscribers/unsubscribes.php
+++ b/views/admin/subscribers/unsubscribes.php
@@ -217 +217 @@
+				// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 				window.location = "<?php echo preg_replace("/\&?" . $this -> pre . "page\=(.*)?/si", "", wp_kses_post(sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])))); ?>";
```

### ⚫ XSS — `views/admin/templates/index.php:14` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/templates/index.php
+++ b/views/admin/templates/index.php
@@ -14 +14 @@
+            // FIX: esc_html( $_POST['searchterm'] )   /* or esc_attr / wp_kses_post depending on context */
             <input id="post-search-input" class="search-input" type="text" name="searchterm" value="<?php echo (!empty($_POST['searchterm'])) ? esc_attr($_POST['searchterm']) : (isset($_GET[$this -> pre . 'searchterm']) ? esc_attr($_GET[$this -> pre . 'searchterm']) : '' ) ; ?>" />
```

### ⚫ XSS — `views/admin/templates/loop.php:128` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/templates/loop.php
+++ b/views/admin/templates/loop.php
@@ -128 +128 @@
+							// FIX: esc_html( $_COOKIE[$this -> pre . 'templatesperpage'] )   /* or esc_attr / wp_kses_post depending on context */
 							<option <?php echo (!empty($_COOKIE[$this -> pre . 'templatesperpage']) && $_COOKIE[$this -> pre . 'templatesperpage'] == $p) ? 'selected="selected"' : ''; ?> value="<?php echo esc_html( $p); ?>"><?php echo wp_kses_post($p); ?> <?php esc_html_e('per page', 'wp-mailinglist'); ?></option>
```

### ⚫ XSS — `views/admin/templates/loop.php:132` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/templates/loop.php
+++ b/views/admin/templates/loop.php
@@ -132 +132 @@
+							// FIX: esc_html( $_COOKIE[$this -> pre . 'templatesperpage'] )   /* or esc_attr / wp_kses_post depending on context */
 							<option selected="selected" value="<?php echo (int) $_COOKIE[$this -> pre . 'templatesperpage']; ?>"><?php echo (int) $_COOKIE[$this -> pre . 'templatesperpage']; ?></option>
```

### ⚫ XSS — `views/admin/templates/loop.php:140` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/templates/loop.php
+++ b/views/admin/templates/loop.php
@@ -140 +140 @@
+					// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 					window.location = "<?php echo preg_replace("/\&?" . $this -> pre . "page\=(.*)?/si", "", wp_kses_post(sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])))); ?>";
```

### ⚫ XSS — `views/admin/templates/loop.php:146` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/templates/loop.php
+++ b/views/admin/templates/loop.php
@@ -146 +146 @@
+					// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 					window.location = "<?php echo preg_replace("/\&?" . $this -> pre . "page\=(.*)?/si", "", wp_kses_post(sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])))); ?>";
```

### ⚫ XSS — `views/admin/testsettings.php:24` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/testsettings.php
+++ b/views/admin/testsettings.php
@@ -24 +24 @@
+	            // FIX: esc_html( $_POST['testemail'] )   /* or esc_attr / wp_kses_post depending on context */
 	            <input tabindex="1" class="widefat" type="text" style="width:400px;" name="testemail" id="testemail" value="<?php echo wp_kses_post(sanitize_text_field(wp_unslash($_POST['testemail']))); ?>" />
```

### ⚫ XSS — `views/admin/testsettings.php:30` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/testsettings.php
+++ b/views/admin/testsettings.php
@@ -30 +30 @@
+	        	// FIX: esc_html( $_POST['subject'] )   /* or esc_attr / wp_kses_post depending on context */
 	        	<input tabindex="2" class="widefat" style="width:400px;" type="text" name="subject" id="subject" value="<?php echo wp_kses_post(sanitize_text_field(wp_unslash($_POST['subject']))); ?>" />
```

### ⚫ XSS — `views/admin/testsettings.php:36` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/testsettings.php
+++ b/views/admin/testsettings.php
@@ -36 +36 @@
+	        	// FIX: esc_html( $_POST['message'] )   /* or esc_attr / wp_kses_post depending on context */
 	        	<textarea name="message" id="message" rows="5" class="widefat" style="width:400px;" cols="100%"><?php echo wp_kses_post(sanitize_text_field(wp_unslash($_POST['message']))); ?></textarea>
```

### ⚫ XSS — `views/admin/testsettings.php:40` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/testsettings.php
+++ b/views/admin/testsettings.php
@@ -40 +40 @@
+	        	// FIX: esc_html( $_POST['testattachment'] )   /* or esc_attr / wp_kses_post depending on context */
 	        	<label><input <?php echo (!empty($_POST['testattachment'])) ? 'checked="checked"' : ''; ?> type="checkbox" name="testattachment" value="1" /> <?php esc_html_e('Include a test attachment', 'wp-mailinglist'); ?></label>
```

### ⚫ XSS — `views/admin/themes/index.php:18` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/themes/index.php
+++ b/views/admin/themes/index.php
@@ -18 +18 @@
+			// FIX: esc_html( $_GET['showall'] )   /* or esc_attr / wp_kses_post depending on context */
 			<li><?php echo (empty($_GET['showall'])) ? $paginate -> allcount : count($themes); ?> <?php esc_html_e('templates', 'wp-mailinglist'); ?> |</li>
```

### ⚫ XSS — `views/admin/themes/index.php:26` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/themes/index.php
+++ b/views/admin/themes/index.php
@@ -26 +26 @@
+			// FIX: esc_html( $_POST['searchterm'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input id="post-search-input" class="search-input" type="text" name="searchterm" value="<?php echo (!empty($_POST['searchterm'])) ? sanitize_text_field(esc_attr($_POST['searchterm'])) : (isset($_GET[$this -> pre . 'searchterm']) ? sanitize_text_field(esc_attr($_GET[$this -> pre . 'searchterm'])) : ''); ?>" />
```

### ⚫ XSS — `views/admin/themes/loop.php:269` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/themes/loop.php
+++ b/views/admin/themes/loop.php
@@ -269 +269 @@
+                                // FIX: esc_html( $_COOKIE[ $this->pre . 'themesperpage' ] )   /* or esc_attr / wp_kses_post depending on context */
                                 value="<?php echo (int) $_COOKIE[ $this->pre . 'themesperpage' ]; ?>">
```

### ⚫ XSS — `views/admin/themes/loop.php:270` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/themes/loop.php
+++ b/views/admin/themes/loop.php
@@ -270 +270 @@
+							// FIX: esc_html( $_COOKIE[ $this->pre . 'themesperpage' ] )   /* or esc_attr / wp_kses_post depending on context */
 							<?php echo (int) $_COOKIE[ $this->pre . 'themesperpage' ]; ?>
```

### ⚫ XSS — `views/admin/themes/loop.php:280` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/themes/loop.php
+++ b/views/admin/themes/loop.php
@@ -280 +280 @@
+                    // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
                     window.location = "<?php echo preg_replace( "/\&?" . $this->pre . "page\=(.*)?/si", "", wp_kses_post( sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) ) ); ?>";
```

### ⚫ XSS — `views/admin/themes/loop.php:288` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/themes/loop.php
+++ b/views/admin/themes/loop.php
@@ -288 +288 @@
+                    // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
                     window.location = "<?php echo preg_replace( "/\&?" . $this->pre . "page\=(.*)?/si", "", wp_kses_post( sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) ) ); ?>";
```

### ⚫ XSS — `views/admin/themes/save-ajax.php:120` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/themes/save-ajax.php
+++ b/views/admin/themes/save-ajax.php
@@ -120 +120 @@
+	// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 	jQuery.post(newsletters_ajaxurl + 'action=newsletters_themeedit&security=<?php echo esc_html( wp_create_nonce('themeedit')); ?>&id=<?php echo sanitize_text_field(wp_unslash($_GET['id'])); ?>', formvalues, function(response) {
```

### ⚫ XSS — `views/default/unsubscribe-success.php:29` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/default/unsubscribe-success.php
+++ b/views/default/unsubscribe-success.php
@@ -29 +29 @@
+			// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 			<form action="<?php echo wp_kses_post(sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI']))); ?>" method="post">
```

### ⚫ XSS — `views/default/unsubscribe-user.php:20` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/default/unsubscribe-user.php
+++ b/views/default/unsubscribe-user.php
@@ -20 +20 @@
+		// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 		<form action="<?php echo wp_kses_post(sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI']))); ?>" method="post">
```

### ⚫ XSS — `views/default2/feed-newsletters.php:4` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/default2/feed-newsletters.php
+++ b/views/default2/feed-newsletters.php
@@ -4 +4 @@
+		// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 		<atom:link href="<?php echo esc_attr(wp_unslash(home_url($_SERVER['REQUEST_URI']))); ?>" rel="self" type="application/rss+xml" />
```

### ⚫ XSS — `views/default2/functions.php:170` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/default2/functions.php
+++ b/views/default2/functions.php
@@ -170 +170 @@
+					// FIX: esc_html( $_POST['wpmlerrors'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="text" class="form-control wpmlpredate wpmltext wpml wpmlpredate<?php echo ((!empty($_POST['wpmlerrors'][$field -> slug])) ? ' ' . 'wpmlfielderror' : ''); ?>" value="<?php echo esc_attr(wp_unslash($currentDate)); ?>" name="<?php echo esc_html( $field -> slug); ?>" id="wpml-<?php echo esc_html( $optinid . $field -> slug); ?>" />
```

### ⚫ XSS — `views/default2/management/login.php:52` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/default2/management/login.php
+++ b/views/default2/management/login.php
@@ -52 +52 @@
+							// FIX: esc_html( $_POST['password'] )   /* or esc_attr / wp_kses_post depending on context */
 							<input class="form-control" type="password" name="password" value="<?php echo esc_attr(sanitize_text_field(wp_unslash($_POST['password']))); ?>" id="password" />
```

### ⚫ XSS — `views/default2/unsubscribe-success.php:29` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/default2/unsubscribe-success.php
+++ b/views/default2/unsubscribe-success.php
@@ -29 +29 @@
+			// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 			<form action="<?php echo wp_kses_post(sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI']))); ?>" method="post">
```

### ⚫ XSS — `views/default2/unsubscribe-user.php:20` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/default2/unsubscribe-user.php
+++ b/views/default2/unsubscribe-user.php
@@ -20 +20 @@
+		// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 		<form action="<?php echo wp_kses_post(sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI']))); ?>" method="post">
```

### ⚫ XSS — `wp-mailinglist-api.php:301` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist-api.php
+++ b/wp-mailinglist-api.php
@@ -301 +301 @@
+		// FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
 		echo wp_json_encode($data);
```

### ⚫ XSS — `wp-mailinglist-plugin.php:1520` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist-plugin.php
+++ b/wp-mailinglist-plugin.php
@@ -1520 +1520 @@
+				    				// FIX: esc_html( $post )   /* or esc_attr / wp_kses_post depending on context */
 				    				<span class="insertfieldslistbutton"><a href="" onclick="insert_post('<?php echo esc_html( $post -> ID); ?>', false); return false;" class="button button-secondary press" title="<?php echo esc_attr(wp_unslash($this -> language_use(sanitize_text_field(wp_unslash($_POST['language'])), $post -> post_title, false))); ?>"><?php echo esc_html( $this -> language_use(sanitize_text_field(wp_unslash($_POST['language'])), $post -> post_title, false)); ?></a></span>
```

### ⚫ XSS — `wp-mailinglist-plugin.php:2704` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist-plugin.php
+++ b/wp-mailinglist-plugin.php
@@ -2704 +2704 @@
+								// FIX: esc_html( $form )   /* or esc_attr / wp_kses_post depending on context */
 								echo '<div class="newsletters-acknowledgement">' . wpautop(esc_html($form -> confirmation_message)) . '</div>';
```

### ⚫ XSS — `wp-mailinglist-plugin.php:3215` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist-plugin.php
+++ b/wp-mailinglist-plugin.php
@@ -3215 +3215 @@
+							// FIX: esc_html( $_GET['title'] )   /* or esc_attr / wp_kses_post depending on context */
 							<title><?php echo urldecode(esc_html(isset($_GET['title']) ? $_GET['title'] : '')); ?></title>
```

### ⚫ XSS — `wp-mailinglist-plugin.php:4880` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist-plugin.php
+++ b/wp-mailinglist-plugin.php
@@ -4880 +4880 @@
+			// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 			if (empty($_POST)) { ?><div id="<?php echo esc_html($this -> pre); ?>submitserial"><?php }
```

### ⚫ XSS — `wp-mailinglist-plugin.php:8694` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist-plugin.php
+++ b/wp-mailinglist-plugin.php
@@ -8694 +8694 @@
+							// FIX: esc_html( $placeholder )   /* or esc_attr / wp_kses_post depending on context */
 							echo '<input' . $placeholder . ' class="form-control ' . $this -> pre . ' ' . $this -> pre . 'text' . ((!empty($Subscriber -> errors[$field -> slug])) ? ' newsletters_fielderror' : '') . '" id="' . $this -> pre . '-' . $optinid . '' . $field -> slug . '" ' . $tabindex  . ' type="text" name="' . $fieldname . '" value="' . esc_attr(wp_unslash($fieldvalue)) . '" />';
```

### ⚫ DESERIALIZE — `wp-mailinglist-plugin.php:8873` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist-plugin.php
+++ b/wp-mailinglist-plugin.php
@@ -8873 +8873 @@
+		                                // FIX: json_decode($maybe_unserialized) OR unserialize($maybe_unserialized, ['allowed_classes' => false])
 		                                $maybe_unserialized = @unserialize($fieldvalue, array('allowed_classes' => false));
```

### ⚫ XSS — `wp-mailinglist-plugin.php:8948` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist-plugin.php
+++ b/wp-mailinglist-plugin.php
@@ -8948 +8948 @@
+										// FIX: esc_html( $fieldvalue )   /* or esc_attr / wp_kses_post depending on context */
 										<option <?php echo (!empty($fieldvalue) && $fieldvalue == $id) ? 'selected="selected"' : ''; ?> value="<?php echo esc_attr($id); ?>"><?php echo esc_html( $value); ?></option>
```

### ⚫ DESERIALIZE — `wp-mailinglist-plugin.php:8963` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist-plugin.php
+++ b/wp-mailinglist-plugin.php
@@ -8963 +8963 @@
+									// FIX: json_decode($maybe_unserialized) OR unserialize($maybe_unserialized, ['allowed_classes' => false])
 									$maybe_unserialized = @unserialize($fieldvalue, array('allowed_classes' => false));
```

### ⚫ XSS — `wp-mailinglist-plugin.php:9014` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist-plugin.php
+++ b/wp-mailinglist-plugin.php
@@ -9014 +9014 @@
+								// FIX: esc_html( $fieldvalue )   /* or esc_attr / wp_kses_post depending on context */
 								<option <?php echo (!empty($fieldvalue) && $fieldvalue == "male") ? 'selected="selected"' : ''; ?> value="male"><?php esc_html_e('Male', 'wp-mailinglist'); ?></option>
```

### ⚫ XSS — `wp-mailinglist-plugin.php:9015` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist-plugin.php
+++ b/wp-mailinglist-plugin.php
@@ -9015 +9015 @@
+								// FIX: esc_html( $fieldvalue )   /* or esc_attr / wp_kses_post depending on context */
 								<option <?php echo (!empty($fieldvalue) && $fieldvalue == "female") ? 'selected="selected"' : ''; ?> value="female"><?php esc_html_e('Female', 'wp-mailinglist'); ?></option>
```

### ⚫ XSS — `wp-mailinglist-plugin.php:9062` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist-plugin.php
+++ b/wp-mailinglist-plugin.php
@@ -9062 +9062 @@
+							// FIX: esc_html( $Html )   /* or esc_attr / wp_kses_post depending on context */
 							echo wp_kses_post( $Html -> file_custom_field($fieldvalue, $field -> filesizelimit, $filetypes, $field, true));
```

### ⚫ XSS — `wp-mailinglist-plugin.php:9063` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist-plugin.php
+++ b/wp-mailinglist-plugin.php
@@ -9063 +9063 @@
+							// FIX: esc_html( $field )   /* or esc_attr / wp_kses_post depending on context */
 							echo '<input id="newsletters_oldfile_' . $field -> id . '" type="hidden" name="oldfiles[' . $field -> slug . ']" value="' . esc_attr(wp_unslash($fieldvalue)) . '" />';
```

### ⚫ XSS — `wp-mailinglist-plugin.php:12052` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist-plugin.php
+++ b/wp-mailinglist-plugin.php
@@ -12052 +12052 @@
+			// FIX: esc_html( $_REQUEST['contentarea'] )   /* or esc_attr / wp_kses_post depending on context */
 			<div class="postbox" id="contentareabox<?php echo esc_attr(sanitize_text_field(wp_unslash($_REQUEST['contentarea']))); ?>">
```

### ⚫ XSS — `wp-mailinglist-plugin.php:12054` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist-plugin.php
+++ b/wp-mailinglist-plugin.php
@@ -12054 +12054 @@
+					// FIX: esc_html( $_REQUEST['contentarea'] )   /* or esc_attr / wp_kses_post depending on context */
 					<h3 class="hndle"><span><?php esc_html_e('Content Area', 'wp-mailinglist'); ?> <?php echo wp_kses_post(sanitize_text_field(wp_unslash($_REQUEST['contentarea']))); ?></span></h3>
```

### ⚫ XSS — `wp-mailinglist-plugin.php:12069` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist-plugin.php
+++ b/wp-mailinglist-plugin.php
@@ -12069 +12069 @@
+									// FIX: esc_html( $_REQUEST['contentarea'] )   /* or esc_attr / wp_kses_post depending on context */
 									<span id="word-count"><code>[newsletters_content id="<?php echo esc_attr(sanitize_text_field(wp_unslash($_REQUEST['contentarea']))); ?>"]</code></span>
```

### ⚫ XSS — `wp-mailinglist-plugin.php:12077` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist-plugin.php
+++ b/wp-mailinglist-plugin.php
@@ -12077 +12077 @@
+					// FIX: esc_html( $_REQUEST['contentarea'] )   /* or esc_attr / wp_kses_post depending on context */
 					<p><a href="" onclick="if (confirm('<?php esc_html_e('Are you sure you want to remove this content area?', 'wp-mailinglist'); ?>')) { deletecontentarea('<?php echo esc_attr(sanitize_text_field(wp_unslash($_REQUEST['contentarea']))); ?>', ''); } return false;" class="button button-secondary"><?php esc_html_e('Delete', 'wp-mailinglist'); ?></a></p>
```

### ⚫ XSS — `wp-mailinglist.php:462` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist.php
+++ b/wp-mailinglist.php
@@ -462 +462 @@
+                        // FIX: esc_html( $check )   /* or esc_attr / wp_kses_post depending on context */
                         <label><input tabindex="21" <?php echo $check = ($this -> get_option('checkboxon') == "Y" || $_POST[$this -> pre . 'subscribe'] == "Y") ? 'checked="checked"' : ''; ?> type="checkbox" name="<?php echo esc_html($this -> pre); ?>subscribe" value="Y" /> <?php echo esc_html($this -> get_option('registerformlabel')); ?></label>
```

### ⚫ XSS — `wp-mailinglist.php:686` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist.php
+++ b/wp-mailinglist.php
@@ -686 +686 @@
+                            // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
                             echo wp_kses_post($message);
```

### ⚫ XSS — `wp-mailinglist.php:986` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist.php
+++ b/wp-mailinglist.php
@@ -986 +986 @@
+                                    // FIX: esc_html( $content )   /* or esc_attr / wp_kses_post depending on context */
                                     $content = $this -> render_email('send', array('print' => sanitize_text_field(isset($_GET['print']) ? $_GET['print'] : ''), 'message' => $message, 'subject' => $email -> subject, 'subscriber' => $subscriber, 'history_id' => $id), false, true, true, $email -> theme_id);
```

### ⚫ XSS — `wp-mailinglist.php:1007` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist.php
+++ b/wp-mailinglist.php
@@ -1007 +1007 @@
+                                    // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
                                     alert('<?php echo wp_kses_post(addslashes($message)); ?>');
```

### ⚫ XSS — `wp-mailinglist.php:1775` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist.php
+++ b/wp-mailinglist.php
@@ -1775 +1775 @@
+                                                // FIX: esc_html( $form )   /* or esc_attr / wp_kses_post depending on context */
                                                 echo '<div class="newsletters-acknowledgement">' . wp_kses_post(wpautop(($form -> confirmation_message))) . '</div>';
```

### ⚫ XSS — `wp-mailinglist.php:2301` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist.php
+++ b/wp-mailinglist.php
@@ -2301 +2301 @@
+                                    // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
                                     alert('<?php echo wp_kses_post(addslashes($message)); ?>');
```

### ⚫ XSS — `wp-mailinglist.php:2490` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist.php
+++ b/wp-mailinglist.php
@@ -2490 +2490 @@
+                                    // FIX: esc_html( $content )   /* or esc_attr / wp_kses_post depending on context */
                                     $content = $this -> render_email('send', array('print' => sanitize_text_field(wp_unslash($_GET['print'])), 'message' => $message, 'subject' => $email -> subject, 'subscriber' => $subscriber, 'history_id' => $id), false, true, true, $email -> theme_id);
```

### ⚫ XSS — `wp-mailinglist.php:2510` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-mailinglist.php
+++ b/wp-mailinglist.php
@@ -2510 +2510 @@
+                                    // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
                                     alert('<?php echo wp_kses_post(addslashes($message)); ?>');
```

---

```
======================================
Round Summary

Target:          newsletters-lite
Version:         4.16
Finding:         ssrf via curl_exec
Status:          likely_true_positive
Candidates:      108  FalsePositives(x-verified): 293
Root Cause:      $response = curl_exec($ch);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
