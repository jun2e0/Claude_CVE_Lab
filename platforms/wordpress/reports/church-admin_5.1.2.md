# Vulnerability Scan Report — `church-admin` v5.1.2

- Generated: 2026-08-23 07:57:22Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1601429d2238ceb197a54a2031f260b1197e08b8b7a595b3c356d9f9ce831dce`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 46 |
| 🟡 likely_true_positive_semgrep | 21 |
| 🔶 axis_review | 71 |
| 🟢 likely_true_positive_dataflow | 33 |
| 🔵 inconclusive_authgated | 12 |
| ⚪ needs_review | 30 |
| ⚫ likely_false_positive | 237 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/admin.new.php:54` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin.new.php
+++ b/includes/admin.new.php
@@ -54 +54 @@
+            // FIX: esc_html( $_GET['section'] )   /* or esc_attr / wp_kses_post depending on context */
             if(!empty( $_GET['section'] )&&$_GET['section']==$parent)  { echo ' active ';}else{echo'inactive';}
```

### 🟠 XSS — `includes/admin.new.php:61` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin.new.php
+++ b/includes/admin.new.php
@@ -61 +61 @@
+            // FIX: esc_html( $_GET['section'] )   /* or esc_attr / wp_kses_post depending on context */
             if(!empty( $_GET['section'] )&&$_GET['section']==$parent)  {echo ' active ';}else{echo' inactive';}
```

### 🟠 XSS — `includes/automations.php:383` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/automations.php
+++ b/includes/automations.php
@@ -383 +383 @@
+            // FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
             echo church_admin_date_picker( $value,'value',FALSE,NULL,NULL,NULL,NULL,FALSE,NULL,NULL,NULL);
```

### 🟠 PATH_TRAVERSAL — `includes/calendar.php:1326` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `copy`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches copy with no sanitizer/guard on the path. Dataflow: PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches copy

**Suggested fix (diff):**

```diff
--- a/includes/calendar.php
+++ b/includes/calendar.php
@@ -1326 +1326 @@
+						// FIX: sanitize_file_name( basename( $path ) ) + base-dir containment check
 						copy("zip://".$path."#".$filename, $destination);
```

### 🟠 FILE_UPLOAD — `includes/calendar.php:1333` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches move_uploaded_file with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/includes/calendar.php
+++ b/includes/calendar.php
@@ -1333 +1333 @@
+					// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 					move_uploaded_file( $_FILES['fileToUpload']['tmp_name'], $destination);
```

### 🟠 SQLI — `includes/csv.php:36` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches wpdb->get_results with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/includes/csv.php
+++ b/includes/csv.php
@@ -36 +36 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results=$wpdb->get_results( $sql);
```

### 🟠 XSS — `includes/directory.php:2165` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -2165 +2165 @@
+			// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 			church_admin_debug("POST \r\n".print_r( $_POST,TRUE) );
```

### 🟠 OPTIONS_WRITE — `includes/directory.php:3582` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -3582 +3582 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option('church_admin_google_api_key', $googleApi);
```

### 🟠 XSS — `includes/directory.php:4456` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -4456 +4456 @@
+		// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 		church_admin_debug(print_r( $_POST,TRUE) );
```

### 🟠 DESERIALIZE — `includes/email.php:168` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches maybe_unserialize with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/includes/email.php
+++ b/includes/email.php
@@ -168 +168 @@
+			// FIX: json_decode($recipients) OR unserialize($recipients, ['allowed_classes' => false])
 			$recipients = maybe_unserialize($row->recipients);
```

### 🟠 DESERIALIZE — `includes/email.php:309` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches maybe_unserialize with no sanitizer/guard on the path. Dataflow: DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/includes/email.php
+++ b/includes/email.php
@@ -309 +309 @@
+					// FIX: json_decode($ids) OR unserialize($ids, ['allowed_classes' => false])
 					$ids=maybe_unserialize(church_admin_get_people_id($recipients ));
```

### 🟠 SQLI — `includes/email.php:327` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches wpdb->get_results with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [second-order stored->read]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/includes/email.php
+++ b/includes/email.php
@@ -327 +327 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results=$wpdb->get_results( $sql);
```

### 🟠 XSS — `includes/email.php:348` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/email.php
+++ b/includes/email.php
@@ -348 +348 @@
+					// FIX: esc_html( $recipients )   /* or esc_attr / wp_kses_post depending on context */
 					echo church_admin_mailersend_bulk($recipients,$subject,$message,$from_email,$from_name,$reply_email,$reply_name,null,TRUE);
```

### 🟠 XSS — `includes/email.php:354` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/email.php
+++ b/includes/email.php
@@ -354 +354 @@
+						// FIX: esc_html( $row )   /* or esc_attr / wp_kses_post depending on context */
 						echo church_admin_email_send($row->email,$subject,$send_message,$from_name,$from_email,null,$reply_name,$reply_name,FALSE);
```

### 🟠 DESERIALIZE — `includes/email.php:593` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches maybe_unserialize with no sanitizer/guard on the path. Dataflow: DESERIALIZE candidate via dataflow [multi-hop]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/includes/email.php
+++ b/includes/email.php
@@ -593 +593 @@
+				// FIX: json_decode($ids) OR unserialize($ids, ['allowed_classes' => false])
 				$ids=maybe_unserialize(church_admin_get_people_id(sanitize_text_field( stripslashes($_POST['recipients'] ) )));
```

### 🟠 SQLI — `includes/filter.php:452` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches wpdb->get_results with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/includes/filter.php
+++ b/includes/filter.php
@@ -452 +452 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 	$results=$wpdb->get_results( $sql);
```

### 🟠 SQLI — `includes/filter.php:654` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches wpdb->get_results with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/includes/filter.php
+++ b/includes/filter.php
@@ -654 +654 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 	$result=$wpdb->get_results( $sql);
```

### 🟠 SQLI — `includes/filter.php:675` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches wpdb->get_results with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/includes/filter.php
+++ b/includes/filter.php
@@ -675 +675 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 	$result=$wpdb->get_results( $sql);
```

### 🟠 XSS — `includes/front_end_register.php:273` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/front_end_register.php
+++ b/includes/front_end_register.php
@@ -273 +273 @@
+    // FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
     if(defined('CA_DEBUG')&&!empty( $_POST) )church_admin_debug(print_r( $_POST,TRUE) );
```

### 🟠 OPTIONS_WRITE — `includes/functions.php:999` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [interprocedural (param $new_value)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -999 +999 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option('church_admin_transient_custom_id'.$custom_id,$transient);
```

### 🟠 XSS — `includes/functions.php:7163` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -7163 +7163 @@
+            // FIX: esc_html( $subject )   /* or esc_attr / wp_kses_post depending on context */
             echo church_admin_send_push('topic','message',null,$subject,$message,$username);
```

### 🟠 SQLI — `includes/pdf_creator.php:237` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches wpdb->get_results with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [second-order stored->read]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/includes/pdf_creator.php
+++ b/includes/pdf_creator.php
@@ -237 +237 @@
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
     $results=$wpdb->get_results( $sql);
```

### 🟠 SQLI — `includes/pdf_creator.php:798` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** auth
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches wpdb->get_results with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [interprocedural (param $loggedin/$member_type_id)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/includes/pdf_creator.php
+++ b/includes/pdf_creator.php
@@ -798 +798 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
         $results = $wpdb->get_results( $sql);
```

### 🟠 XSS — `includes/pdf_creator.php:862` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** auth
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches die/exit with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [interprocedural (param $loggedin/$member_type_id)]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/includes/pdf_creator.php
+++ b/includes/pdf_creator.php
@@ -862 +862 @@
+    // FIX: esc_html( $_REQUEST['check'] )   /* or esc_attr / wp_kses_post depending on context */
     if ( empty( $_REQUEST['check'] ) )exit(__('No filters checked, please go back','church-admin') );
```

### 🟠 SQLI — `includes/pdf_creator.php:866` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** auth
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches wpdb->get_results with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [interprocedural (param $loggedin/$member_type_id)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/includes/pdf_creator.php
+++ b/includes/pdf_creator.php
@@ -866 +866 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 	$results = $wpdb->get_results( $sql);
```

### 🟠 XSS — `includes/pdf_creator.php:1189` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** auth
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches die/exit with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [interprocedural (param $member_type_id/$show_small_group)]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/includes/pdf_creator.php
+++ b/includes/pdf_creator.php
@@ -1189 +1189 @@
+       // FIX: esc_html( $url )   /* or esc_attr / wp_kses_post depending on context */
        if( $url!='www.churchadminplugin.com' ) exit(__('You must be logged in to view the xml file','church-admin') );
```

### 🟠 SQLI — `includes/pdf_creator.php:1887` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches wpdb->get_results with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/includes/pdf_creator.php
+++ b/includes/pdf_creator.php
@@ -1887 +1887 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
         $results=$wpdb->get_results($sql);
```

### 🟠 FILE_UPLOAD — `includes/sermon-podcast.php:1215` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches move_uploaded_file with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/includes/sermon-podcast.php
+++ b/includes/sermon-podcast.php
@@ -1215 +1215 @@
+                    // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
                     if(!move_uploaded_file( $tmp_name, $path.$file_name) )
```

### 🟠 OPTIONS_WRITE — `includes/sermon-podcast.php:2027` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/sermon-podcast.php
+++ b/includes/sermon-podcast.php
@@ -2027 +2027 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option('church-admin-sermon-page',(int)$_POST['page_id'] );
```

### 🟠 OPTIONS_WRITE — `includes/settings.php:95` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/settings.php
+++ b/includes/settings.php
@@ -95 +95 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option('church_admin_default_from_name',church_admin_sanitize($_POST['church_admin_default_from_name']));
```

### 🟠 OPTIONS_WRITE — `includes/settings.php:96` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/settings.php
+++ b/includes/settings.php
@@ -96 +96 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option('church_admin_default_from_email',church_admin_sanitize($_POST['church_admin_default_from_email']));
```

### 🟠 OPTIONS_WRITE — `includes/settings.php:135` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/settings.php
+++ b/includes/settings.php
@@ -135 +135 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option('church_admin_mailersend_api_key',$mailersend_api);
```

### 🟠 OPTIONS_WRITE — `includes/settings.php:144` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/settings.php
+++ b/includes/settings.php
@@ -144 +144 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option('church_admin_bulk_email',church_admin_sanitize($_POST['quantity']) );
```

### 🟠 OPTIONS_WRITE — `includes/settings.php:151` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/settings.php
+++ b/includes/settings.php
@@ -151 +151 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option('church_admin_cron',church_admin_sanitize($_POST['cron'] ));
```

### 🟠 OPTIONS_WRITE — `includes/settings.php:687` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/settings.php
+++ b/includes/settings.php
@@ -687 +687 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option('prayer-request-moderation',church_admin_sanitize( $_POST['prayer-request-moderation'] ) );
```

### 🟠 OPTIONS_WRITE — `includes/settings.php:691` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/settings.php
+++ b/includes/settings.php
@@ -691 +691 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option('church_admin_pdf_size',church_admin_sanitize($_POST['pdf_size'] ));
```

### 🟠 OPTIONS_WRITE — `includes/settings.php:698` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/settings.php
+++ b/includes/settings.php
@@ -698 +698 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option('church_admin_register_page',esc_url(sanitize_text_field(stripslashes($_POST['register-page']))));
```

### 🟠 OPTIONS_WRITE — `includes/settings.php:705` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/settings.php
+++ b/includes/settings.php
@@ -705 +705 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option('church_admin_prayer_request_message',church_admin_sanitize( $_POST['prayer-request-message'] ) );
```

### 🟠 OPTIONS_WRITE — `includes/settings.php:716` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/settings.php
+++ b/includes/settings.php
@@ -716 +716 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option('church_admin_login_redirect',church_admin_sanitize($_POST['login-redirect'] ));
```

### 🟠 OPTIONS_WRITE — `includes/settings.php:738` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/settings.php
+++ b/includes/settings.php
@@ -738 +738 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option('church_admin_titles',$titles);
```

### 🟠 OPTIONS_WRITE — `includes/settings.php:752` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/settings.php
+++ b/includes/settings.php
@@ -752 +752 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option('church_admin_google_api_key',church_admin_sanitize($_POST['google_api']) );
```

### 🟠 OPTIONS_WRITE — `includes/settings.php:757` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/settings.php
+++ b/includes/settings.php
@@ -757 +757 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option('church_admin_pagination_limit',intval( $_POST['pagination'] ) );
```

### 🟠 OPTIONS_WRITE — `includes/settings.php:761` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/settings.php
+++ b/includes/settings.php
@@ -761 +761 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option('church_admin_user_created_email_subject',church_admin_sanitize( $_POST['user_subject'] ) );
```

### 🟠 OPTIONS_WRITE — `includes/settings.php:784` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/settings.php
+++ b/includes/settings.php
@@ -784 +784 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option('church_admin_what_three_words_language',church_admin_sanitize($_POST['what-three-words-language'] ) );
```

### 🟠 DESERIALIZE — `includes/settings.php:1064` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches unserialize with no sanitizer/guard on the path. Dataflow: DESERIALIZE candidate via dataflow [multi-hop]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/includes/settings.php
+++ b/includes/settings.php
@@ -1064 +1064 @@
+		// FIX: json_decode($_POST['people']) OR unserialize($_POST['people'], ['allowed_classes' => false])
 		if(!empty( $_POST['people'] ) )$people=unserialize(church_admin_get_people_id(sanitize_text_field( $_POST['people'] ) ));
```

### 🟠 OPTIONS_WRITE — `includes/settings.php:1337` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/settings.php
+++ b/includes/settings.php
@@ -1337 +1337 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option('church_admin_user_created_email',wp_kses_post(stripslashes( $_POST['user_template'] ) ) );
```

### 🟡 DESERIALIZE — `church-admin.php:1476` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/church-admin.php
+++ b/church-admin.php
@@ -1476 +1476 @@
+// FIX: json_decode($autocompleted) OR unserialize($autocompleted, ['allowed_classes' => false])
 $autocompleted= maybe_unserialize(church_admin_get_people_id(trim($people )) );
```

### 🟡 SQLI — `display/calendar.php:234` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/display/calendar.php
+++ b/display/calendar.php
@@ -234 +234 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 $result=$wpdb->get_results( $sql);
```

### 🟡 DESERIALIZE — `display/directory.php:82` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/display/directory.php
+++ b/display/directory.php
@@ -82 +82 @@
+// FIX: json_decode($privacy) OR unserialize($privacy, ['allowed_classes' => false])
 $privacy=unserialize($row->privacy);
```

### 🟡 SQLI — `display/new-sermon-podcast.php:253` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/display/new-sermon-podcast.php
+++ b/display/new-sermon-podcast.php
@@ -253 +253 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->get_results( $sql );
```

### 🟡 DESERIALIZE — `includes/calendar.php:520` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/calendar.php
+++ b/includes/calendar.php
@@ -520 +520 @@
+// FIX: json_decode($exceptions) OR unserialize($exceptions, ['allowed_classes' => false])
 $exceptions = maybe_unserialize($currData->exceptions);
```

### 🟡 DESERIALIZE — `includes/calendar.php:528` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/calendar.php
+++ b/includes/calendar.php
@@ -528 +528 @@
+// FIX: json_decode($exceptions) OR unserialize($exceptions, ['allowed_classes' => false])
 $exceptions = maybe_unserialize($currData->exceptions);
```

### 🟡 XSS — `includes/csv.php:116` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/csv.php
+++ b/includes/csv.php
@@ -116 +116 @@
+// FIX: esc_html( $csv )   /* or esc_attr / wp_kses_post depending on context */
 echo $csv;
```

### 🟡 DESERIALIZE — `includes/directory.php:4750` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -4750 +4750 @@
+// FIX: json_decode($options) OR unserialize($options, ['allowed_classes' => false])
 $options = maybe_unserialize($custom_field_data['options']);
```

### 🟡 DESERIALIZE — `includes/directory.php:4762` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -4762 +4762 @@
+// FIX: json_decode($options) OR unserialize($options, ['allowed_classes' => false])
 $options = maybe_unserialize($custom_field_data['options']);
```

### 🟡 DESERIALIZE — `includes/directory.php:4773` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -4773 +4773 @@
+// FIX: json_decode($options) OR unserialize($options, ['allowed_classes' => false])
 $options = maybe_unserialize($custom_field_data['options']);
```

### 🟡 XSS — `includes/filter.php:486` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/filter.php
+++ b/includes/filter.php
@@ -486 +486 @@
+// FIX: esc_html( $row )   /* or esc_attr / wp_kses_post depending on context */
 echo'<td data-colname="'.esc_html( __('Edit','church-admin' ) ).'"><a href="'.wp_nonce_url('admin.php?page=church_admin/index.php&amp;action=edit_people&amp;people_id='.$row->people_id.'&amp;household_id='.$row->household_id,'edit_people').'">'.esc_html( __('Edit','church-admin' ) ).'</a></td>';
```

### 🟡 XSS — `includes/filter.php:499` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/filter.php
+++ b/includes/filter.php
@@ -499 +499 @@
+// FIX: esc_html( $row )   /* or esc_attr / wp_kses_post depending on context */
 if(!empty( $row->email) )  {echo'<td class="ca-email"  data-colname="'.esc_html( __('Email','church-admin' ) ).'"><a href="mailto:'.$row->email.'">'.esc_html( $row->email).'</a></td>';}else{echo'<td>&nbsp;</td>';}
```

### 🟡 XSS — `includes/filter.php:536` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/filter.php
+++ b/includes/filter.php
@@ -536 +536 @@
+// FIX: esc_html( $row )   /* or esc_attr / wp_kses_post depending on context */
 echo'<td><div class="ca-names userinfo'.(int)$row->people_id.'">'.$user.'</div></td>';
```

### 🟡 XSS — `includes/filter.php:550` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/filter.php
+++ b/includes/filter.php
@@ -550 +550 @@
+// FIX: esc_html( $first_registered )   /* or esc_attr / wp_kses_post depending on context */
 echo'<td  data-colname="'.esc_html( __('First registered','church-admin' ) ).'">'.$first_registered.'</td>';
```

### 🟡 XSS — `includes/sermon-podcast.php:416` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/sermon-podcast.php
+++ b/includes/sermon-podcast.php
@@ -416 +416 @@
+// FIX: esc_html( $p )   /* or esc_attr / wp_kses_post depending on context */
 echo $p->getOutput();
```

### 🟡 SQLI — `includes/sermon-podcast.php:432` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/sermon-podcast.php
+++ b/includes/sermon-podcast.php
@@ -432 +432 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results=$wpdb->get_results('SELECT a.*,b.series_name FROM '.$wpdb->prefix.'church_admin_sermon_files a LEFT JOIN '.$wpdb->prefix.'church_admin_sermon_series b  ON a.series_id=b.series_id  ORDER BY '.$order.' '.$limit);
```

### 🟡 XSS — `includes/sermon-podcast.php:546` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/sermon-podcast.php
+++ b/includes/sermon-podcast.php
@@ -546 +546 @@
+// FIX: esc_html( $table )   /* or esc_attr / wp_kses_post depending on context */
 echo $table;
```

### 🟡 SQLI — `includes/sermon-podcast.php:1299` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/sermon-podcast.php
+++ b/includes/sermon-podcast.php
@@ -1299 +1299 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $check )   /* never interpolate raw */
 $check=$wpdb->get_var('SELECT series_id FROM '.$wpdb->prefix.'church_admin_sermon_series WHERE series_name="'.$sqlsafe['sermon_series'].'"');
```

### 🟡 SQLI — `includes/sermon-podcast.php:1375` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/sermon-podcast.php
+++ b/includes/sermon-podcast.php
@@ -1375 +1375 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query('UPDATE '.$wpdb->prefix.'church_admin_sermon_files SET postID="'.$postID.'"');
```

### 🟡 XSS — `includes/sermon-podcast.php:1473` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/sermon-podcast.php
+++ b/includes/sermon-podcast.php
@@ -1473 +1473 @@
+// FIX: esc_html( $speaker )   /* or esc_attr / wp_kses_post depending on context */
 echo church_admin_autocomplete('speaker','friends','to',$speaker);
```

### 🟡 XSS — `includes/sermon-podcast.php:1485` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/sermon-podcast.php
+++ b/includes/sermon-podcast.php
@@ -1485 +1485 @@
+// FIX: esc_html( $pub_date )   /* or esc_attr / wp_kses_post depending on context */
 echo'<div class="church-admin-form-group"><label>'.esc_html( __('Publication Date','church-admin' ) ).'</label>'.church_admin_date_picker( $pub_date,'pub_date',FALSE,date('Y-m-d',strtotime("-15 years") ),NULL,'pub_date','pub_date',FALSE).'</div>';
```

### 🟢 OPTIONS_WRITE — `church-admin.php:1527` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/church-admin.php
+++ b/church-admin.php
@@ -1527 +1527 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('church_admin_levels',$level);
```

### 🟢 SQLI — `church-admin.php:3439` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [second-order stored->read]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/church-admin.php
+++ b/church-admin.php
@@ -3439 +3439 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 $result=$wpdb->get_results( $sql);
```

### 🟢 DESERIALIZE — `church-admin.php:3455` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/church-admin.php
+++ b/church-admin.php
@@ -3455 +3455 @@
+// FIX: json_decode($row) OR unserialize($row, ['allowed_classes' => false])
 church_admin_email_send($row->recipient,$row->subject,$row->message,$from_name,$from_email,unserialize( $row->attachment),$reply_name,$reply_email,TRUE);
```

### 🟢 XSS — `elementor/address-list-widget.php:212` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/elementor/address-list-widget.php
+++ b/elementor/address-list-widget.php
@@ -212 +212 @@
+// FIX: esc_html( $membts )   /* or esc_attr / wp_kses_post depending on context */
 echo church_admin_frontend_directory( $membts,$settings['show_google_maps'],$settings['photos'],$google_api_key,$settings['children'],null,$settings['updateable'],1,0,$settings['vcf_link'],1 );
```

### 🟢 OPTIONS_WRITE — `includes/automations.php:208` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/automations.php
+++ b/includes/automations.php
@@ -208 +208 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('church_admin_custom_fields_automations',$automations);
```

### 🟢 OPTIONS_WRITE — `includes/automations.php:276` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/automations.php
+++ b/includes/automations.php
@@ -276 +276 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('church_admin_custom_fields_automations',$automations);
```

### 🟢 OPTIONS_WRITE — `includes/directory.php:250` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $member_type_id); second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -250 +250 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 if ( empty( $page_limit) )  {$page_limit=20;update_option('church_admin_pagination_limit',20);}
```

### 🟢 OPTIONS_WRITE — `includes/directory.php:4529` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -4529 +4529 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('church_admin_transient_wedding_anniversary_update',$transients);
```

### 🟢 OPTIONS_WRITE — `includes/directory.php:4582` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -4582 +4582 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('church_admin_transient_date_of_birth_update',$transients);
```

### 🟢 XSS — `includes/email.php:69` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/email.php
+++ b/includes/email.php
@@ -69 +69 @@
+// FIX: esc_html( $mailersend_api )   /* or esc_attr / wp_kses_post depending on context */
 if(!empty($mailersend_api)){echo'<p>'.__('Will be using Mailersend API key','church-admin');}
```

### 🟢 SQLI — `includes/email.php:286` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [second-order stored->read]: taint reaches wpdb->query

**Suggested fix (diff):**

```diff
--- a/includes/email.php
+++ b/includes/email.php
@@ -286 +286 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query( $sql);
```

### 🟢 DESERIALIZE — `includes/functions.php:371` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $current_data)]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -371 +371 @@
+// FIX: json_decode($curr_data) OR unserialize($curr_data, ['allowed_classes' => false])
 $curr_data=maybe_unserialize( $current_data);
```

### 🟢 DESERIALIZE — `includes/functions.php:582` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $idArray)]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -582 +582 @@
+// FIX: json_decode($ids) OR unserialize($ids, ['allowed_classes' => false])
 $ids=maybe_unserialize( $idArray);
```

### 🟢 XSS — `includes/functions.php:7284` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $color)]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -7284 +7284 @@
+// FIX: esc_html( $rgb )   /* or esc_attr / wp_kses_post depending on context */
 church_admin_debug('RGB format:'.print_r($rgb,TRUE));
```

### 🟢 XSS — `includes/pdf_creator.php:238` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/pdf_creator.php
+++ b/includes/pdf_creator.php
@@ -238 +238 @@
+// FIX: esc_html( $results )   /* or esc_attr / wp_kses_post depending on context */
 if(defined('CA_DEBUG') )church_admin_debug(print_r( $results,TRUE) );
```

### 🟢 OPTIONS_WRITE — `includes/pdf_creator.php:291` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $loggedin/$member_type_id/$showDOB/$title); second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/pdf_creator.php
+++ b/includes/pdf_creator.php
@@ -291 +291 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('church_admin_pdf_title',$title);
```

### 🟢 XSS — `includes/pdf_creator.php:292` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $loggedin/$member_type_id/$showDOB/$title); second-order stored->read]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/includes/pdf_creator.php
+++ b/includes/pdf_creator.php
@@ -292 +292 @@
+// FIX: esc_html( $loggedin )   /* or esc_attr / wp_kses_post depending on context */
 if(!empty( $loggedin)&&!is_user_logged_in() )exit(__('You must be logged in to view the PDF','church-admin') );
```

### 🟢 XSS — `includes/pdf_creator.php:547` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $loggedin/$member_type_id); second-order stored->read]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/includes/pdf_creator.php
+++ b/includes/pdf_creator.php
@@ -547 +547 @@
+// FIX: esc_html( $loggedin )   /* or esc_attr / wp_kses_post depending on context */
 if(!empty( $loggedin)&&!is_user_logged_in() )exit(__('You must be logged in to view the PDF','church-admin') );
```

### 🟢 XSS — `includes/pdf_creator.php:790` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $loggedin/$member_type_id)]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/includes/pdf_creator.php
+++ b/includes/pdf_creator.php
@@ -790 +790 @@
+// FIX: esc_html( $loggedin )   /* or esc_attr / wp_kses_post depending on context */
 if(!empty( $loggedin)&&!is_user_logged_in() )exit(strip_tags(__('You must be logged in to view the PDF','church-admin') ));
```

### 🟢 XSS — `includes/pdf_creator.php:856` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $loggedin/$member_type_id)]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/includes/pdf_creator.php
+++ b/includes/pdf_creator.php
@@ -856 +856 @@
+// FIX: esc_html( $loggedin )   /* or esc_attr / wp_kses_post depending on context */
 if(!empty( $loggedin)&&!is_user_logged_in() )exit(__('You must be logged in to view the PDF','church-admin') );
```

### 🟢 XSS — `includes/pdf_creator.php:867` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $loggedin/$member_type_id)]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/pdf_creator.php
+++ b/includes/pdf_creator.php
@@ -867 +867 @@
+// FIX: esc_html( $results )   /* or esc_attr / wp_kses_post depending on context */
 if(defined('CA_DEBUG') )church_admin_debug(print_r( $results,TRUE) );
```

### 🟢 XSS — `includes/pdf_creator.php:1319` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $people_type_ids); second-order stored->read]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/pdf_creator.php
+++ b/includes/pdf_creator.php
@@ -1319 +1319 @@
+// FIX: esc_html( $people_type_ids )   /* or esc_attr / wp_kses_post depending on context */
 church_admin_debug('People type ids'.print_r($people_type_ids,true));
```

### 🟢 OPTIONS_WRITE — `includes/settings.php:187` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/settings.php
+++ b/includes/settings.php
@@ -187 +187 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('church_admin_smtp_settings',$settings);
```

### 🟢 XSS — `includes/settings.php:304` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/settings.php
+++ b/includes/settings.php
@@ -304 +304 @@
+// FIX: esc_html( $settings['auth'] )   /* or esc_attr / wp_kses_post depending on context */
 if(!empty( $settings['auth'] ) ) echo ' checked="checked" ';
```

### 🟢 XSS — `includes/settings.php:317` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/settings.php
+++ b/includes/settings.php
@@ -317 +317 @@
+// FIX: esc_html( $secure )   /* or esc_attr / wp_kses_post depending on context */
 echo'<option value="ssl" '.selected('ssl',$secure,FALSE).'>SSL</option><option value="tls" '.selected('tls',$secure,FALSE).'>TLS</option><option value="">None</option>';
```

### 🟢 XSS — `includes/settings.php:342` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/settings.php
+++ b/includes/settings.php
@@ -342 +342 @@
+// FIX: esc_html( $current_cron )   /* or esc_attr / wp_kses_post depending on context */
 if(!empty($current_cron) &&($current_cron=='immediate'))echo ' style="display:none" ';
```

### 🟢 OPTIONS_WRITE — `includes/settings.php:427` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/settings.php
+++ b/includes/settings.php
@@ -427 +427 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('church_admin_smtp_settings',$settings);
```

### 🟢 XSS — `includes/settings.php:450` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/settings.php
+++ b/includes/settings.php
@@ -450 +450 @@
+// FIX: esc_html( $settings['auth'] )   /* or esc_attr / wp_kses_post depending on context */
 if(!empty( $settings['auth'] ) ) echo ' checked="checked" ';
```

### 🟢 OPTIONS_WRITE — `includes/settings.php:539` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/settings.php
+++ b/includes/settings.php
@@ -539 +539 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('church_admin_levels',$new_roles);
```

### 🟢 OPTIONS_WRITE — `includes/settings.php:595` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/settings.php
+++ b/includes/settings.php
@@ -595 +595 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('church_admin_levels',$levels);
```

### 🟢 XSS — `includes/settings.php:814` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/settings.php
+++ b/includes/settings.php
@@ -814 +814 @@
+// FIX: esc_html( $redirect )   /* or esc_attr / wp_kses_post depending on context */
 echo church_admin_posts_and_pages_dropdown($redirect);
```

### 🟢 XSS — `includes/settings.php:823` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/settings.php
+++ b/includes/settings.php
@@ -823 +823 @@
+// FIX: esc_html( $current )   /* or esc_attr / wp_kses_post depending on context */
 echo church_admin_posts_and_pages_dropdown($current);
```

### 🟢 XSS — `includes/settings.php:879` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/settings.php
+++ b/includes/settings.php
@@ -879 +879 @@
+// FIX: esc_html( $pdf_size )   /* or esc_attr / wp_kses_post depending on context */
 echo'<option value="A4" '.selected( $pdf_size,'A4').'>A4</option>';
```

### 🔵 XSS — `church-admin.php:1505` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (auth, capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/church-admin.php
+++ b/church-admin.php
@@ -1505 +1505 @@
+        // FIX: esc_html( $out )   /* or esc_attr / wp_kses_post depending on context */
         echo $out;
```

### 🔵 XSS — `church-admin.php:1996` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches die/exit, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/church-admin.php
+++ b/church-admin.php
@@ -1996 +1996 @@
+                // FIX: esc_html( $_GET['which'] )   /* or esc_attr / wp_kses_post depending on context */
                 church_admin_update_order( $_GET['which'] );exit();
```

### 🔵 XSS — `church-admin.php:4260` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/church-admin.php
+++ b/church-admin.php
@@ -4260 +4260 @@
+                // FIX: esc_html( $people_id )   /* or esc_attr / wp_kses_post depending on context */
                 $people_id=!empty($_POST['people_id'])?church_admin_sanitize($_POST['people_id'] ) :exit();
```

### 🔵 XSS — `church-admin.php:4574` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=yes. 2 engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/church-admin.php
+++ b/church-admin.php
@@ -4574 +4574 @@
+                // FIX: esc_html( $out )   /* or esc_attr / wp_kses_post depending on context */
                 echo $out;
```

### 🔵 XSS — `church-admin.php:4661` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/church-admin.php
+++ b/church-admin.php
@@ -4661 +4661 @@
+                // FIX: esc_html( $what )   /* or esc_attr / wp_kses_post depending on context */
                 if( $what=='favourites')exit();
```

### 🔵 XSS — `church-admin.php:4664` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/church-admin.php
+++ b/church-admin.php
@@ -4664 +4664 @@
+                // FIX: esc_html( $what )   /* or esc_attr / wp_kses_post depending on context */
                 if(in_array( $what,$favourites[$user_id] ) )exit();
```

### 🔵 DESERIALIZE — `includes/directory.php:2834` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (auth, capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -2834 +2834 @@
+	// FIX: json_decode($fine_privacy) OR unserialize($fine_privacy, ['allowed_classes' => false])
 	$fine_privacy=!empty($data->privacy)?maybe_unserialize($data->privacy):array();
```

### 🔵 XSS — `includes/front_end_register.php:571` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches print_r, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/front_end_register.php
+++ b/includes/front_end_register.php
@@ -571 +571 @@
+        // FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
         if(defined('CA_DEBUG') )church_admin_debug(print_r( $_POST,TRUE) );
```

### 🔵 XSS — `includes/functions.php:1737` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches die/exit, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -1737 +1737 @@
+  // FIX: esc_html( $people_id )   /* or esc_attr / wp_kses_post depending on context */
   if(!church_admin_int_check($people_id)){exit();}
```

### 🔵 AUTH_BYPASS — `includes/functions.php:4362` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `loose_secret_compare`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (auth, capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -4362 +4362 @@
+                    // FIX: compare secrets with hash_equals() (never == / !=), and never call wp_set_auth_cookie() on a path the request itself can choose the user for
                     if($token == $expected_token){
```

### 🔵 OPTIONS_WRITE — `includes/permissions.php:31` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches delete_option, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/permissions.php
+++ b/includes/permissions.php
@@ -31 +31 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			if(!empty( $_POST['delete_all'] ) )  {delete_option('church_admin_user_permissions');echo'<div class="notice notice-success inline"><p>'.esc_html( __('No individual user permissions are stored','church-admin' ) ).'</p></div>';}
```

### 🔵 XSS — `includes/settings.php:332` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/settings.php
+++ b/includes/settings.php
@@ -332 +332 @@
+	// FIX: esc_html( $mailersend_api )   /* or esc_attr / wp_kses_post depending on context */
 	if(!empty($mailersend_api)) echo ' style="display:none" ';
```

### ⚪ LFI — `church-admin.php:2538` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/church-admin.php
+++ b/church-admin.php
@@ -2538 +2538 @@
+					// FIX: use an allowlist; validate_file($out) and restrict to a known base dir
 					require_once( plugin_dir_path( __FILE__ ).'/display/names.php'); $out.=church_admin_names( $member_type_id,$people_types);
```

### ⚪ XSS — `includes/directory.php:123` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -123 +123 @@
+			// FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
 			echo wp_get_attachment_image( $data->attachment_id,'ca-people-thumb',NULL,array('class'=>'alignleft') );
```

### ⚪ DESERIALIZE — `includes/directory.php:484` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -484 +484 @@
+		// FIX: json_decode($data) OR unserialize($data, ['allowed_classes' => false])
 		if(!empty( $data->address)&&is_array(maybe_unserialize( $data->address) ))
```

### ⚪ DESERIALIZE — `includes/directory.php:486` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -486 +486 @@
+			// FIX: json_decode($data) OR unserialize($data, ['allowed_classes' => false])
 			$data->address=implode(", ",array_filter(maybe_unserialize( $data->address) ));
```

### ⚪ XSS — `includes/directory.php:488` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -488 +488 @@
+		// FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
 		echo church_admin_address_form( $data,$error=NULL);
```

### ⚪ XSS — `includes/directory.php:591` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -591 +591 @@
+		// FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
 		echo church_admin_edit_people_form(1,$data,NULL,$onboarding);
```

### ⚪ XSS — `includes/directory.php:1171` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -1171 +1171 @@
+				// FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
 				echo'<div class="notice notice-success inline"><p><strong>'.$message.'</strong></td></tr></div>';
```

### ⚪ XSS — `includes/directory.php:1182` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -1182 +1182 @@
+				// FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
 				echo'<div class="notice notice-success inline"><p><strong>'.$message.'</strong></td></tr></div>';
```

### ⚪ XSS — `includes/directory.php:1923` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -1923 +1923 @@
+				// FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
 				if(defined('CA_DEBUG') )church_admin_debug('Data array:'.print_r( $data,TRUE) );
```

### ⚪ XSS — `includes/directory.php:1947` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -1947 +1947 @@
+				// FIX: esc_html( $what )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<p>'.$what.' '.$data[$first_name].' '.$data[$last_name].'</p>';
```

### ⚪ FILE_UPLOAD — `includes/directory.php:2023` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -2023 +2023 @@
+			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 			if(move_uploaded_file( $_FILES['file']['tmp_name'], $filedest) )echo '<p>'.esc_html( __( 'File Uploaded and saved','church-admin') ).'</p>';
```

### ⚪ SQLI — `includes/directory.php:4586` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -4586 +4586 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $data )   /* never interpolate raw */
 	$data = $wpdb->get_results('SELECT * FROM '.$wpdb->prefix.'church_admin_people ORDER BY last_name,first_name');
```

### ⚪ SQLI — `includes/filter.php:311` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/filter.php
+++ b/includes/filter.php
@@ -311 +311 @@
+                        // FIX: $wpdb->prepare( "... WHERE col = %s", $texts )   /* never interpolate raw */
                         $texts=$wpdb->get_results( $sql);
```

### ⚪ SQLI — `includes/functions.php:235` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -235 +235 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $id )   /* never interpolate raw */
 	$id = $wpdb->get_var( $sql);
```

### ⚪ OPTIONS_WRITE — `includes/functions.php:7369` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -7369 +7369 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         if(empty($_POST['username_style'])){update_option('church_admin_username_style','firstnamelastname');}
```

### ⚪ OPTIONS_WRITE — `includes/functions.php:7376` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -7376 +7376 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('church_admin_confirm_email_template',array('from_name'=>$from_name,'from_email'=>$from_email,'subject'=>$subject,'message'=>$message) );
```

### ⚪ OPTIONS_WRITE — `includes/functions.php:7387` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -7387 +7387 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('church_admin_new_entry_admin_email',wp_kses_post(wpautop(stripslashes( $_POST['admin_new_entry_template'] ) ))) ;
```

### ⚪ OPTIONS_WRITE — `includes/functions.php:7392` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -7392 +7392 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('church_admin_user_created_email',wp_kses_post(wpautop(stripslashes( $_POST['user_template'] ) ))) ;
```

### ⚪ SQLI — `includes/pdf_creator.php:69` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/pdf_creator.php
+++ b/includes/pdf_creator.php
@@ -69 +69 @@
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
     $results=$wpdb->get_results( $sql);
```

### ⚪ SQLI — `includes/pdf_creator.php:155` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/pdf_creator.php
+++ b/includes/pdf_creator.php
@@ -155 +155 @@
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
     $row=$wpdb->get_row( $sql);
```

### ⚪ SQLI — `includes/pdf_creator.php:325` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/pdf_creator.php
+++ b/includes/pdf_creator.php
@@ -325 +325 @@
+  	// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
   	$results=$wpdb->get_results( $sql);
```

### ⚪ SQLI — `includes/pdf_creator.php:589` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/pdf_creator.php
+++ b/includes/pdf_creator.php
@@ -589 +589 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 		$results=$wpdb->get_results( $sql);
```

### ⚪ SQLI — `includes/pdf_creator.php:1111` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/pdf_creator.php
+++ b/includes/pdf_creator.php
@@ -1111 +1111 @@
+                    // FIX: $wpdb->prepare( "... WHERE col = %s", $bgcolor )   /* never interpolate raw */
                     $bgcolor=$wpdb->get_var( $sql);
```

### ⚪ SQLI — `includes/pdf_creator.php:1204` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/pdf_creator.php
+++ b/includes/pdf_creator.php
@@ -1204 +1204 @@
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
     $results=$wpdb->get_results( $sql);
```

### ⚪ SQLI — `includes/pdf_creator.php:1212` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/pdf_creator.php
+++ b/includes/pdf_creator.php
@@ -1212 +1212 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $people_results )   /* never interpolate raw */
 			$people_results=$wpdb->get_results( $sql);
```

### ⚪ SQLI — `includes/pdf_creator.php:1365` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/pdf_creator.php
+++ b/includes/pdf_creator.php
@@ -1365 +1365 @@
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
     $results = $wpdb->get_results($sql);
```

### ⚪ XSS — `includes/sermon-podcast.php:681` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/sermon-podcast.php
+++ b/includes/sermon-podcast.php
@@ -681 +681 @@
+        // FIX: esc_html( $path )   /* or esc_attr / wp_kses_post depending on context */
         if(!rename( $path.$file_name,$path.$sanitizedFilename) ) exit(__('Filename needs to be sanitized no special characters or whitespaces','church-admin') );
```

### ⚪ PATH_TRAVERSAL — `includes/sermon-podcast.php:681` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `rename`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/sermon-podcast.php
+++ b/includes/sermon-podcast.php
@@ -681 +681 @@
+        // FIX: sanitize_file_name( basename( $path ) ) + base-dir containment check
         if(!rename( $path.$file_name,$path.$sanitizedFilename) ) exit(__('Filename needs to be sanitized no special characters or whitespaces','church-admin') );
```

### ⚪ LFI — `includes/sermon-podcast.php:1493` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/sermon-podcast.php
+++ b/includes/sermon-podcast.php
@@ -1493 +1493 @@
+        // FIX: use an allowlist; validate_file($s) and restrict to a known base dir
         echo esc_html( sprintf( __( 'Keep file (%1$s) or change.', 'church-admin' ),$current_data->file_name) ).'<br/>';
```

### ⚪ XSS — `includes/sermon-podcast.php:1577` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/sermon-podcast.php
+++ b/includes/sermon-podcast.php
@@ -1577 +1577 @@
+    // FIX: esc_html( $current_data )   /* or esc_attr / wp_kses_post depending on context */
     if(!empty( $current_data->private) )echo ' checked="checked" ';
```

### 🔶 SQL_INJECTION — `church-admin.php:1475` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $subunit_id reaches an unprepared query from REST-PARAM in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `church-admin.php:4261` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $people_id reaches an unprepared query from REST-PARAM in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `church-admin.php:4281` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $people_id reaches an unprepared query from REST-PARAM in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `church-admin.php:4294` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $people_id reaches an unprepared query from REST-PARAM in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `church-admin.php:4295` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $people_id reaches an unprepared query from REST-PARAM in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `church-admin.php:4693` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $series_id reaches an unprepared query from REST-PARAM in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `church-admin.php:4824` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $funnel_id reaches an unprepared query from REST-PARAM in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `church-admin.php:5017` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $first_sermon_id reaches an unprepared query from REST-PARAM in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `church-admin.php:5040` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $first_sermon_id reaches an unprepared query from REST-PARAM in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `church-admin.php:5174` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $people_id reaches an unprepared query from REST-PARAM in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `church-admin.php:5177` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $people_id reaches an unprepared query from REST-PARAM in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `church-admin.php:5258` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $id reaches an unprepared query from REST-PARAM in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `church-admin.php:5284` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $id reaches an unprepared query from REST-PARAM in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `church-admin.php:5310` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $id reaches an unprepared query from REST-PARAM in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `church-admin.php:5337` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $id reaches an unprepared query from REST-PARAM in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `display/new-sermon-podcast.php:184` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $orderSQL reaches an unprepared query from REST-PARAM in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `display/new-sermon-podcast.php:253` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $orderSQL reaches an unprepared query from REST-PARAM in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `display/sermon-podcast.php:57` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $series_id reaches an unprepared query from REST-PARAM in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `display/sermon-podcast.php:304` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $detail reaches an unprepared query from REST-PARAM in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `includes/directory.php:1424` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $series_name reaches an unprepared query from REST-PARAM in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `includes/functions.php:1741` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $people_id reaches an unprepared query from REST-PARAM in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `includes/functions.php:1742` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $people_id reaches an unprepared query from REST-PARAM in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `includes/functions.php:3886` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $people_id reaches an unprepared query from REST-PARAM in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `includes/pdf_creator.php:886` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $row reaches an unprepared query from REST-PARAM in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `includes/pdf_creator.php:1151` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $result reaches an unprepared query from REST-PARAM in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `church-admin.php:1403` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $site_id reaches an unprepared query from UNSLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `church-admin.php:1537` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $site_id reaches an unprepared query from UNSLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `church-admin.php:4463` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $custom_id reaches an unprepared query from UNSLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `church-admin.php:4873` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $cell_id reaches an unprepared query from UNSLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `church-admin.php:4895` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $ID reaches an unprepared query from UNSLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `church-admin.php:4896` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $ID reaches an unprepared query from UNSLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `display/calendar.php:234` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $sqlnow reaches an unprepared query from UNSLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `includes/calendar.php:503` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $currExceptions reaches an unprepared query from UNSLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `includes/directory.php:228` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $result reaches an unprepared query from UNSLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `includes/directory.php:238` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $count reaches an unprepared query from UNSLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `includes/directory.php:291` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $results reaches an unprepared query from UNSLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `includes/directory.php:328` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $add_row reaches an unprepared query from UNSLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `includes/directory.php:331` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $people_results reaches an unprepared query from UNSLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `includes/directory.php:365` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $firstPeopleID reaches an unprepared query from UNSLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `includes/directory.php:388` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $updated_by reaches an unprepared query from UNSLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `includes/directory.php:3748` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $new_member_type_id reaches an unprepared query from UNSLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `includes/pdf_creator.php:1887` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $sqlnow reaches an unprepared query from UNSLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `includes/sermon-podcast.php:1299` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $check reaches an unprepared query from UNSLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `church-admin.php:1570` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $comment reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `includes/calendar.php:1294` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $cat_id reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `includes/filter.php:883` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $allmembers reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `includes/functions.php:1632` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $people_id reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `includes/functions.php:3361` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $household_id reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `includes/functions.php:5198` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $new_mt_id reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `includes/functions.php:6046` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $username reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `includes/functions.php:6060` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $person reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `includes/functions.php:6088` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $user_id reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `includes/functions.php:6126` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $new_user_id reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `includes/people_activity.php:149` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $funnel_id reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `church-admin.php:3439` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $result reaches an unprepared query from STORED(2nd-order) in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `includes/install.php:143` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $name reaches an unprepared query from STORED(2nd-order) in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `includes/sermon-podcast.php:942` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $limit reaches an unprepared query from STORED(2nd-order) in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `church-admin.php:2089` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=church_admin_calendar_width)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/header.inc.php:20` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=church_admin_calendar_width)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `church-admin.php:4239` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=AJAX-NOPRIV, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `church-admin.php:4262` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=AJAX-NOPRIV, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `church-admin.php:4558` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=AJAX-NOPRIV, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `church-admin.php:4574` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=AJAX-NOPRIV, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `church-admin.php:4899` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=AJAX-NOPRIV, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `church-admin.php:4915` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=AJAX-NOPRIV, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `church-admin.php:4944` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=AJAX-NOPRIV, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `church-admin.php:5064` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=AJAX-NOPRIV, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `church-admin.php:5655` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in church_admin_custom_box_html (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `includes/calendar.php:1266` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in church_admin_import_ical (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `includes/sermon-podcast.php:647` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in ca_podcast_file_add (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/settings.php:1064` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `READ-REQUEST`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: READ-REQUEST from - reaches a maybe_unserialize store (key=people, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `church-admin.php:3374` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $message)]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/church-admin.php
+++ b/church-admin.php
@@ -3374 +3374 @@
+// FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
 if(is_array( $message)||is_object( $message) )$message=print_r( $message,TRUE);
```

### ⚫ PATH_TRAVERSAL — `church-admin.php:3390` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $message)]: taint reaches fwrite

**Suggested fix (diff):**

```diff
--- a/church-admin.php
+++ b/church-admin.php
@@ -3390 +3390 @@
+// FIX: sanitize_file_name( basename( $church_admin_fp ) ) + base-dir containment check
 fwrite( $church_admin_fp, $message."\r\n");
```

### ⚫ SQLI — `church-admin.php:4993` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/church-admin.php
+++ b/church-admin.php
@@ -4993 +4993 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $first_sermon_id )   /* never interpolate raw */
                 $first_sermon_id=$wpdb->get_var('SELECT file_id FROM '.$wpdb->prefix.'church_admin_sermon_files WHERE 2=2 '.implode(" ",$SQL).' ORDER BY pub_date '.$order.' LIMIT 1');
```

### ⚫ SQLI — `includes/directory.php:4486` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** capability
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. 2 engines agree input reaches wpdb->query, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -4486 +4486 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 		$wpdb->query( $wpdb->prepare('UPDATE '.$wpdb->prefix.'church_admin_household SET address=%s,phone=%s WHERE household_id=%d', sanitize_text_field( stripslashes($_POST['address'] ) ), sanitize_text_field( stripslashes($_POST['address'] ) ), $data1->household_id) );
```

### ⚫ DESERIALIZE — `includes/functions.php:310` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -310 +310 @@
+        // FIX: json_decode($user_id) OR unserialize($user_id, ['allowed_classes' => false])
         if( in_array( $user_id,maybe_unserialize( $user_permissions[$what] ) ))
```

### ⚫ SQLI — `church-admin.php:1433` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/church-admin.php
+++ b/church-admin.php
@@ -1433 +1433 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
                 $wpdb->query( $wpdb->prepare('UPDATE '.$wpdb->prefix.'church_admin_units SET name=%s,description=%s WHERE unit_id=%d', $name, $description, $unit_id) );
```

### ⚫ SQLI — `church-admin.php:1467` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/church-admin.php
+++ b/church-admin.php
@@ -1467 +1467 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
                 $wpdb->query( $wpdb->prepare('INSERT INTO '.$wpdb->prefix.'church_admin_unit_meta (name,description,unit_id,active)VALUES(%s,%s,%d,1)', $name, $description, $unit_id) );
```

### ⚫ XSS — `church-admin.php:2542` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/church-admin.php
+++ b/church-admin.php
@@ -2542 +2542 @@
+					// FIX: esc_html( $out )   /* or esc_attr / wp_kses_post depending on context */
 					$out.='<div class="login"><h2>'.esc_html( __('Please login','church-admin') ).'</h2>'.wp_login_form(array('echo'=>FALSE,'redirect'=>get_permalink()) ).'</div>'.'<p><a href="'.esc_url( wp_lostpassword_url( get_permalink() ) ).'" title="Lost Password">'.esc_html( __('Help! I don\'t know my password','church-admin') ).'</a></p>';
```

### ⚫ XSS — `church-admin.php:2571` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/church-admin.php
+++ b/church-admin.php
@@ -2571 +2571 @@
+					// FIX: esc_html( $out )   /* or esc_attr / wp_kses_post depending on context */
 					else $out.='<div class="login"><h2>'.esc_html(__('Please login','church-admin')).'</h2>'.wp_login_form(array('echo'=>FALSE,'redirect'=>get_permalink()) ).'</div>'.'<p><a href="'.esc_url(wp_lostpassword_url(get_permalink() )).'" title="Lost Password">'.esc_html( __('Help! I don\'t know my password','church-admin') ).'</a></p>';
```

### ⚫ XSS — `church-admin.php:2591` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/church-admin.php
+++ b/church-admin.php
@@ -2591 +2591 @@
+                      // FIX: esc_html( $out )   /* or esc_attr / wp_kses_post depending on context */
                       $out.='<div class="login"><h2>'.esc_html( __( 'Please login', 'church-admin' ) ).'</h2>'.wp_login_form(array('echo'=>FALSE,'redirect'=>get_permalink()) ).'</div>'.'<p><a href="'.wp_lostpassword_url(get_permalink() ).'" title="Lost Password">'.esc_html( __('Help! I don\'t know my password','church-admin' ) ).'</a></p>';
```

### ⚫ XSS — `church-admin.php:2713` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/church-admin.php
+++ b/church-admin.php
@@ -2713 +2713 @@
+                            // FIX: esc_html( $out )   /* or esc_attr / wp_kses_post depending on context */
                             $out.='<div class="login"><h2>'.esc_html( __('Please login','church-admin') ).'</h2>'.wp_login_form(array('echo'=>FALSE,'redirect'=>get_permalink()) ).'</div>'.'<p><a href="'.wp_lostpassword_url(get_permalink() ).'" title="Lost Password">'.esc_html( __('Help! I don\'t know my password','church-admin') ).'</a></p>';
```

### ⚫ XSS — `church-admin.php:2737` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/church-admin.php
+++ b/church-admin.php
@@ -2737 +2737 @@
+						 // FIX: esc_html( $out )   /* or esc_attr / wp_kses_post depending on context */
 						 $out.='<div class="login"><h2>'.esc_html( __('Please login','church-admin') ).'</h2>'.wp_login_form(array('echo'=>FALSE,'redirect'=>get_permalink()) ).'</div>'.'<p><a href="'.esc_url( wp_lostpassword_url(get_permalink() ) ).'" title="Lost Password">'.esc_html( __('Help! I don\'t know my password','church-admin') ).'</a></p>';
```

### ⚫ XSS — `church-admin.php:2854` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/church-admin.php
+++ b/church-admin.php
@@ -2854 +2854 @@
+		// FIX: esc_html( $out )   /* or esc_attr / wp_kses_post depending on context */
 		$out.='<h3>'.esc_html( __('You need to be logged in to view the map','church-admin') ).'</h3>'.wp_login_form(array('echo'=>false) );
```

### ⚫ SQLI — `church-admin.php:2930` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/church-admin.php
+++ b/church-admin.php
@@ -2930 +2930 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $loginStatus )   /* never interpolate raw */
             $loginStatus = $wpdb->get_row( $wpdb->prepare('SELECT b.UUID AS token,a.member_type_id,a.people_id,a.user_id,a.household_id FROM '.$wpdb->prefix.'church_admin_people a, '.$wpdb->prefix.'church_admin_app b WHERE a.user_id=b.user_id AND b.UUID=%s', $token) );
```

### ⚫ SQLI — `church-admin.php:3242` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/church-admin.php
+++ b/church-admin.php
@@ -3242 +3242 @@
+                    // FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
                     $result=$wpdb->get_var( $wpdb->prepare('SELECT user_id FROM '.$wpdb->prefix.'church_admin_app WHERE UUID=%s', sanitize_text_field( stripslashes($_GET['token']) )) );
```

### ⚫ SQLI — `church-admin.php:3270` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/church-admin.php
+++ b/church-admin.php
@@ -3270 +3270 @@
+                    // FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
                     $result=$wpdb->get_var( $wpdb->prepare('SELECT user_id FROM '.$wpdb->prefix.'church_admin_app WHERE UUID=%s', sanitize_text_field( $_GET['token'] )) );
```

### ⚫ XSS — `church-admin.php:4203` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/church-admin.php
+++ b/church-admin.php
@@ -4203 +4203 @@
+	// FIX: esc_html( $_POST['date'] )   /* or esc_attr / wp_kses_post depending on context */
 	echo json_encode(array('id'=>esc_html( sanitize_text_field(stripslashes($_POST['date'] ) ) ),'output'=>$out) );
```

### ⚫ XSS — `church-admin.php:4269` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/church-admin.php
+++ b/church-admin.php
@@ -4269 +4269 @@
+                // FIX: esc_html( $people_id )   /* or esc_attr / wp_kses_post depending on context */
                 $people_id=!empty($_POST['people_id'])?sanitize_text_field(stripslashes($_POST['people_id'] ) ):exit();
```

### ⚫ XSS — `church-admin.php:4270` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/church-admin.php
+++ b/church-admin.php
@@ -4270 +4270 @@
+                // FIX: esc_html( $group_id )   /* or esc_attr / wp_kses_post depending on context */
                 $group_id = !empty($_POST['group_id'])?sanitize_text_field(stripslashes($_POST['group_id'] ) ):exit();
```

### ⚫ XSS — `church-admin.php:4363` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/church-admin.php
+++ b/church-admin.php
@@ -4363 +4363 @@
+                // FIX: esc_html( $out )   /* or esc_attr / wp_kses_post depending on context */
                 echo json_encode( $out);
```

### ⚫ SQLI — `church-admin.php:4450` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/church-admin.php
+++ b/church-admin.php
@@ -4450 +4450 @@
+                        // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
                         $wpdb->query( $wpdb->prepare('UPDATE '.$wpdb->prefix.'church_admin_household SET wedding_anniversary=%s WHERE household_id=%d', $value, $ID) );
```

### ⚫ SQLI — `church-admin.php:4453` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/church-admin.php
+++ b/church-admin.php
@@ -4453 +4453 @@
+                        // FIX: $wpdb->prepare( "... WHERE col = %s", $ID )   /* never interpolate raw */
                         if(!empty( $ID) && !empty( $value) ) $wpdb->query( $wpdb->prepare('UPDATE '.$wpdb->prefix.'church_admin_people SET member_type_id=%d WHERE people_id=%d', $value, $ID) );
```

### ⚫ SQLI — `church-admin.php:4458` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/church-admin.php
+++ b/church-admin.php
@@ -4458 +4458 @@
+                        // FIX: $wpdb->prepare( "... WHERE col = %s", $ID )   /* never interpolate raw */
                         if(!empty( $ID) && !empty( $value) ) $wpdb->query( $wpdb->prepare('UPDATE '.$wpdb->prefix.'church_admin_people SET people_type_id=%d WHERE people_id=%d', $value, $ID) );
```

### ⚫ SQLI — `church-admin.php:4467` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/church-admin.php
+++ b/church-admin.php
@@ -4467 +4467 @@
+                            // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
                             $wpdb->query( $wpdb->prepare('UPDATE '.$wpdb->prefix.'church_admin_custom_fields_meta SET section="household", data=%s, household_id=%d WHERE ID=%d', $value, $ID, $metaData->ID) );
```

### ⚫ SQLI — `church-admin.php:4471` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/church-admin.php
+++ b/church-admin.php
@@ -4471 +4471 @@
+                            // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
                             $wpdb->query( $wpdb->prepare('INSERT INTO '.$wpdb->prefix.'church_admin_custom_fields_meta (custom_id,household_id,data,section) VALUES(%d,%d,%s,"household")', $custom_id, $ID, $value) );
```

### ⚫ SQLI — `church-admin.php:4476` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/church-admin.php
+++ b/church-admin.php
@@ -4476 +4476 @@
+                    // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
                     case 'phone':$wpdb->query( $wpdb->prepare('UPDATE '.$wpdb->prefix.'church_admin_household SET phone=%s WHERE household_id=%d', $value, $ID) );break;
```

### ⚫ SQLI — `church-admin.php:4477` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/church-admin.php
+++ b/church-admin.php
@@ -4477 +4477 @@
+                    // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
                     case 'address':$wpdb->query( $wpdb->prepare('UPDATE '.$wpdb->prefix.'church_admin_household SET address=%s WHERE household_id=%d', $value, $ID) );break;
```

### ⚫ SQLI — `church-admin.php:4478` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/church-admin.php
+++ b/church-admin.php
@@ -4478 +4478 @@
+                    // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
                     case 'mailing-address':$wpdb->query( $wpdb->prepare('UPDATE '.$wpdb->prefix.'church_admin_household SET mailing_address=%s WHERE household_id=%d', $value, $ID) );break;
```

### ⚫ SQLI — `church-admin.php:4479` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/church-admin.php
+++ b/church-admin.php
@@ -4479 +4479 @@
+                    // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
                     case 'email':$wpdb->query( $wpdb->prepare('UPDATE '.$wpdb->prefix.'church_admin_people SET email=%s WHERE people_id=%d', $value, $ID) );break;
```

### ⚫ SQLI — `church-admin.php:4483` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/church-admin.php
+++ b/church-admin.php
@@ -4483 +4483 @@
+                        // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
                         $wpdb->query( $wpdb->prepare('UPDATE '.$wpdb->prefix.'church_admin_people SET mobile=%s, e164cell=%s WHERE people_id=%d', $value, $e164cell, $ID) );
```

### ⚫ SQLI — `church-admin.php:4552` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/church-admin.php
+++ b/church-admin.php
@@ -4552 +4552 @@
+                    // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
                     $wpdb->query('UPDATE '.$wpdb->prefix.'church_admin_people SET ignore_last_name_check=1 WHERE household_id="'.(int)$_POST['household_id'].'"');
```

### ⚫ XSS — `church-admin.php:4558` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/church-admin.php
+++ b/church-admin.php
@@ -4558 +4558 @@
+                    // FIX: esc_html( $_POST['household_id'] )   /* or esc_attr / wp_kses_post depending on context */
                     echo (int)$_POST['household_id'];
```

### ⚫ XSS — `church-admin.php:4637` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/church-admin.php
+++ b/church-admin.php
@@ -4637 +4637 @@
+                // FIX: esc_html( $out )   /* or esc_attr / wp_kses_post depending on context */
                 echo json_encode( $out);
```

### ⚫ SQLI — `church-admin.php:5055` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/church-admin.php
+++ b/church-admin.php
@@ -5055 +5055 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $first_sermon_id )   /* never interpolate raw */
                 $first_sermon_id=$wpdb->get_var( $wpdb->prepare('SELECT file_id FROM '.$wpdb->prefix.'church_admin_sermon_files WHERE speaker LIKE %s ORDER BY pub_date DESC LIMIT 1', '%' . $wpdb->esc_like( $speaker ) . '%') );
```

### ⚫ XSS — `church-admin.php:5064` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/church-admin.php
+++ b/church-admin.php
@@ -5064 +5064 @@
+				// FIX: esc_html( $_REQUEST['id'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo church_admin_podcast_latest_sermon((int)$_REQUEST['id'] );
```

### ⚫ XSS — `church-admin.php:5075` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/church-admin.php
+++ b/church-admin.php
@@ -5075 +5075 @@
+				// FIX: esc_html( $series_id )   /* or esc_attr / wp_kses_post depending on context */
 				echo church_admin_podcast_files_list(esc_attr($series_id),(int)$page,(int)$limit,esc_attr( $speaker ),$sermon_search );
```

### ⚫ XSS — `church-admin.php:5084` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/church-admin.php
+++ b/church-admin.php
@@ -5084 +5084 @@
+				// FIX: esc_html( $series_id )   /* or esc_attr / wp_kses_post depending on context */
 				echo church_admin_podcast_files_list((int)$series_id,(int)$page,(int)$limit,esc_html( $speaker ),$sermon_search );
```

### ⚫ XSS — `church-admin.php:5213` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/church-admin.php
+++ b/church-admin.php
@@ -5213 +5213 @@
+						// FIX: esc_html( $out )   /* or esc_attr / wp_kses_post depending on context */
 						echo json_encode( $out);
```

### ⚫ SQLI — `church-admin.php:6306` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/church-admin.php
+++ b/church-admin.php
@@ -6306 +6306 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $adults )   /* never interpolate raw */
         $adults = $wpdb->get_results('SELECT * FROM '.$wpdb->prefix.'church_admin_people WHERE household_id = "'.(int)$household->household_id.'" AND people_type_id="'.(int)$people_type_id.'"');
```

### ⚫ SQLI — `church-admin.php:6414` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/church-admin.php
+++ b/church-admin.php
@@ -6414 +6414 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $adults )   /* never interpolate raw */
         $adults = $wpdb->get_results('SELECT * FROM '.$wpdb->prefix.'church_admin_people WHERE household_id = "'.(int)$household->household_id.'" AND people_type_id="'.(int)$people_type_id.'"');
```

### ⚫ SQLI — `church-admin.php:6575` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/church-admin.php
+++ b/church-admin.php
@@ -6575 +6575 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $adults )   /* never interpolate raw */
             $adults = $wpdb->get_results('SELECT * FROM '.$wpdb->prefix.'church_admin_people WHERE household_id = "'.(int)$household->household_id.'" AND people_type_id="'.(int)$people_type_id.'"');
```

### ⚫ SQLI — `display/sermon-podcast.php:57` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/display/sermon-podcast.php
+++ b/display/sermon-podcast.php
@@ -57 +57 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $file_id )   /* never interpolate raw */
             $file_id=$wpdb->get_row('SELECT file_id FROM '.$wpdb->prefix.'church_admin_sermon_files WHERE series_id="'.(int)$series_id.'" '.$private.' ORDER BY pub_date DESC LIMIT 1');
```

### ⚫ SQLI — `display/sermon-podcast.php:304` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/display/sermon-podcast.php
+++ b/display/sermon-podcast.php
@@ -304 +304 @@
+ 			// FIX: $wpdb->prepare( "... WHERE col = %s", $detail )   /* never interpolate raw */
  			$detail=$wpdb->get_row('SELECT * FROM '.$wpdb->prefix.'church_admin_sermon_series WHERE series_id="'.(int)$series_id.'" ');
```

### ⚫ XSS — `includes/admin.new.php:92` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin.new.php
+++ b/includes/admin.new.php
@@ -92 +92 @@
+        // FIX: esc_html( $_GET['action'] )   /* or esc_attr / wp_kses_post depending on context */
         var  add="<?php if(!empty( $_GET['action'] ) ) echo esc_attr( sanitize_text_field(stripslashes($_GET['action'] ) ) );?>";
```

### ⚫ XSS — `includes/automations.php:260` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/automations.php
+++ b/includes/automations.php
@@ -260 +260 @@
+        // FIX: esc_html( $email_type )   /* or esc_attr / wp_kses_post depending on context */
         echo'<option value="digest" '.selected($email_type,'digest',false).'>'.esc_html(__('Daily digest - one email with all changes','church-admin')).'</option>';
```

### ⚫ XSS — `includes/automations.php:261` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/automations.php
+++ b/includes/automations.php
@@ -261 +261 @@
+        // FIX: esc_html( $email_type )   /* or esc_attr / wp_kses_post depending on context */
         echo'<option value="individual" '.selected($email_type,'individual',false).'>'.esc_html(__('Individual - an email for each changes','church-admin')).'</option>';
```

### ⚫ SQLI — `includes/automations.php:339` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/automations.php
+++ b/includes/automations.php
@@ -339 +339 @@
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $custom_field_data )   /* never interpolate raw */
     $custom_field_data = $wpdb->get_row('SELECT * FROM '.$wpdb->prefix.'church_admin_custom_fields WHERE ID="'.(int)$custom_id.'"');
```

### ⚫ XSS — `includes/automations.php:345` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/automations.php
+++ b/includes/automations.php
@@ -345 +345 @@
+    // FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
     echo'<h3>'.esc_html(sprintf(__('Conditional custom field automation for %1$s','church-admin'),$custom_fields[$custom_id]['name'])).'</h3>';
```

### ⚫ XSS — `includes/automations.php:347` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/automations.php
+++ b/includes/automations.php
@@ -347 +347 @@
+    // FIX: esc_html( $custom_id )   /* or esc_attr / wp_kses_post depending on context */
     echo'<input type="hidden" name="custom_id" value="'.(int)$custom_id.'" >';
```

### ⚫ XSS — `includes/automations.php:379` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/automations.php
+++ b/includes/automations.php
@@ -379 +379 @@
+            // FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
             echo'<input class="church-admin-form-control" type="text" name="value" value="'.esc_attr($value).'">';
```

### ⚫ XSS — `includes/automations.php:388` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/automations.php
+++ b/includes/automations.php
@@ -388 +388 @@
+            // FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
             echo'<input type="radio" name="value" value="1" '.checked(1,$value,FALSE).'>'.esc_html(__('True','church-admin')).'<br>';
```

### ⚫ XSS — `includes/automations.php:389` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/automations.php
+++ b/includes/automations.php
@@ -389 +389 @@
+            // FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
             echo'<input type="radio" name="value" value="0" '.checked(0,$value,FALSE).'>'.esc_html(__('False','church-admin')).'<br>';
```

### ⚫ SQLI — `includes/calendar.php:359` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/calendar.php
+++ b/includes/calendar.php
@@ -359 +359 @@
+        	// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
         	$wpdb->query( $wpdb->prepare('UPDATE '.$wpdb->prefix.'church_admin_calendar_category SET category=%s,bgcolor=%s,textcolor=%s WHERE cat_id=%d', $category_name, $color, $textColor, $id) );
```

### ⚫ SQLI — `includes/calendar.php:363` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/calendar.php
+++ b/includes/calendar.php
@@ -363 +363 @@
+        	// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
         	$wpdb->query( $wpdb->prepare('INSERT INTO '.$wpdb->prefix.'church_admin_calendar_category (category,bgcolor,textcolor) VALUES(%s,%s,%s)', $category_name, $color, $textColor) );
```

### ⚫ SQLI — `includes/calendar.php:1294` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/calendar.php
+++ b/includes/calendar.php
@@ -1294 +1294 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 			$wpdb->query('DELETE FROM '.$wpdb->prefix.'church_admin_calendar_date WHERE cat_id="'.(int)$cat_id.'"');
```

### ⚫ SQLI — `includes/calendar.php:1458` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/calendar.php
+++ b/includes/calendar.php
@@ -1458 +1458 @@
+							// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 							$wpdb->query( $wpdb->prepare('INSERT INTO '.$wpdb->prefix.'church_admin_calendar_date (title,description,location,start_date,start_time,end_time,recurring,event_id,cat_id,general_calendar,external_uid) VALUES(%s,%s,%s,%s,%s,%s,%s,%d,%d,1,%s)', $title, $description, $location, $start_date, $start_time, $end_time, $recurring, $event_id, $cat_id, $uid) );
```

### ⚫ SQLI — `includes/calendar.php:1478` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/calendar.php
+++ b/includes/calendar.php
@@ -1478 +1478 @@
+								// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 								$wpdb->query( $wpdb->prepare('INSERT INTO '.$wpdb->prefix.'church_admin_calendar_date (title,description,location,start_date,start_time,end_time,recurring,event_id,cat_id,general_calendar,external_uid) VALUES(%s,%s,%s,%s,%s,%s,%s,%d,%d,1,%s)', $title, $description, $location, $sql_st_date, $start_time, $end_time, $recurring, $event_id, $cat_id, $uid) );
```

### ⚫ SQLI — `includes/calendar.php:1499` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/calendar.php
+++ b/includes/calendar.php
@@ -1499 +1499 @@
+								// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 								$wpdb->query( $wpdb->prepare('INSERT INTO '.$wpdb->prefix.'church_admin_calendar_date (title,description,location,start_date,start_time,end_time,recurring,event_id,cat_id,general_calendar,external_uid) VALUES(%s,%s,%s,%s,%s,%s,%s,%d,%d,1,%s)', $title, $description, $location, $sql_st_date, $start_time, $end_time, $recurring, $event_id, $cat_id, $uid) );
```

### ⚫ SQLI — `includes/calendar.php:1520` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/calendar.php
+++ b/includes/calendar.php
@@ -1520 +1520 @@
+								// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 								$wpdb->query( $wpdb->prepare('INSERT INTO '.$wpdb->prefix.'church_admin_calendar_date (title,description,location,start_date,start_time,end_time,recurring,event_id,cat_id,general_calendar,external_uid) VALUES(%s,%s,%s,%s,%s,%s,%s,%d,%d,1,%s)', $title, $description, $location, $sql_st_date, $start_time, $end_time, $recurring, $event_id, $cat_id, $uid) );
```

### ⚫ SQLI — `includes/calendar.php:1541` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/calendar.php
+++ b/includes/calendar.php
@@ -1541 +1541 @@
+								// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 								$wpdb->query( $wpdb->prepare('INSERT INTO '.$wpdb->prefix.'church_admin_calendar_date (title,description,location,start_date,start_time,end_time,recurring,event_id,cat_id,general_calendar,external_uid) VALUES(%s,%s,%s,%s,%s,%s,%s,%d,%d,1,%s)', $title, $description, $location, $sql_st_date, $start_time, $end_time, $recurring, $event_id, $cat_id, $uid) );
```

### ⚫ SQLI — `includes/calendar.php:1562` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/calendar.php
+++ b/includes/calendar.php
@@ -1562 +1562 @@
+								// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 								$wpdb->query( $wpdb->prepare('INSERT INTO '.$wpdb->prefix.'church_admin_calendar_date (title,description,location,start_date,start_time,end_time,recurring,event_id,cat_id,general_calendar,external_uid) VALUES(%s,%s,%s,%s,%s,%s,%s,%d,%d,1,%s)', $title, $description, $location, $sql_st_date, $start_time, $end_time, $recurring, $event_id, $cat_id, $uid) );
```

### ⚫ XSS — `includes/custom_fields.php:44` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/custom_fields.php
+++ b/includes/custom_fields.php
@@ -44 +44 @@
+			// FIX: esc_html( $onboarding )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<td data-colname="'.esc_html( __('Onboarding only','church-admin' ) ).'">'.esc_html($onboarding).'</td></tr>';
```

### ⚫ SQLI — `includes/custom_fields.php:121` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/custom_fields.php
+++ b/includes/custom_fields.php
@@ -121 +121 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 			$wpdb->query( $wpdb->prepare('INSERT INTO '.$wpdb->prefix.'church_admin_custom_fields (name,type,section,default_value,show_me,options,onboarding) VALUES(%s,%s,%s,%s,%d,%s,%d)', $sqlsafe['custom-field-name'], $sqlsafe['custom-field-type'], $sqlsafe['custom-field-section'], $sqlsafe['custom-field-default'], $show_me, serialize($options), $onboarding) );
```

### ⚫ SQLI — `includes/custom_fields.php:126` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/custom_fields.php
+++ b/includes/custom_fields.php
@@ -126 +126 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 			$wpdb->query( $wpdb->prepare('UPDATE '.$wpdb->prefix.'church_admin_custom_fields SET name=%s, type=%s, section=%s, default_value=%s, show_me=%d, options=%s, onboarding=%d WHERE ID=%d', $sqlsafe['custom-field-name'], $sqlsafe['custom-field-type'], $sqlsafe['custom-field-section'], $sqlsafe['custom-field-default'], $show_me, serialize($options), $onboarding, $ID) );
```

### ⚫ XSS — `includes/custom_fields.php:221` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/custom_fields.php
+++ b/includes/custom_fields.php
@@ -221 +221 @@
+			// FIX: esc_html( $options )   /* or esc_attr / wp_kses_post depending on context */
 			echo'<tr class="options" '.$options.'><th scope="row">'.esc_html( __('Add upto 20 choices','church-admin' ) ).'</th><td>';
```

### ⚫ SQLI — `includes/directory.php:117` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -117 +117 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $data )   /* never interpolate raw */
 	$data=$wpdb->get_row('SELECT *,first_name,middle_name,prefix,last_name FROM '.$wpdb->prefix.'church_admin_people WHERE people_id="'.(int)$people_id.'"');
```

### ⚫ XSS — `includes/directory.php:131` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -131 +131 @@
+		// FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
 		echo'<p  data-colname="'.esc_html( __('Active','church-admin' ) ).'"><span class="activate ca-active" id="active-'.(int)$data->people_id.'">'.$activate.'</span> </p>';
```

### ⚫ XSS — `includes/directory.php:168` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -168 +168 @@
+		// FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
 		if(!empty( $data->mobile) )echo'<tr><th scope="row">'.esc_html( __( 'Mobile','church-admin') ).'</th><td><a href="call:'.esc_html( $data->mobile ).'">'.esc_html( $data->mobile).'</a></td></tr>';
```

### ⚫ XSS — `includes/directory.php:169` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -169 +169 @@
+		// FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
 		if(!empty( $data->email) )echo'<tr><th scope="row">'.esc_html( __( 'Email','church-admin') ).'</th><td><a href="call:'.esc_html( $data->email ).'">'.esc_html( $data->email).'</a></td></tr>';
```

### ⚫ SQLI — `includes/directory.php:172` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -172 +172 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $others )   /* never interpolate raw */
 		$others=$wpdb->get_results('SELECT *,CONCAT_WS(" ",first_name,prefix,last_name) AS name FROM '.$wpdb->prefix.'church_admin_people WHERE household_id="'.intval( $data->household_id).'" AND people_id!="'.(int)$people_id.'" ORDER BY people_order ASC');
```

### ⚫ XSS — `includes/directory.php:378` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -378 +378 @@
+			// FIX: esc_html( $row )   /* or esc_attr / wp_kses_post depending on context */
 			echo'<td><a  href="'.wp_nonce_url('admin.php?page=church_admin/index.php&amp;action=display-household&section=people&household_id='.$row->household_id,'display-household').'">'.esc_html( $prefix.$last_name).'</a></td>'."\r\n";
```

### ⚫ SQLI — `includes/directory.php:437` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -437 +437 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $data )   /* never interpolate raw */
 		$data=$wpdb->get_row('SELECT * FROM '.$wpdb->prefix.'church_admin_household WHERE household_id="'.(int)$household_id.'"');
```

### ⚫ XSS — `includes/directory.php:491` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -491 +491 @@
+		// FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
 		if(!empty( $data->phone) ) echo ' value="'.esc_html( $data->phone).'"';
```

### ⚫ SQLI — `includes/directory.php:550` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -550 +550 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $data )   /* never interpolate raw */
 		$data=$wpdb->get_row('SELECT * FROM '.$wpdb->prefix.'church_admin_people WHERE people_id="'.(int)$people_id.'"');
```

### ⚫ SQLI — `includes/directory.php:586` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -586 +586 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $data )   /* never interpolate raw */
 			$data=$wpdb->get_row('SELECT * FROM '.$wpdb->prefix.'church_admin_people WHERE people_id="'.(int)$people_id.'"');
```

### ⚫ XSS — `includes/directory.php:594` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -594 +594 @@
+			// FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
 			echo'<table class="form-table"><tr><th scope="row">'.esc_html( __( 'Wordpress User','church-admin') ).'</th><td><input type="hidden" name="ID" value="'.esc_html( $data->user_id).'" />';
```

### ⚫ SQLI — `includes/directory.php:943` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -943 +943 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $dataField )   /* never interpolate raw */
 				$dataField=$wpdb->get_var('SELECT `data` FROM '.$wpdb->prefix.'church_admin_custom_fields_meta WHERE section="household" AND household_id="'.(int)$data->household_id.'" AND custom_id="'.(int)$id.'"');
```

### ⚫ SQLI — `includes/directory.php:1126` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -1126 +1126 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $data )   /* never interpolate raw */
         $data=$wpdb->get_row('SELECT * FROM '.$wpdb->prefix.'church_admin_people WHERE people_id="'.(int)$people_id.'"');
```

### ⚫ SQLI — `includes/directory.php:1138` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -1138 +1138 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $next_person )   /* never interpolate raw */
 				$next_person=$wpdb->get_row('SELECT * FROM '.$wpdb->prefix.'church_admin_people WHERE household_id="'.(int)$data->household_id .'" AND people_type_id=1 AND people_id!="'.(int)$people_id.'" LIMIT 1');
```

### ⚫ SQLI — `includes/directory.php:1144` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -1144 +1144 @@
+					// FIX: $wpdb->prepare( "... WHERE col = %s", $next_person )   /* never interpolate raw */
 					$next_person=$wpdb->get_row('SELECT * from '.$wpdb->prefix.'church_admin_people WHERE household_id="'.(int)$data->household_id.'"  AND people_id!="'.(int)$people_id.'" AND people_type_id=1 LIMIT 1');
```

### ⚫ SQLI — `includes/directory.php:1177` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -1177 +1177 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $no )   /* never interpolate raw */
 				$no=$wpdb->get_var('SELECT COUNT(people_id) FROM '.$wpdb->prefix.'church_admin_people WHERE household_id="'.(int) $data->household_id.'"');
```

### ⚫ SQLI — `includes/directory.php:1178` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -1178 +1178 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $no )   /* never interpolate raw */
 				if( $no==1)$wpdb->query('DELETE FROM '.$wpdb->prefix.'church_admin_household WHERE household_id="'.(int) $data->household_id.'"');
```

### ⚫ SQLI — `includes/directory.php:1180` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -1180 +1180 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 				$wpdb->query( $wpdb->prepare('UPDATE '.$wpdb->prefix.'church_admin_people SET household_id=%d WHERE people_id=%d', (int)$_POST['household_id'], $people_id) );
```

### ⚫ XSS — `includes/directory.php:1190` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -1190 +1190 @@
+	   		// FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
 	   		echo'<h2>Move '.esc_html( $data->first_name).' '.esc_html( $data->last_name).'</h2>';
```

### ⚫ SQLI — `includes/directory.php:1845` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -1845 +1845 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $people_id )   /* never interpolate raw */
 				$people_id=$wpdb->get_var( $wpdb->prepare('SELECT people_id FROM '.$wpdb->prefix.'church_admin_people WHERE first_name=%s AND last_name=%s AND household_id=%d', sanitize_text_field( stripslashes($data['first_name'] ) ), sanitize_text_field( stripslashes($data['last_name'] ) ), $household_id) );
```

### ⚫ SQLI — `includes/directory.php:1857` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -1857 +1857 @@
+					// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 					$wpdb->query( $wpdb->prepare('UPDATE '.$wpdb->prefix.'church_admin_people SET title=%s, first_name=%s,middle_name=%s,nickname=%s,prefix=%s,last_name=%s,email=%s,mobile=%s,sex=%s,date_of_birth=%s,member_type_id=%s,household_id=%d,people_type_id=%d,head_of_household=%s,marital_status=%s,people_order=%d,mail_send=%s,email_send=%d,news_send=%d,sms_send=%d,photo_permission=%d, e164cell=%s,gdpr_reason=%s WHERE people_id=%d', $data['title'], $data['first_name'], $data['middle_name'], $data['nickname'], $data['prefix'], $data['last_name'], $data['email'], $data['mobile'], $malefemale, $dob, $member_type_id, $household_id, intval( $data['people_type_id']), $head_of_household, $data['marital_status'], intval( $data['people_order']), $data['mail_send'], (int)$data['email_send'], (int)$data['news_send'], (int)$data['sms_send'], (int)$data['photo_permission'], $data['e164cell'], $data['gdpr_reason'], $people_id) );
```

### ⚫ SQLI — `includes/directory.php:1874` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -1874 +1874 @@
+					// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 					$wpdb->query( $wpdb->prepare('INSERT INTO '.$wpdb->prefix.'church_admin_custom_fields_meta (people_id,custom_id,data,section) VALUES(%d,"1",%s,"people")', $people_id, $data['custom1']) );
```

### ⚫ SQLI — `includes/directory.php:1879` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -1879 +1879 @@
+					// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 					$wpdb->query( $wpdb->prepare('INSERT INTO '.$wpdb->prefix.'church_admin_custom_fields_meta (people_id,custom_id,data,section) VALUES(%d,"2",%s,"people")', $people_id, $data['custom2']) );
```

### ⚫ SQLI — `includes/directory.php:1884` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -1884 +1884 @@
+					// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 					$wpdb->query( $wpdb->prepare('INSERT INTO '.$wpdb->prefix.'church_admin_custom_fields_meta (people_id,custom_id,data,section) VALUES(%d,"3",%s,"people")', $people_id, $data['custom3']) );
```

### ⚫ SQLI — `includes/directory.php:1890` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -1890 +1890 @@
+					// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 					$wpdb->query( $wpdb->prepare('INSERT INTO '.$wpdb->prefix.'church_admin_custom_fields_meta (people_id,custom_id,data,section) VALUES(%d,"4",%s,"people")', $people_id, $data['custom4']) );
```

### ⚫ SQLI — `includes/directory.php:1895` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -1895 +1895 @@
+					// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 					$wpdb->query( $wpdb->prepare('INSERT INTO '.$wpdb->prefix.'church_admin_custom_fields_meta (people_id,custom_id,data,section) VALUES(%d,"5",%s,"people")', $people_id, $data['custom5']) );
```

### ⚫ SQLI — `includes/directory.php:1900` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -1900 +1900 @@
+					// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 					$wpdb->query( $wpdb->prepare('INSERT INTO '.$wpdb->prefix.'church_admin_custom_fields_meta (people_id,custom_id,data,section) VALUES(%d,"6",%s,"people")', $people_id, $data['custom6']) );
```

### ⚫ SQLI — `includes/directory.php:1905` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -1905 +1905 @@
+					// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 					$wpdb->query( $wpdb->prepare('INSERT INTO '.$wpdb->prefix.'church_admin_custom_fields_meta (people_id,custom_id,data,section) VALUES(%d,"5",%s,"people")', $people_id, $data['custom7']) );
```

### ⚫ SQLI — `includes/directory.php:1910` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -1910 +1910 @@
+					// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 					$wpdb->query( $wpdb->prepare('INSERT INTO '.$wpdb->prefix.'church_admin_custom_fields_meta (people_id,custom_id,data,section) VALUES(%d,"8",%s,"people")', $people_id, $data['custom8']) );
```

### ⚫ SQLI — `includes/directory.php:1915` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -1915 +1915 @@
+					// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 					$wpdb->query( $wpdb->prepare('INSERT INTO '.$wpdb->prefix.'church_admin_custom_fields_meta (people_id,custom_id,data) VALUES(%d,"9",%s,"people")', $people_id, $data['custom9']) );
```

### ⚫ SQLI — `includes/directory.php:1920` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -1920 +1920 @@
+					// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 					$wpdb->query( $wpdb->prepare('INSERT INTO '.$wpdb->prefix.'church_admin_custom_fields_meta (people_id,custom_id,data,section) VALUES(%d,"10",%s,"people")', $people_id, $data['custom10']) );
```

### ⚫ XSS — `includes/directory.php:2023` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -2023 +2023 @@
+			// FIX: esc_html( $_FILES['file'] )   /* or esc_attr / wp_kses_post depending on context */
 			if(move_uploaded_file( $_FILES['file']['tmp_name'], $filedest) )echo '<p>'.esc_html( __( 'File Uploaded and saved','church-admin') ).'</p>';
```

### ⚫ SQLI — `includes/directory.php:2601` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -2601 +2601 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $prev_member_types_res )   /* never interpolate raw */
 			$prev_member_types_res=$wpdb->get_results('SELECT ID,meta_date FROM '.$wpdb->prefix.'church_admin_people_meta WHERE meta_type="member_date" AND people_id="'.(int)$data->people_id.'"');
```

### ⚫ SQLI — `includes/directory.php:2665` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -2665 +2665 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $dataField )   /* never interpolate raw */
 				$dataField=$wpdb->get_var('SELECT `data` FROM '.$wpdb->prefix.'church_admin_custom_fields_meta' .' WHERE section="people" AND people_id="'.(int)$data->people_id.'" AND custom_id="'.(int)$id.'"');
```

### ⚫ SQLI — `includes/directory.php:2782` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -2782 +2782 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $prayer )   /* never interpolate raw */
 			$prayer=$wpdb->get_var('SELECT meta_id FROM '.$wpdb->prefix.'church_admin_people_meta WHERE people_id="'.(int)$data->people_id.'" AND meta_type="prayer-requests"');
```

### ⚫ SQLI — `includes/directory.php:2793` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -2793 +2793 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $bible )   /* never interpolate raw */
 			$bible=$wpdb->get_var('SELECT meta_id FROM '.$wpdb->prefix.'church_admin_people_meta WHERE people_id="'.(int)$data->people_id.'" AND meta_type="bible-readings"');
```

### ⚫ SQLI — `includes/directory.php:3161` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -3161 +3161 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $people_id )   /* never interpolate raw */
 			$people_id=$wpdb->get_var( $wpdb->prepare('SELECT people_id FROM '.$wpdb->prefix.'church_admin_people WHERE household_id=%d AND first_name=%s AND last_name=%s AND people_type_id = %s', $household_id, $data['first_name'], $data['last_name'], $data['people_type_id']) );
```

### ⚫ SQLI — `includes/directory.php:3227` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -3227 +3227 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
         $wpdb->query('UPDATE '.$wpdb->prefix.'church_admin_household SET updated_by="'.(int)$user_id.'" WHERE household_id="'.(int)$data['household_id'].'"');
```

### ⚫ SQLI — `includes/directory.php:3276` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -3276 +3276 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $check )   /* never interpolate raw */
 				$check=$wpdb->get_var( $wpdb->prepare('SELECT id FROM '.$wpdb->prefix.'church_admin_smallgroup WHERE group_name=%s', sanitize_text_field( stripslashes($_POST['smallgroup'.$x] ) )) );
```

### ⚫ SQLI — `includes/directory.php:3280` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -3280 +3280 @@
+					// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 					$wpdb->query( $wpdb->prepare('INSERT INTO '.$wpdb->prefix.'church_admin_smallgroup (group_name) VALUES(%s)', sanitize_text_field(  stripslashes( $_POST['smallgroup'.$x] ) )) );
```

### ⚫ SQLI — `includes/directory.php:3340` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -3340 +3340 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 			$wpdb->query('UPDATE '.$wpdb->prefix.'church_admin_people SET user_id="'.(int)$_POST['ID'].'" WHERE people_id="'.(int)$people_id.'"');
```

### ⚫ SQLI — `includes/directory.php:3357` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -3357 +3357 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $data )   /* never interpolate raw */
 	$data=$wpdb->get_row('SELECT * FROM '.$wpdb->prefix.'church_admin_people WHERE people_id="'.(int)$people_id.'"');
```

### ⚫ XSS — `includes/directory.php:3700` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -3700 +3700 @@
+					// FIX: esc_html( $delete )   /* or esc_attr / wp_kses_post depending on context */
 					echo'<tr><td>'.$delete.'</td><td>'.esc_html($name).'</td><td>'.esc_html($mobile).'</td><td>'.esc_html($address).'</td><td>'.esc_html($othersOutput).'</td></tr>';
```

### ⚫ SQLI — `includes/directory.php:3760` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -3760 +3760 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 		$wpdb->query('UPDATE '.$wpdb->prefix.'church_admin_people SET head_of_household=1 WHERE people_id="'.(int)$_POST['change_head_of_household'].'" AND household_id="'.(int)$household_id.'"');
```

### ⚫ SQLI — `includes/directory.php:3761` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -3761 +3761 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $person )   /* never interpolate raw */
 		$person=$wpdb->get_row('SELECT * FROM '.$wpdb->prefix.'church_admin_people WHERE people_id="'.(int)$_POST['change_head_of_household'].'"');
```

### ⚫ SQLI — `includes/directory.php:4521` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -4521 +4521 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 			$wpdb->query( $wpdb->prepare('UPDATE '.$wpdb->prefix.'church_admin_household SET wedding_anniversary=%s WHERE household_id=%d', $new_value, $family->household_id) );
```

### ⚫ SQLI — `includes/directory.php:4533` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -4533 +4533 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $data )   /* never interpolate raw */
 	$data = $wpdb->get_results( $wpdb->prepare('SELECT a.*, b.wedding_anniversary FROM '.$wpdb->prefix.'church_admin_people a, '.$wpdb->prefix.'church_admin_household b WHERE a.head_of_household=1 AND a.marital_status=%s AND a.household_id=b.household_id ORDER BY a.last_name', __( 'Married' , 'church-admin' ) ) );
```

### ⚫ SQLI — `includes/directory.php:4574` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -4574 +4574 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 			$wpdb->query( $wpdb->prepare('UPDATE '.$wpdb->prefix.'church_admin_people SET date_of_birth=%s WHERE people_id=%d', $new_value, $person->people_id) );
```

### ⚫ XSS — `includes/directory.php:4630` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -4630 +4630 @@
+			// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<option value="'.(int)$id.'">'.esc_html($data['name']).' ('.esc_html($which).')</option>';
```

### ⚫ SQLI — `includes/directory.php:4668` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -4668 +4668 @@
+					// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 					$wpdb->query( $wpdb->prepare('INSERT INTO '.$wpdb->prefix.'church_admin_custom_fields_meta (section, people_id, data, custom_id) VALUES ("people",%d,%s,%d)', $row->people_id, $data, $custom_id) );
```

### ⚫ SQLI — `includes/directory.php:4678` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -4678 +4678 @@
+					// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 					$wpdb->query( $wpdb->prepare('INSERT INTO '.$wpdb->prefix.'church_admin_custom_fields_meta (section, household_id, data, custom_id) VALUES ("household",%d,%s,%d)', $row->household_id, $data, $custom_id) );
```

### ⚫ SQLI — `includes/directory.php:4855` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/directory.php
+++ b/includes/directory.php
@@ -4855 +4855 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 		$wpdb->query( $wpdb->prepare('INSERT INTO '.$wpdb->prefix.'church_admin_people (first_name,last_name, email,people_type_id, household_id,email_send, active,first_registered, last_updated, updated_by,gdpr_reason,head_of_household,member_type_id,sex)VALUES(%s,%s,%s,1,%d,1,1,%s,%s,%d,%s,1,1,1)', $first_name, $last_name, $email, $household_id, wp_date('Y-m-d'), wp_date('Y-m-d'), $current_user->ID, __('Admin added','church-admin')) );
```

### ⚫ SQLI — `includes/email.php:278` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/email.php
+++ b/includes/email.php
@@ -278 +278 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $email_id )   /* never interpolate raw */
 		$email_id=$wpdb->get_var( $wpdb->prepare('SELECT email_id FROM '.$wpdb->prefix.'church_admin_email_build WHERE subject=%s AND message=%s AND from_email=%s AND from_name=%s', sanitize_text_field( stripslashes($_POST['subject'] ) ), $message, sanitize_text_field( stripslashes($_POST['from_email'] ) ), sanitize_text_field( stripslashes($_POST['from_name'] ) )) );
```

### ⚫ SQLI — `includes/email.php:281` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/email.php
+++ b/includes/email.php
@@ -281 +281 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 			$wpdb->query( $wpdb->prepare('UPDATE '.$wpdb->prefix.'church_admin_email_build SET subject=%s,message=%s, from_email=%s ,from_name=%s, send_date = %s WHERE email_id=%s', sanitize_text_field(stripslashes( $_POST['subject'] ) ), $message, sanitize_text_field( stripslashes($_POST['from_email'] ) ), sanitize_text_field(stripslashes( $_POST['from_name'] ) ), wp_date('Y-m-d H:i:s'), $email_id) );
```

### ⚫ SQLI — `includes/email.php:343` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/email.php
+++ b/includes/email.php
@@ -343 +343 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 			$wpdb->query( $wpdb->prepare('UPDATE '.$wpdb->prefix.'church_admin_email_build SET recipients=%s WHERE email_id=%s', maybe_serialize( $recipients), $email_id) );
```

### ⚫ XSS — `includes/email.php:406` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/email.php
+++ b/includes/email.php
@@ -406 +406 @@
+		// FIX: esc_html( $from_name )   /* or esc_attr / wp_kses_post depending on context */
 		if(!empty( $from_name) ) echo ' value="'.esc_html( $from_name).'"';
```

### ⚫ XSS — `includes/email.php:410` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/email.php
+++ b/includes/email.php
@@ -410 +410 @@
+		// FIX: esc_html( $from_email )   /* or esc_attr / wp_kses_post depending on context */
 		if(!empty( $from_email) ) echo ' value="'.esc_html( $from_email).'"';
```

### ⚫ SQLI — `includes/functions.php:334` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -334 +334 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $people_id )   /* never interpolate raw */
 		$people_id=$wpdb->get_var('SELECT people_id FROM '.$wpdb->prefix.'church_admin_people WHERE user_id="'.(int)$ID.'"');
```

### ⚫ SQLI — `includes/functions.php:468` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -468 +468 @@
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
     $row=$wpdb->get_row('SELECT first_name,middle_name,nickname,prefix,last_name FROM '.$wpdb->prefix.'church_admin_people WHERE people_id="'.(int)$id.'"');
```

### ⚫ SQLI — `includes/functions.php:495` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -495 +495 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
         $row=$wpdb->get_row( $wpdb->prepare('SELECT first_name,middle_name,nickname,prefix,last_name FROM '.$wpdb->prefix.'church_admin_people WHERE user_id=%s', $id) );
```

### ⚫ SQLI — `includes/functions.php:591` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -591 +591 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
                 $row=$wpdb->get_row('SELECT first_name,middle_name,nickname,prefix,last_name FROM '.$wpdb->prefix.'church_admin_people WHERE people_id="'.(int)$id.'"');
```

### ⚫ SQLI — `includes/functions.php:730` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -730 +730 @@
+					          // FIX: $wpdb->prepare( "... WHERE col = %s", $people_id )   /* never interpolate raw */
 					          $people_id=$wpdb->get_var( $wpdb->prepare('SELECT people_id FROM '.$wpdb->prefix.'church_admin_people WHERE CONCAT_WS(" ",first_name,last_name) REGEXP %s LIMIT 1', '^' . $wpdb->esc_like( $value)) );
```

### ⚫ XSS — `includes/functions.php:732` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -732 +732 @@
+                                // FIX: esc_html( $people_id )   /* or esc_attr / wp_kses_post depending on context */
                                 echo'Please <a href="'.esc_url(wp_nonce_url('admin.php?page=church_admin/index.php&amp;action=edit_people&amp;people_id='.$people_id,'edit_people') ).'">edit</a> entry to connect/create site user account.';
```

### ⚫ SQLI — `includes/functions.php:965` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -965 +965 @@
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $custom_old_values )   /* never interpolate raw */
     $custom_old_values=$wpdb->get_results('SELECT * FROM '.$wpdb->prefix.'church_admin_custom_fields_meta WHERE household_id="'.(int)$household_id.'"');
```

### ⚫ SQLI — `includes/functions.php:1042` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -1042 +1042 @@
+  	// FIX: $wpdb->prepare( "... WHERE col = %s", $meta_id )   /* never interpolate raw */
   	$meta_id=$wpdb->get_var( $wpdb->prepare('SELECT meta_id FROM '.$wpdb->prefix.'church_admin_people_meta WHERE people_id=%d AND meta_type=%s AND ID=%s AND meta_date=%s', $people_id, $meta_type, $ID, $meta_date) );
```

### ⚫ SQLI — `includes/functions.php:1065` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -1065 +1065 @@
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
     $results=$wpdb->get_results('SELECT * FROM '.$wpdb->prefix.'church_admin_people_meta WHERE people_id="'.(int)$people_id.'"');
```

### ⚫ SQLI — `includes/functions.php:1125` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -1125 +1125 @@
+  // FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
   $results=$wpdb->get_results( $wpdb->prepare('SELECT ID FROM '.$wpdb->prefix.'church_admin_people_meta WHERE people_id=%d AND meta_type=%s', $people_id, $meta_type) );
```

### ⚫ SQLI — `includes/functions.php:1165` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -1165 +1165 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 		$wpdb->query( $wpdb->prepare('DELETE FROM '.$wpdb->prefix.'church_admin_people_meta WHERE people_id=%d AND meta_type=%s AND ID=%s', $people_id, $meta_type, $ID) );
```

### ⚫ SQLI — `includes/functions.php:1167` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -1167 +1167 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 		$wpdb->query( $wpdb->prepare('DELETE FROM '.$wpdb->prefix.'church_admin_people_meta WHERE people_id=%d AND meta_type=%s', $people_id, $meta_type) );
```

### ⚫ SQLI — `includes/functions.php:1278` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -1278 +1278 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $sgID )   /* never interpolate raw */
 		$sgID=$wpdb->get_var('SELECT ID FROM '.$wpdb->prefix.'church_admin_people_meta WHERE people_id="'.(int)$id.'" AND meta_key="smallgroup"');
```

### ⚫ SQLI — `includes/functions.php:1296` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -1296 +1296 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $parentID )   /* never interpolate raw */
 		$parentID=$wpdb->get_var('SELECT parentID FROM '.$wpdb->prefix.'church_admin_ministries WHERE ID="'.(int)$id.'"');
```

### ⚫ SQLI — `includes/functions.php:1301` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -1301 +1301 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $check )   /* never interpolate raw */
 			$check=$wpdb->get_var('SELECT meta_id FROM '.$wpdb->prefix.'church_admin_people_meta WHERE ID="'.(int)$id.'" AND people_id="'.(int) $user_people_id.'" AND meta_type="ministry"');
```

### ⚫ SQLI — `includes/functions.php:1361` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -1361 +1361 @@
+ 	// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
  	$results=$wpdb->get_results('SELECT a.*, b.people_id AS people_id FROM '.$wpdb->prefix.'church_admin_people a, '.$wpdb->prefix.'church_admin_people_meta b WHERE a.people_id=b.people_id AND b.meta_type="ministry" AND b.ID="'.(int)$ministry_id.'" ');
```

### ⚫ SQLI — `includes/functions.php:1488` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -1488 +1488 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $check )   /* never interpolate raw */
 	$check=$wpdb->get_var('SELECT active FROM '.$wpdb->prefix.'church_admin_people WHERE people_id="'.(int)$people_id.'"');
```

### ⚫ XSS — `includes/functions.php:1603` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -1603 +1603 @@
+        // FIX: esc_html( $date )   /* or esc_attr / wp_kses_post depending on context */
         echo esc_html(church_admin_display_day( $date ));
```

### ⚫ SQLI — `includes/functions.php:1632` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -1632 +1632 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
         $wpdb->query('UPDATE '.$wpdb->prefix.'church_admin_people SET user_id=NULL WHERE people_id="'.(int)$people_id.'"');
```

### ⚫ XSS — `includes/functions.php:1725` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -1725 +1725 @@
+	// FIX: esc_html( $_POST['data'] )   /* or esc_attr / wp_kses_post depending on context */
 	echo wp_kses_post(church_admin_filter_email( church_admin_sanitize($_POST['data'] )) );
```

### ⚫ SQLI — `includes/functions.php:1742` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -1742 +1742 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $status )   /* never interpolate raw */
 	$status=$wpdb->get_var('SELECT active FROM '.$wpdb->prefix.'church_admin_people WHERE people_id="'.(int)$people_id.'"');
```

### ⚫ SQLI — `includes/functions.php:1984` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -1984 +1984 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $check )   /* never interpolate raw */
 		$check=$wpdb->get_results('SELECT people_id FROM '.$wpdb->prefix.'church_admin_people WHERE head_of_household=1 AND household_id="'.(int)$household_id.'"');
```

### ⚫ SQLI — `includes/functions.php:1993` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -1993 +1993 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 			$wpdb->query('UPDATE '.$wpdb->prefix.'church_admin_people SET head_of_household=0 WHERE household_id="'.(int)$household_id.'"');
```

### ⚫ SQLI — `includes/functions.php:1999` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -1999 +1999 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $people_order )   /* never interpolate raw */
 			$people_order=$wpdb->get_results('SELECT people_id FROM '.$wpdb->prefix.'church_admin_people WHERE people_order=1 AND household_id="'.(int)$household_id.'" ORDER BY people_id ASC');
```

### ⚫ SQLI — `includes/functions.php:2007` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -2007 +2007 @@
+					// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 					$wpdb->query('UPDATE '.$wpdb->prefix.'church_admin_people SET people_order=0 WHERE household_id="'.(int)$household_id.'"');
```

### ⚫ SQLI — `includes/functions.php:2018` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -2018 +2018 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 				$wpdb->query('UPDATE '.$wpdb->prefix.'church_admin_people SET head_of_household=1 WHERE household_id="'.(int)$household_id.'" AND people_order=1');
```

### ⚫ SQLI — `includes/functions.php:2025` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -2025 +2025 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $people )   /* never interpolate raw */
 				$people=$wpdb->get_results('SELECT people_id FROM '.$wpdb->prefix.'church_admin_people WHERE  household_id="'.(int)$household_id.'" ORDER BY people_id ASC');
```

### ⚫ SQLI — `includes/functions.php:2047` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -2047 +2047 @@
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $people_id )   /* never interpolate raw */
     $people_id=$wpdb->get_var('SELECT people_id FROM '.$wpdb->prefix.'church_admin_people WHERE head_of_household=1 AND household_id="'.(int)$household_id.'"');
```

### ⚫ SQLI — `includes/functions.php:2708` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -2708 +2708 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $people )   /* never interpolate raw */
 	$people=$wpdb->get_results('SELECT * FROM '.$wpdb->prefix.'church_admin_people WHERE household_id="'.(int)$household_id.'" ORDER BY people_order ASC');
```

### ⚫ SQLI — `includes/functions.php:2736` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -2736 +2736 @@
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $person )   /* never interpolate raw */
     $person=$wpdb->get_row('SELECT * FROM '.$wpdb->prefix.'church_admin_people WHERE people_id="'.(int)$people_id.'"');
```

### ⚫ SQLI — `includes/functions.php:2828` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -2828 +2828 @@
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $adults )   /* never interpolate raw */
     $adults=$wpdb->get_results('SELECT * FROM '.$wpdb->prefix.'church_admin_people WHERE people_type_id=1 AND household_id="'.(int)$household_id.'" ORDER BY head_of_household DESC LIMIT 2');
```

### ⚫ SQLI — `includes/functions.php:3062` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -3062 +3062 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
         $wpdb->query( $wpdb->prepare('INSERT INTO '.$wpdb->prefix.'church_admin_people (first_name,last_name,email,household_id,show_me,user_id,head_of_household,sex,people_type_id,gdpr_reason,first_registered)VALUES(%s,%s,%s,%d,"0",%d,1,1,1,%s,,%s)', $first_name, $last_name, $email, $household_id, $user->ID, __('Created from current user account','church-admin'), wp_date('Y-m-d')) );
```

### ⚫ SQLI — `includes/functions.php:3232` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -3232 +3232 @@
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $people_id )   /* never interpolate raw */
     $people_id=$wpdb->get_var( $wpdb->prepare('SELECT people_id FROM '.$wpdb->prefix.'church_admin_people WHERE email=%s LIMIT 1', $email) );
```

### ⚫ XSS — `includes/functions.php:3259` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -3259 +3259 @@
+            // FIX: esc_html( $_POST['app_page'] )   /* or esc_attr / wp_kses_post depending on context */
             echo'<option value="'.esc_attr( church_admin_sanitize($_POST['app_page'])) .'">'.esc_html(church_admin_sanitize($_POST['app_page'])).'</option>';
```

### ⚫ XSS — `includes/functions.php:3267` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -3267 +3267 @@
+            // FIX: esc_html( $_POST['year'] )   /* or esc_attr / wp_kses_post depending on context */
             echo'<option value="'.intval( $_POST['year'] ).'">'.intval( $_POST['year'] ).'</option>';
```

### ⚫ SQLI — `includes/functions.php:3361` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -3361 +3361 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $household_id )   /* never interpolate raw */
 	if(!empty( $household_id ) && !empty($user_id) )$check=$wpdb->get_var('SELECT user_id FROM '.$wpdb->prefix.'church_admin_people WHERE user_id="'.(int) $user_id.'" AND household_id="'.(int)$household_id.'"');
```

### ⚫ XSS — `includes/functions.php:3530` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -3530 +3530 @@
+                        // FIX: esc_html( $p1 )   /* or esc_attr / wp_kses_post depending on context */
                         echo wp_kses_post(church_admin_merge_people( (int)$p1,(int)$p2 ) );
```

### ⚫ SQLI — `includes/functions.php:3886` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -3886 +3886 @@
+                    // FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
                     $row=$wpdb->get_row('SELECT * FROM '.$wpdb->prefix.'church_admin_people WHERE people_id="'.(int)$people_id.'"');
```

### ⚫ SQLI — `includes/functions.php:5176` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -5176 +5176 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
                 $wpdb->query('UPDATE '.$wpdb->prefix.'church_admin_people SET household_id="'.(int)$household_id.'" WHERE people_id="'.(int)$person->people_id.'"');
```

### ⚫ SQLI — `includes/functions.php:5198` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -5198 +5198 @@
+                        // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
                         $wpdb->query('UPDATE '.$wpdb->prefix.'church_admin_people SET member_type_id="'.(int)$new_mt_id.'" WHERE member_type_id="'.(int)$old_mt_id.'"');
```

### ⚫ SQLI — `includes/functions.php:5243` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -5243 +5243 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $people_id )   /* never interpolate raw */
                 $people_id=$wpdb->get_var('SELECT people_id FROM '.$wpdb->prefix.'church_admin_people WHERE head_of_household=1 AND household_id="'.(int)$household->household_id.'"');
```

### ⚫ SQLI — `includes/functions.php:5259` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -5259 +5259 @@
+                    // FIX: $wpdb->prepare( "... WHERE col = %s", $peopleInHousehold )   /* never interpolate raw */
                     $peopleInHousehold=$wpdb->get_results('SELECT * FROM '.$wpdb->prefix.'church_admin_people WHERE household_id="'.(int)$household_id.'" ORDER BY people_order ASC, people_type_id ASC, sex DESC');
```

### ⚫ SQLI — `includes/functions.php:5268` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -5268 +5268 @@
+                            // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
                             $wpdb->query('UPDATE '.$wpdb->prefix.'church_admin_people SET head_of_household=1 WHERE household_id="'.(int)$household_id.'" ');
```

### ⚫ SQLI — `includes/functions.php:5536` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -5536 +5536 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $people_id )   /* never interpolate raw */
             $people_id=$wpdb->get_var('SELECT people_id FROM '.$wpdb->prefix.'church_admin_people WHERE head_of_household=1 AND household_id="'.(int)$household->household_id.'"');
```

### ⚫ SQLI — `includes/functions.php:5552` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -5552 +5552 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $peopleInHousehold )   /* never interpolate raw */
                 $peopleInHousehold=$wpdb->get_results('SELECT * FROM '.$wpdb->prefix.'church_admin_people WHERE household_id="'.(int)$household_id.'" ORDER BY people_order ASC, people_type_id ASC, sex DESC');
```

### ⚫ SQLI — `includes/functions.php:5561` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -5561 +5561 @@
+                        // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
                         $wpdb->query('UPDATE '.$wpdb->prefix.'church_admin_people SET head_of_household=1 WHERE household_id="'.(int)$household_id.'" ');
```

### ⚫ SQLI — `includes/functions.php:5837` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -5837 +5837 @@
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $data )   /* never interpolate raw */
     $data=$wpdb->get_row('SELECT * FROM '.$wpdb->prefix.'church_admin_people WHERE people_id="'.(int)$people_id.'" AND user_id="'.(int)$user_id.'"');
```

### ⚫ SQLI — `includes/functions.php:5983` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -5983 +5983 @@
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
     $wpdb->query('DELETE FROM '.$wpdb->prefix.'church_admin_household WHERE household_id="'.(int)$household_id.'"');
```

### ⚫ SQLI — `includes/functions.php:5987` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -5987 +5987 @@
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $people )   /* never interpolate raw */
     $people=$wpdb->get_results('SELECT * FROM '.$wpdb->prefix.'church_admin_people WHERE household_id="'.(int)$household_id.'"');
```

### ⚫ SQLI — `includes/functions.php:6046` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -6046 +6046 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $username )   /* never interpolate raw */
         $username = $wpdb->get_var('SELECT CONCAT(first_name,last_name) FROM '.$wpdb->prefix.'church_admin_people WHERE people_id="'.(int)$people_id.'" AND household_id="'.(int)$household_id.'"');
```

### ⚫ SQLI — `includes/functions.php:6060` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -6060 +6060 @@
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $person )   /* never interpolate raw */
     $person=$wpdb->get_row('SELECT * FROM '.$wpdb->prefix.'church_admin_people WHERE people_id="'.(int)$people_id.'"');
```

### ⚫ SQLI — `includes/functions.php:6088` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -6088 +6088 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
         $wpdb->query('UPDATE '.$wpdb->prefix.'church_admin_people SET user_id="'.(int)$user_id.'" WHERE people_id="'.(int)$people_id.'"');
```

### ⚫ SQLI — `includes/functions.php:6126` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -6126 +6126 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
         $wpdb->query('UPDATE '.$wpdb->prefix.'church_admin_people SET user_id="'.(int)$new_user_id.'" WHERE people_id="'.(int)$people_id.'"');
```

### ⚫ SQLI — `includes/functions.php:6191` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -6191 +6191 @@
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $data )   /* never interpolate raw */
     $data=$wpdb->get_row('SELECT * FROM '.$wpdb->prefix.'church_admin_people WHERE people_id="'.(int)$people_id.'" ');
```

### ⚫ XSS — `includes/functions.php:6194` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -6194 +6194 @@
+        // FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
         echo '<h2>'.esc_html(sprintf(__('No person with ID %1$s exists on the system','church-admin' ) ,(int)$people_id)).'</h2>';
```

### ⚫ XSS — `includes/functions.php:6206` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -6206 +6206 @@
+        // FIX: esc_html( $people_id )   /* or esc_attr / wp_kses_post depending on context */
         echo'<tr><td colspan=2><input type="hidden" name="delete_confirm" value="'.(int)$people_id.'" /><input class="button-primary" type="submit" value="'.esc_html( __('Confim deletion','church-admin' ) ).'" /></td></tr></table>';
```

### ⚫ SQLI — `includes/functions.php:6232` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -6232 +6232 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $next_person )   /* never interpolate raw */
         $next_person=$wpdb->get_row('SELECT * FROM '.$wpdb->prefix.'church_admin_people WHERE household_id="'.(int)$household_id.'" AND people_type_id=1 AND people_id!="'.(int)$people_id.'" LIMIT 1');
```

### ⚫ SQLI — `includes/functions.php:6237` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -6237 +6237 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $next_person )   /* never interpolate raw */
             $next_person=$wpdb->get_row('SELECT * from '.$wpdb->prefix.'church_admin_people WHERE household_id="'.(int)$household_id.'"  AND people_id!="'.(int)$people_id.'" AND people_type_id=1 LIMIT 1');
```

### ⚫ SQLI — `includes/functions.php:6253` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -6253 +6253 @@
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
     $wpdb->query('DELETE FROM '.$wpdb->prefix.'church_admin_people WHERE people_id="'.(int)$people_id.'" ');
```

### ⚫ SQLI — `includes/functions.php:6255` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -6255 +6255 @@
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
     $wpdb->query('DELETE FROM '.$wpdb->prefix.'church_admin_custom_fields_meta WHERE people_id="'.(int)$people_id.'" ');
```

### ⚫ SQLI — `includes/functions.php:6258` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -6258 +6258 @@
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $count )   /* never interpolate raw */
     $count=$wpdb->get_var('SELECT COUNT(people_id) FROM '.$wpdb->prefix.'church_admin_people WHERE household_id ="'.(int)$household_id.'" ');
```

### ⚫ SQLI — `includes/functions.php:6261` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -6261 +6261 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
         $wpdb->query('DELETE FROM '.$wpdb->prefix.'church_admin_people WHERE household_id="'.(int)$household_id.'" ');
```

### ⚫ SQLI — `includes/functions.php:6264` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -6264 +6264 @@
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
     $wpdb->query('DELETE FROM '.$wpdb->prefix.'church_admin_people_meta WHERE people_id="'.(int)$people_id.'"');
```

### ⚫ SQLI — `includes/functions.php:6622` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -6622 +6622 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
             $wpdb->query( $wpdb->prepare('DELETE FROM '.$wpdb->prefix.'church_admin_custom_fields_meta WHERE section=%s AND people_id=%d AND custom_id=%d', $section, $people_id, $custom_id) );
```

### ⚫ SQLI — `includes/functions.php:6689` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -6689 +6689 @@
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $check )   /* never interpolate raw */
     $check = $wpdb->get_var('SELECT COUNT(a.people_id) FROM '.$wpdb->prefix.'church_admin_people a, '.$wpdb->prefix.'church_admin_people_meta b WHERE a.user_id="'.(int)$user->ID.'" AND a.people_id=b.people_id AND b.meta_type="ministry" AND b.ID="'.(int)$ministry_id.'"');
```

### ⚫ SQLI — `includes/functions.php:6706` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -6706 +6706 @@
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $household_id )   /* never interpolate raw */
     $household_id = $wpdb->get_var('SELECT household_id FROM '.$wpdb->prefix.'church_admin_people WHERE people_id="'.(int)$people_id.'"');
```

### ⚫ SQLI — `includes/functions.php:6712` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -6712 +6712 @@
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $head_of_household_people_type_id )   /* never interpolate raw */
     $head_of_household_people_type_id = $wpdb->get_var('SELECT people_type_id FROM '.$wpdb->prefix.'church_admin_people WHERE head_of_household=1 AND household_id="'.(int)$household_id.'"');
```

### ⚫ SQLI — `includes/functions.php:6718` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -6718 +6718 @@
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
     $results = $wpdb->get_results('SELECT * FROM '.$wpdb->prefix.'church_admin_people WHERE household_id="'.(int)$household_id.'" AND people_type_id="'.(int)$head_of_household_people_type_id.'"');
```

### ⚫ SQLI — `includes/functions.php:6764` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -6764 +6764 @@
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $people_id )   /* never interpolate raw */
     $people_id=$wpdb->get_var( $wpdb->prepare('SELECT people_id FROM '.$wpdb->prefix.'church_admin_people WHERE email=%s LIMIT 1', $to) );
```

### ⚫ SQLI — `includes/functions.php:6817` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -6817 +6817 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
             $wpdb->query( $wpdb->prepare('INSERT INTO '.$wpdb->prefix.'church_admin_email_build (recipients,subject,message,send_date,from_name,from_email)VALUES(%s,%s,%s,%s,%s,%s)', serialize(array($to)), $subject, $message, wp_date('Y-m-d H:i:s'), $from_name, $from_email) );
```

### ⚫ SQLI — `includes/functions.php:6866` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -6866 +6866 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
             $wpdb->query( $wpdb->prepare('INSERT INTO '.$wpdb->prefix.'church_admin_email_build (recipients,subject,message,send_date,from_name,from_email)VALUES(%s,%s,%s,%s,%s,%s)', $recipients, $subject, $message, wp_date('Y-m-d H:i:s'), $from_name, $from_email) );//add message not prepared $send_message!
```

### ⚫ SQLI — `includes/functions.php:7002` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -7002 +7002 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
                 $wpdb->query( $wpdb->prepare('INSERT INTO '.$wpdb->prefix.'church_admin_email_build (recipients,subject,message,send_date,from_name,from_email)VALUES(%s,%s,%s,%s,%s,%s)', serialize(array($email_recipients)), $subject, $message, wp_date('Y-m-d H:i:s'), $from_name, $from_email) );
```

### ⚫ XSS — `includes/functions.php:7043` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -7043 +7043 @@
+    // FIX: esc_html( $bulk_email_id )   /* or esc_attr / wp_kses_post depending on context */
     echo'<p><a class="button-primary" href="'.wp_nonce_url('admin.php?page=church_admin/index.php&action=mailersend-status&bulk_email_id='.esc_attr($bulk_email_id),'mailersend-status').'">'.__('Recheck','church-admin').'</a></p>';
```

### ⚫ SQLI — `includes/member_type.php:17` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/member_type.php
+++ b/includes/member_type.php
@@ -17 +17 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
         $wpdb->query( $wpdb->prepare('UPDATE '.$wpdb->prefix.'church_admin_people SET member_type_id=%d WHERE member_type_id=%d OR member_type_id IS NULL', (int)$_POST['reassign'], (int)$_POST['current']) );
```

### ⚫ SQLI — `includes/member_type.php:19` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/member_type.php
+++ b/includes/member_type.php
@@ -19 +19 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
         $wpdb->query( $wpdb->prepare('UPDATE '.$wpdb->prefix.'church_admin_household SET member_type_id=%d WHERE member_type_id=%d OR member_type_id IS NULL', (int)$_POST['reassign'], (int)$_POST['current']) );
```

### ⚫ SQLI — `includes/member_type.php:87` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/member_type.php
+++ b/includes/member_type.php
@@ -87 +87 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
             $wpdb->query( $wpdb->prepare('UPDATE '.$wpdb->prefix.'church_admin_member_types SET member_type=%s WHERE member_type_id=%d', sanitize_text_field( stripslashes($_POST['member_type']) ), $member_type_id) );
```

### ⚫ SQLI — `includes/member_type.php:92` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/member_type.php
+++ b/includes/member_type.php
@@ -92 +92 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
             $wpdb->query( $wpdb->prepare('INSERT INTO '.$wpdb->prefix.'church_admin_member_types(member_type_order,member_type)VALUES(%d,%s)', $nextorder, sanitize_text_field( stripslashes($_POST['member_type'] ) )) );
```

### ⚫ SQLI — `includes/people_activity.php:109` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/people_activity.php
+++ b/includes/people_activity.php
@@ -109 +109 @@
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $funnel_details )   /* never interpolate raw */
     $funnel_details=$wpdb->get_row( $wpdb->prepare('SELECT * FROM '.$wpdb->prefix.'church_admin_funnels WHERE funnel_id=%s', $funnel_id) );
```

### ⚫ XSS — `includes/permissions.php:31` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/permissions.php
+++ b/includes/permissions.php
@@ -31 +31 @@
+			// FIX: esc_html( $_POST['delete_all'] )   /* or esc_attr / wp_kses_post depending on context */
 			if(!empty( $_POST['delete_all'] ) )  {delete_option('church_admin_user_permissions');echo'<div class="notice notice-success inline"><p>'.esc_html( __('No individual user permissions are stored','church-admin' ) ).'</p></div>';}
```

### ⚫ XSS — `includes/resubscribe.php:22` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/resubscribe.php
+++ b/includes/resubscribe.php
@@ -22 +22 @@
+   	// FIX: esc_html( $_GET['ca_sub'] )   /* or esc_attr / wp_kses_post depending on context */
    	echo'<a href="'.site_url().'?ca_unsub='.esc_html( $_GET['ca_sub'] ).'">'.esc_html( __('Oops, please unsubscribe me','church-admin' ) ).'</a></p>';
```

### ⚫ SQLI — `includes/sermon-podcast.php:94` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/sermon-podcast.php
+++ b/includes/sermon-podcast.php
@@ -94 +94 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $current_data )   /* never interpolate raw */
         $current_data=$wpdb->get_row('SELECT * FROM '.$wpdb->prefix.'church_admin_sermon_series WHERE series_id="'.(int)$id.'"');
```

### ⚫ SQLI — `includes/sermon-podcast.php:111` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/sermon-podcast.php
+++ b/includes/sermon-podcast.php
@@ -111 +111 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
             $wpdb->query( $wpdb->prepare('UPDATE '.$wpdb->prefix.'church_admin_sermon_series SET series_name=%s,series_description=%s ,series_image=%d,series_slug=%s WHERE series_id=%d', $series_name, $series_description, (int)$_POST['attachment_id'], sanitize_title( $series_name), $id) );
```

### ⚫ SQLI — `includes/sermon-podcast.php:115` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/sermon-podcast.php
+++ b/includes/sermon-podcast.php
@@ -115 +115 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
             $wpdb->query( $wpdb->prepare('INSERT INTO '.$wpdb->prefix.'church_admin_sermon_series (series_name,series_description,series_image,series_slug)VALUES(%s,%s,%d,%s)', $series_name, $series_description, (int)$_POST['attachment_id'], sanitize_title( $series_name)) );
```

### ⚫ XSS — `includes/sermon-podcast.php:124` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/sermon-podcast.php
+++ b/includes/sermon-podcast.php
@@ -124 +124 @@
+        // FIX: esc_html( $current_data )   /* or esc_attr / wp_kses_post depending on context */
         if(!empty( $current_data->series_name) ) echo 'value="'.esc_html( $current_data->series_name).'"';
```

### ⚫ XSS — `includes/sermon-podcast.php:151` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/sermon-podcast.php
+++ b/includes/sermon-podcast.php
@@ -151 +151 @@
+    // FIX: esc_html( $current_data )   /* or esc_attr / wp_kses_post depending on context */
     if(!empty( $current_data->series_image) ) echo ' value="'.(int)$current_data->series_image.'" ';
```

### ⚫ XSS — `includes/sermon-podcast.php:156` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/sermon-podcast.php
+++ b/includes/sermon-podcast.php
@@ -156 +156 @@
+		// FIX: esc_html( $current_data )   /* or esc_attr / wp_kses_post depending on context */
 		if(!empty( $current_data->series_description ) )echo esc_textarea( $current_data->series_description );
```

### ⚫ XSS — `includes/sermon-podcast.php:270` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/sermon-podcast.php
+++ b/includes/sermon-podcast.php
@@ -270 +270 @@
+            // FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
             echo'<h2>'.sprintf(__('Your search for "%1$s" yielded %2$s results','church-admin' ) ,esc_html(sanitize_text_field(stripslashes( $_POST['sermon-search'] )) ),$searchCount).'</h2>';
```

### ⚫ XSS — `includes/sermon-podcast.php:674` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/sermon-podcast.php
+++ b/includes/sermon-podcast.php
@@ -674 +674 @@
+    // FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
     echo'<h2>'.esc_html(sprintf(__('Add File - %1$s','church-admin' ) ,$file_name)).'</h2>';
```

### ⚫ XSS — `includes/sermon-podcast.php:806` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/sermon-podcast.php
+++ b/includes/sermon-podcast.php
@@ -806 +806 @@
+        // FIX: esc_html( $current_data )   /* or esc_attr / wp_kses_post depending on context */
         if(!empty( $current_data->file_title) ) echo 'value="'.esc_html( $current_data->file_title).'"';
```

### ⚫ XSS — `includes/sermon-podcast.php:809` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/sermon-podcast.php
+++ b/includes/sermon-podcast.php
@@ -809 +809 @@
+        // FIX: esc_html( $current_data )   /* or esc_attr / wp_kses_post depending on context */
         if(!empty( $current_data->file_subtitle) ) echo 'value="'.esc_html( $current_data->file_subtitle ).'"';
```

### ⚫ XSS — `includes/sermon-podcast.php:813` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/sermon-podcast.php
+++ b/includes/sermon-podcast.php
@@ -813 +813 @@
+        // FIX: esc_html( $current_data )   /* or esc_attr / wp_kses_post depending on context */
         if(!empty( $current_data->file_description) )echo esc_textarea( $current_data->file_description );
```

### ⚫ XSS — `includes/sermon-podcast.php:816` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/sermon-podcast.php
+++ b/includes/sermon-podcast.php
@@ -816 +816 @@
+        // FIX: esc_html( $current_data )   /* or esc_attr / wp_kses_post depending on context */
         if(!empty( $current_data->bible_text) ) echo 'value="'.esc_html( $current_data->bible_text ).'" ';
```

### ⚫ XSS — `includes/sermon-podcast.php:897` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/sermon-podcast.php
+++ b/includes/sermon-podcast.php
@@ -897 +897 @@
+		// FIX: esc_html( $current_data )   /* or esc_attr / wp_kses_post depending on context */
 		if(!empty( $current_data->video_url) )echo' value="'.esc_url( $current_data->video_url).'" ';
```

### ⚫ PATH_TRAVERSAL — `includes/sermon-podcast.php:917` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/sermon-podcast.php
+++ b/includes/sermon-podcast.php
@@ -917 +917 @@
+        // FIX: sanitize_file_name( basename( $path ) ) + base-dir containment check
         unlink( $path.basename( $file_name) );
```

### ⚫ FILE_DELETE — `includes/sermon-podcast.php:917` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/sermon-podcast.php
+++ b/includes/sermon-podcast.php
@@ -917 +917 @@
+        // FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
         unlink( $path.basename( $file_name) );
```

### ⚫ XSS — `includes/sermon-podcast.php:918` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/sermon-podcast.php
+++ b/includes/sermon-podcast.php
@@ -918 +918 @@
+        // FIX: esc_html( $file_name )   /* or esc_attr / wp_kses_post depending on context */
         echo'<div class="notice notice-success inline"><p>'.esc_html(basename( $file_name) ).' '.esc_html( __('deleted','church-admin' ) ).'</p></div>';
```

### ⚫ XSS — `includes/sermon-podcast.php:1221` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/sermon-podcast.php
+++ b/includes/sermon-podcast.php
@@ -1221 +1221 @@
+                        // FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
                         echo'<p>'.esc_html(sprintf(__('File saved to %1$s','church-admin'),$url.$file_name)).'</p>';
```

### ⚫ SQLI — `includes/sermon-podcast.php:1342` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/sermon-podcast.php
+++ b/includes/sermon-podcast.php
@@ -1342 +1342 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $file_id )   /* never interpolate raw */
             if ( empty( $file_id) )$file_id=$wpdb->get_var( $wpdb->prepare('SELECT file_id FROM '.$wpdb->prefix.'church_admin_sermon_files WHERE external_file=%s AND length=%s AND private=%s AND file_name=%s AND file_title=%s AND file_description=%s AND service_id=%s AND series_id=%s AND speaker=%s', $form['audio_url'], $length, $private, $file_name, $sqlsafe['file_title'], $sqlsafe['file_description'], $sqlsafe['service_id'], $sqlsafe['series_id'], $speaker) );
```

### ⚫ XSS — `includes/sermon-podcast.php:1384` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/sermon-podcast.php
+++ b/includes/sermon-podcast.php
@@ -1384 +1384 @@
+            // FIX: esc_html( $file_name )   /* or esc_attr / wp_kses_post depending on context */
             echo'<div class="notice notice-success inline"><p>'.esc_html( __('File','church-admin' ) ).' '.esc_html( $file_name).' '.esc_html( __('Saved','church-admin' ) ).'</p>'.$message.'</div>';
```

### ⚫ XSS — `includes/sermon-podcast.php:1418` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/sermon-podcast.php
+++ b/includes/sermon-podcast.php
@@ -1418 +1418 @@
+    // FIX: esc_html( $current_data )   /* or esc_attr / wp_kses_post depending on context */
     if(!empty( $current_data->file_title) ) echo 'value="'.esc_html( $current_data->file_title).'"';
```

### ⚫ XSS — `includes/sermon-podcast.php:1422` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/sermon-podcast.php
+++ b/includes/sermon-podcast.php
@@ -1422 +1422 @@
+    // FIX: esc_html( $current_data )   /* or esc_attr / wp_kses_post depending on context */
     if(!empty( $current_data->file_subtitle) ) echo 'value="'.esc_html( $current_data->file_subtitle).'"';
```

### ⚫ XSS — `includes/sermon-podcast.php:1427` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/sermon-podcast.php
+++ b/includes/sermon-podcast.php
@@ -1427 +1427 @@
+    // FIX: esc_html( $current_data )   /* or esc_attr / wp_kses_post depending on context */
     if(!empty( $current_data->file_description) ) echo esc_textarea( $current_data->file_description );
```

### ⚫ XSS — `includes/sermon-podcast.php:1431` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/sermon-podcast.php
+++ b/includes/sermon-podcast.php
@@ -1431 +1431 @@
+    // FIX: esc_html( $current_data )   /* or esc_attr / wp_kses_post depending on context */
     if(!empty( $current_data->bible_texts) ) echo 'value="'.esc_html( $current_data->bible_texts).'" ';
```

### ⚫ XSS — `includes/sermon-podcast.php:1493` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/sermon-podcast.php
+++ b/includes/sermon-podcast.php
@@ -1493 +1493 @@
+        // FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
         echo esc_html( sprintf( __( 'Keep file (%1$s) or change.', 'church-admin' ),$current_data->file_name) ).'<br/>';
```

### ⚫ XSS — `includes/sermon-podcast.php:1495` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/sermon-podcast.php
+++ b/includes/sermon-podcast.php
@@ -1495 +1495 @@
+        // FIX: esc_html( $current_data )   /* or esc_attr / wp_kses_post depending on context */
         echo'<input type="hidden" name="file_name" value="'. esc_attr( $current_data->file_name ) .'" />';
```

### ⚫ XSS — `includes/sermon-podcast.php:1519` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/sermon-podcast.php
+++ b/includes/sermon-podcast.php
@@ -1519 +1519 @@
+    // FIX: esc_html( $current_data )   /* or esc_attr / wp_kses_post depending on context */
     if(!empty( $current_data->external_file) )echo' value="'.esc_url( $current_data->external_file).'" ';
```

### ⚫ XSS — `includes/sermon-podcast.php:1522` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/sermon-podcast.php
+++ b/includes/sermon-podcast.php
@@ -1522 +1522 @@
+    // FIX: esc_html( $current_data )   /* or esc_attr / wp_kses_post depending on context */
     if( !empty( $current_data->length ) )echo' value="'.esc_attr($current_data->length).'"';
```

### ⚫ XSS — `includes/sermon-podcast.php:1556` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/sermon-podcast.php
+++ b/includes/sermon-podcast.php
@@ -1556 +1556 @@
+    // FIX: esc_html( $current_data )   /* or esc_attr / wp_kses_post depending on context */
     if(!empty( $current_data->embed_code) )echo' value="'.esc_url( $current_data->embed_code).'" ';
```

### ⚫ XSS — `includes/sermon-podcast.php:1561` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/sermon-podcast.php
+++ b/includes/sermon-podcast.php
@@ -1561 +1561 @@
+    // FIX: esc_html( $current_data )   /* or esc_attr / wp_kses_post depending on context */
     if(!empty( $current_data->video_url) )echo' value="'.esc_url( $current_data->video_url).'" ';
```

### ⚫ XSS — `includes/sermon-podcast.php:1572` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/sermon-podcast.php
+++ b/includes/sermon-podcast.php
@@ -1572 +1572 @@
+            // FIX: esc_html( $current_data )   /* or esc_attr / wp_kses_post depending on context */
             echo'<div class="church-admin-form-group"><label>'.esc_html( __('Sermon already posted','church-admin' ) ).'</label>'.esc_html(get_the_title( $current_data->postID) ).'</div>';
```

### ⚫ XSS — `includes/settings.php:223` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/settings.php
+++ b/includes/settings.php
@@ -223 +223 @@
+	// FIX: esc_html( $mailersend_api )   /* or esc_attr / wp_kses_post depending on context */
 	if(!empty($mailersend_api )){echo '<p>'.esc_html('With Mailersend api key set, all other email settings are ignored! Everything is done.','church-admin').'</p>';}
```

### ⚫ XSS — `includes/settings.php:224` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/settings.php
+++ b/includes/settings.php
@@ -224 +224 @@
+	// FIX: esc_html( $mailersend_api )   /* or esc_attr / wp_kses_post depending on context */
 	echo'<div class="church-admin-form-group"><label>'.esc_html(__('Mailersend API key','church-admin') ).'</label><input class="church-admin-form-control" type="text" name="mailersend-api" value="'.esc_attr($mailersend_api).'"></div><p><input type="hidden" name="save-email-settings" value="1" /><input type="submit" class="button-primary" value="'.esc_html( __('Save API key','church-admin' ) ).'" /></p>';
```

### ⚫ XSS — `includes/settings.php:846` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/settings.php
+++ b/includes/settings.php
@@ -846 +846 @@
+		// FIX: esc_html( $titles )   /* or esc_attr / wp_kses_post depending on context */
 		if(!empty($titles)) echo ' value="'.esc_attr(implode(",",$titles)).'" ';
```

### ⚫ XSS — `includes/unsubscribe.php:21` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/unsubscribe.php
+++ b/includes/unsubscribe.php
@@ -21 +21 @@
+   	// FIX: esc_html( $_GET['ca_unsub'] )   /* or esc_attr / wp_kses_post depending on context */
    	echo'<a href="'.site_url().'?ca_sub='.esc_html( $_GET['ca_unsub'] ).'">'.esc_html( __('Oops, please resubscribe me','church-admin' ) ).'</a></p>';
```

### ⚫ SQL_INJECTION — `church-admin.php:4993` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). axis sqli: $first_sermon_id reaches an unprepared query from REST-PARAM in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          church-admin
Version:         5.1.2
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      213  FalsePositives(x-verified): 237
Root Cause:      if(!empty( $_GET['section'] )&&$_GET['section']==$parent)  { echo ' active ';}el
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
