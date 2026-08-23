# Vulnerability Scan Report — `tailored-tools` v3.0.2

- Generated: 2026-08-23 02:59:13Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6034dad66f9a668725c2573e729978cd77f22ac60f11b81481b6c71497c6ddd2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 6 |
| 🟡 likely_true_positive_semgrep | 12 |
| 🔶 axis_review | 1 |
| 🔵 inconclusive_authgated | 1 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 27 |

## Findings (candidates / confirmed)

### 🟠 FILE_UPLOAD — `includes/class.forms.php:198` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches move_uploaded_file with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/includes/class.forms.php
+++ b/includes/class.forms.php
@@ -198 +198 @@
+			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 			if (!move_uploaded_file($_FILES[$key]['tmp_name'], $upload))	continue;
```

### 🟠 XSS — `includes/class.forms.php:562` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class.forms.php
+++ b/includes/class.forms.php
@@ -562 +562 @@
+			// FIX: esc_html( $val )   /* or esc_attr / wp_kses_post depending on context */
 			echo "\t\t".'<option value="'.$val.'"'.$sel.'>'.$opt.'</option>'."\n";
```

### 🟠 XSS — `includes/class.forms.php:636` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class.forms.php
+++ b/includes/class.forms.php
@@ -636 +636 @@
+			// FIX: esc_html( $val )   /* or esc_attr / wp_kses_post depending on context */
 			echo "\t\t".'<option value="'.$val.'"'.$sel.'>'.$opt.'</option>'."\n";
```

### 🟠 XSS — `includes/class.forms.php:642` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class.forms.php
+++ b/includes/class.forms.php
@@ -642 +642 @@
+			// FIX: esc_html( $opt )   /* or esc_attr / wp_kses_post depending on context */
 			echo "\t\t".'<option value="'.$opt.'"'.$sel.'>'.$opt.'</option>'."\n";
```

### 🟠 XSS — `includes/class.forms.php:933` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class.forms.php
+++ b/includes/class.forms.php
@@ -933 +933 @@
+				// FIX: esc_html( $_REQUEST['date_from'] )   /* or esc_attr / wp_kses_post depending on context */
 				<p><label><span>From:</span> <input type="text" name="date_from" value="<?php echo $_REQUEST['date_from']; ?>" /></label></p>
```

### 🟠 XSS — `includes/class.forms.php:934` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class.forms.php
+++ b/includes/class.forms.php
@@ -934 +934 @@
+				// FIX: esc_html( $_REQUEST['date_to'] )   /* or esc_attr / wp_kses_post depending on context */
 				<p><label><span>To:</span> <input type="text" name="date_to" value="<?php echo $_REQUEST['date_to']; ?>" /></label></p>
```

### 🟡 XSS — `includes/class.forms.php:548` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class.forms.php
+++ b/includes/class.forms.php
@@ -548 +548 @@
+// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 echo '<input type="hidden" name="'.$key.'" value="'.$q['value'].'" />'."\n";
```

### 🟡 XSS — `includes/class.forms.php:809` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class.forms.php
+++ b/includes/class.forms.php
@@ -809 +809 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 <input type="text" name="email[to]" class="widefat" value="<?php echo $this->opts['email']['to']; ?>" />
```

### 🟡 XSS — `includes/class.forms.php:813` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class.forms.php
+++ b/includes/class.forms.php
@@ -813 +813 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 <input type="text" name="email[bcc]" class="widefat" value="<?php echo $this->opts['email']['bcc']; ?>" />
```

### 🟡 XSS — `includes/class.forms.php:817` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class.forms.php
+++ b/includes/class.forms.php
@@ -817 +817 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 <input type="text" name="email[subject]" class="widefat" value="<?php echo $this->opts['email']['subject']; ?>" />
```

### 🟡 XSS — `includes/class.forms.php:821` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class.forms.php
+++ b/includes/class.forms.php
@@ -821 +821 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 <input type="text" name="email[from]" class="widefat" value="<?php echo $this->opts['email']['from']; ?>" />
```

### 🟡 XSS — `includes/class.forms.php:828` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class.forms.php
+++ b/includes/class.forms.php
@@ -828 +828 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 <input name="success[url]" type="text" class="widefat" value="<?php echo $this->opts['success']['redirect']; ?>" />
```

### 🟡 XSS — `includes/class.forms.php:836` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class.forms.php
+++ b/includes/class.forms.php
@@ -836 +836 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 <textarea name="success[msg]" class="widefat"><?php echo $this->opts['success']['message']; ?></textarea>
```

### 🟡 XSS — `includes/class.forms.php:840` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class.forms.php
+++ b/includes/class.forms.php
@@ -840 +840 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 <textarea name="failure[msg]" class="widefat"><?php echo $this->opts['failure']['message']; ?></textarea>
```

### 🟡 XSS — `includes/class.forms.php:862` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class.forms.php
+++ b/includes/class.forms.php
@@ -862 +862 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 <input name="recaptcha[public]" type="text" value="<?php echo $this->opts['recaptcha']['public']; ?>" /></label></p>
```

### 🟡 XSS — `includes/class.forms.php:884` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class.forms.php
+++ b/includes/class.forms.php
@@ -884 +884 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 <input name="akismet[api_key]" type="text" value="<?php echo $this->opts['akismet']['api_key']; ?>" />
```

### 🟡 SQLI — `includes/class.forms.php:922` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class.forms.php
+++ b/includes/class.forms.php
@@ -922 +922 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $total_leads )   /* never interpolate raw */
 $total_leads = $wpdb->get_var("
```

### 🟡 SQLI — `includes/class.forms.php:956` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class.forms.php
+++ b/includes/class.forms.php
@@ -956 +956 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 $result = $wpdb->get_results("
```

### 🔵 XSS — `includes/class.forms.php:754` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class.forms.php
+++ b/includes/class.forms.php
@@ -754 +754 @@
+			// FIX: esc_html( $_POST['_wpnonce'] )   /* or esc_attr / wp_kses_post depending on context */
 			if (!wp_verify_nonce($_POST['_wpnonce'] ?? '', $this->nonce)) {	echo '<div class="updated"><p>Invalid security.</p></div>'."\n"; return; }
```

### ⚪ XSS — `includes/class.forms.php:581` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class.forms.php
+++ b/includes/class.forms.php
@@ -581 +581 @@
+			// FIX: esc_html( $q['type'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo "\t".'<label><input type="'.$q['type'].'" name="'.$name.'" value="'.$val.'"'.$sel.' /> '.$opt.'</label>'."\n";
```

### 🔶 FILE_UPLOAD — `includes/class.forms.php:188` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in process_upload (reach=FRONTEND) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ FILE_UPLOAD — `includes/class.forms.php:211` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 independent engines (custom, custom-df) agree tainted input reaches move_uploaded_file with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/includes/class.forms.php
+++ b/includes/class.forms.php
@@ -211 +211 @@
+			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 			if (!move_uploaded_file($_FILES[$key]['tmp_name'], $upload))	continue;
```

### ⚫ SSRF — `includes/class.recaptcha.php:52` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class.recaptcha.php
+++ b/includes/class.recaptcha.php
@@ -52 +52 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post('https://www.google.com/recaptcha/api/siteverify', array(
```

### ⚫ XSS — `includes/class-wp-list-table.php:329` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wp-list-table.php
+++ b/includes/class-wp-list-table.php
@@ -329 +329 @@
+			// FIX: esc_html( $_REQUEST['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="orderby" value="' . esc_attr( $_REQUEST['orderby'] ) . '" />';
```

### ⚫ XSS — `includes/class-wp-list-table.php:331` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wp-list-table.php
+++ b/includes/class-wp-list-table.php
@@ -331 +331 @@
+			// FIX: esc_html( $_REQUEST['order'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="order" value="' . esc_attr( $_REQUEST['order'] ) . '" />';
```

### ⚫ XSS — `includes/class-wp-list-table.php:333` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wp-list-table.php
+++ b/includes/class-wp-list-table.php
@@ -333 +333 @@
+			// FIX: esc_html( $_REQUEST['post_mime_type'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="post_mime_type" value="' . esc_attr( $_REQUEST['post_mime_type'] ) . '" />';
```

### ⚫ XSS — `includes/class-wp-list-table.php:335` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wp-list-table.php
+++ b/includes/class-wp-list-table.php
@@ -335 +335 @@
+			// FIX: esc_html( $_REQUEST['detached'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="detached" value="' . esc_attr( $_REQUEST['detached'] ) . '" />';
```

### ⚫ XSS — `includes/class.forms.php:530` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class.forms.php
+++ b/includes/class.forms.php
@@ -530 +530 @@
+		// FIX: esc_html( $attrs )   /* or esc_attr / wp_kses_post depending on context */
 		echo "\t".'<input '.$attrs.' value="'.esc_attr($_POST[$key]).'" /></label></p>'."\n";
```

### ⚫ XSS — `includes/class.forms.php:542` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class.forms.php
+++ b/includes/class.forms.php
@@ -542 +542 @@
+		// FIX: esc_html( $attrs )   /* or esc_attr / wp_kses_post depending on context */
 		echo "\t".'<textarea '.$attrs.'>'.esc_textarea($_POST[$key]).'</textarea></label></p>'."\n";
```

### ⚫ XSS — `includes/class.forms.php:593` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class.forms.php
+++ b/includes/class.forms.php
@@ -593 +593 @@
+		// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 		echo "\t".'<input type="date" name="'.$key.'" id="'.$key.'" class="txt datepicker" value="'.esc_attr($_POST[$key]).'" /></label></p>'."\n";
```

### ⚫ XSS — `includes/class.forms.php:599` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class.forms.php
+++ b/includes/class.forms.php
@@ -599 +599 @@
+		// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 		echo "\t".'<input type="time" name="'.$key.'" id="'.$key.'" class="txt timepicker" value="'.esc_attr($_POST[$key]).'" /></label></p>'."\n";
```

### ⚫ XSS — `includes/class.forms.php:605` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class.forms.php
+++ b/includes/class.forms.php
@@ -605 +605 @@
+		// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 		echo "\t".'<input type="datetime" name="'.$key.'" id="'.$key.'" class="txt datetimepicker" value="'.esc_attr($_POST[$key]).'" /></label></p>'."\n";
```

### ⚫ XSS — `includes/class.forms.php:617` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class.forms.php
+++ b/includes/class.forms.php
@@ -617 +617 @@
+		// FIX: esc_html( $q['type'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo "\t".'<input type="'.$q['type'].'"'.$class.'  name="'.$key.'" value="'.esc_attr($_POST[$key]).'" id="'.$key.'"'.$min.$max.$step.' /></label></p>'."\n";
```

### ⚫ XSS — `includes/class.forms.php:657` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class.forms.php
+++ b/includes/class.forms.php
@@ -657 +657 @@
+		// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 		echo "\t".'<input name="'.$key.'[first]" '.$attrs.' placeholder="First name..." value="'.esc_attr(@$_POST[$key]['first']).'" />'."\n";
```

### ⚫ XSS — `includes/class.forms.php:658` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class.forms.php
+++ b/includes/class.forms.php
@@ -658 +658 @@
+		// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 		echo "\t".'<input name="'.$key.'[last]" '.$attrs.' placeholder="Last name..." value="'.esc_attr(@$_POST[$key]['last']).'" />'."\n";
```

### ⚫ XSS — `includes/class.forms.php:678` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class.forms.php
+++ b/includes/class.forms.php
@@ -678 +678 @@
+			// FIX: esc_html( $attrs )   /* or esc_attr / wp_kses_post depending on context */
 			echo "\t".'<input '.$attrs.' value="'.esc_attr($_POST[$key]).'" /></label></p>'."\n";
```

### ⚫ XSS — `includes/class.forms.php:683` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class.forms.php
+++ b/includes/class.forms.php
@@ -683 +683 @@
+			// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 			echo "\t".'<input type="text" name="'.$key.'[lookup]" class="txt" placeholder="'.esc_attr($q['placeholder']).'" value="'.esc_attr(@$_POST[$key]['lookup']).'" /></label></p>'."\n";
```

### ⚫ XSS — `includes/class.forms.php:691` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class.forms.php
+++ b/includes/class.forms.php
@@ -691 +691 @@
+			// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 			echo "\t".'<input name="'.$key.'[number]" class="txt street-number" '.$attrs.' data-geo="street_number" placeholder="#" value="'.esc_attr(@$_POST[$key]['number']).'" />'."\n";
```

### ⚫ XSS — `includes/class.forms.php:692` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class.forms.php
+++ b/includes/class.forms.php
@@ -692 +692 @@
+			// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 			echo "\t".'<input name="'.$key.'[street]" class="txt street-name" '.$attrs.' data-geo="route" placeholder="Street name" value="'.esc_attr(@$_POST[$key]['street']).'" />'."\n";
```

### ⚫ XSS — `includes/class.forms.php:695` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class.forms.php
+++ b/includes/class.forms.php
@@ -695 +695 @@
+			// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 			echo "\t".'<input name="'.$key.'[city]" class="txt" '.$attrs.' data-geo="locality" placeholder="City" value="'.esc_attr(@$_POST[$key]['city']).'" />'."\n";
```

### ⚫ XSS — `includes/class.forms.php:698` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class.forms.php
+++ b/includes/class.forms.php
@@ -698 +698 @@
+			// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 			echo "\t".'<input name="'.$key.'[state]" class="txt" '.$attrs.' data-geo="administrative_area_level_1" placeholder="State" value="'.esc_attr(@$_POST[$key]['state']).'" />'."\n";
```

### ⚫ XSS — `includes/class.forms.php:701` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class.forms.php
+++ b/includes/class.forms.php
@@ -701 +701 @@
+			// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 			echo "\t".'<input name="'.$key.'[postcode]" class="txt" '.$attrs.' data-geo="postal_code" placeholder="Postcode" value="'.esc_attr(@$_POST[$key]['postcode']).'" />'."\n";
```

### ⚫ XSS — `includes/class.forms.php:704` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class.forms.php
+++ b/includes/class.forms.php
@@ -704 +704 @@
+			// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 			echo "\t".'<input name="'.$key.'[country]" class="txt" '.$attrs.' data-geo="country" placeholder="Country" value="'.esc_attr(@$_POST[$key]['country']).'" />'."\n";
```

### ⚫ XSS — `includes/class.forms.php:802` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class.forms.php
+++ b/includes/class.forms.php
@@ -802 +802 @@
+		// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 		<form class="plugin_settings" method="post" action="<?php echo esc_url($_SERVER['REQUEST_URI']); ?>">
```

### ⚫ XSS — `includes/class.forms.php:1012` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class.forms.php
+++ b/includes/class.forms.php
@@ -1012 +1012 @@
+            // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
             <input type="hidden" name="page" value="<?php echo esc_attr($_REQUEST['page'] ?? '') ?>" />
```

### ⚫ XSS — `tools/form.contact.php:137` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/tools/form.contact.php
+++ b/tools/form.contact.php
@@ -137 +137 @@
+            // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
             <input type="hidden" name="page" value="<?php echo esc_attr($_REQUEST['page'] ?? '') ?>" />
```

### ⚫ XSS — `tools/form.dummy.php:227` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/tools/form.dummy.php
+++ b/tools/form.dummy.php
@@ -227 +227 @@
+            // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
             <input type="hidden" name="page" value="<?php echo esc_attr($_REQUEST['page'] ?? '') ?>" />
```

### ⚫ XSS — `tools/form.sample.php:185` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/tools/form.sample.php
+++ b/tools/form.sample.php
@@ -185 +185 @@
+		// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 		<form class="plugin_settings" method="post" action="<?php echo esc_url($_SERVER['REQUEST_URI']); ?>">
```

---

```
======================================
Round Summary

Target:          tailored-tools
Version:         3.0.2
Finding:         file_upload via move_uploaded_file
Status:          likely_true_positive
Candidates:      21  FalsePositives(x-verified): 27
Root Cause:      if (!move_uploaded_file($_FILES[$key]['tmp_name'], $upload))	continue;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
