# Vulnerability Scan Report — `pagelayer` v2.1.4

- Generated: 2026-07-23 01:42:58Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b822c336ccf09c85da5cd6bc37326c8f1b346ca2faf144bd5ea37a36628b9441`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 15 |
| 🟢 likely_true_positive_dataflow | 11 |
| 🔵 inconclusive_authgated | 9 |
| ⚫ likely_false_positive | 17 |

## Findings (candidates / confirmed)

### 🟠 XSS — `init.php:1541` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/init.php
+++ b/init.php
@@ -1541 +1541 @@
+		// FIX: esc_html( $header_code )   /* or esc_attr / wp_kses_post depending on context */
 		echo $header_code."\n";
```

### 🟠 XSS — `init.php:1562` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/init.php
+++ b/init.php
@@ -1562 +1562 @@
+		// FIX: esc_html( $body_code )   /* or esc_attr / wp_kses_post depending on context */
 		echo $body_code."\n";
```

### 🟠 XSS — `init.php:1597` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/init.php
+++ b/init.php
@@ -1597 +1597 @@
+		// FIX: esc_html( $footer_code )   /* or esc_attr / wp_kses_post depending on context */
 		echo $footer_code."\n";
```

### 🟠 XSS — `main/website.php:612` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/main/website.php
+++ b/main/website.php
@@ -612 +612 @@
+						// FIX: esc_html( $vals[$prefix] )   /* or esc_attr / wp_kses_post depending on context */
 						<option value="" <?php echo (empty($vals[$prefix]['padding']) ? 'selected="selected"' : '');?>>Default</option>
```

### 🟠 XSS — `main/website.php:613` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/main/website.php
+++ b/main/website.php
@@ -613 +613 @@
+						// FIX: esc_html( $vals[$prefix] )   /* or esc_attr / wp_kses_post depending on context */
 						<option value="custom" <?php echo (!empty($vals[$prefix]['padding']) ? 'selected="selected"' : '');?>>Custom</option>
```

### 🟠 XSS — `main/website.php:629` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/main/website.php
+++ b/main/website.php
@@ -629 +629 @@
+						// FIX: esc_html( $vals[$prefix] )   /* or esc_attr / wp_kses_post depending on context */
 						<option value="" <?php echo (empty($vals[$prefix]['margin']) ? 'selected="selected"' : '');?>>Default</option>
```

### 🟠 XSS — `main/website.php:630` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/main/website.php
+++ b/main/website.php
@@ -630 +630 @@
+						// FIX: esc_html( $vals[$prefix] )   /* or esc_attr / wp_kses_post depending on context */
 						<option value="custom" <?php echo (!empty($vals[$prefix]['margin']) ? 'selected="selected"' : '');?>>Custom</option>
```

### 🟠 XSS — `main/website.php:661` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/main/website.php
+++ b/main/website.php
@@ -661 +661 @@
+						// FIX: esc_html( $vals[$prefix] )   /* or esc_attr / wp_kses_post depending on context */
 						<option value="" <?php echo (empty($vals[$prefix]['font-size']) ? 'selected="selected"' : '');?>>Default</option>
```

### 🟠 XSS — `main/website.php:662` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/main/website.php
+++ b/main/website.php
@@ -662 +662 @@
+						// FIX: esc_html( $vals[$prefix] )   /* or esc_attr / wp_kses_post depending on context */
 						<option value="custom" <?php echo (!empty($vals[$prefix]['font-size']) ? 'selected="selected"' : '');?>>Custom</option>
```

### 🟠 XSS — `main/website.php:727` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/main/website.php
+++ b/main/website.php
@@ -727 +727 @@
+						// FIX: esc_html( $vals[$prefix] )   /* or esc_attr / wp_kses_post depending on context */
 						<option value="" <?php echo (empty($vals[$prefix]['line-height']) ? 'selected="selected"' : '');?>>Default</option>
```

### 🟠 XSS — `main/website.php:728` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/main/website.php
+++ b/main/website.php
@@ -728 +728 @@
+						// FIX: esc_html( $vals[$prefix] )   /* or esc_attr / wp_kses_post depending on context */
 						<option value="custom" <?php echo (!empty($vals[$prefix]['line-height']) ? 'selected="selected"' : '');?>>Custom</option>
```

### 🟠 XSS — `main/website.php:742` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/main/website.php
+++ b/main/website.php
@@ -742 +742 @@
+						// FIX: esc_html( $vals[$prefix] )   /* or esc_attr / wp_kses_post depending on context */
 						<option value="" <?php echo (empty($vals[$prefix]['letter-spacing']) ? 'selected="selected"' : '');?>>Default</option>
```

### 🟠 XSS — `main/website.php:743` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/main/website.php
+++ b/main/website.php
@@ -743 +743 @@
+						// FIX: esc_html( $vals[$prefix] )   /* or esc_attr / wp_kses_post depending on context */
 						<option value="custom" <?php echo (!empty($vals[$prefix]['letter-spacing']) ? 'selected="selected"' : '');?>>Custom</option>
```

### 🟠 XSS — `main/website.php:757` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/main/website.php
+++ b/main/website.php
@@ -757 +757 @@
+						// FIX: esc_html( $vals[$prefix] )   /* or esc_attr / wp_kses_post depending on context */
 						<option value="" <?php echo (empty($vals[$prefix]['word-spacing']) ? 'selected="selected"' : '');?>>Default</option>
```

### 🟠 XSS — `main/website.php:758` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/main/website.php
+++ b/main/website.php
@@ -758 +758 @@
+						// FIX: esc_html( $vals[$prefix] )   /* or esc_attr / wp_kses_post depending on context */
 						<option value="custom" <?php echo (!empty($vals[$prefix]['word-spacing']) ? 'selected="selected"' : '');?>>Custom</option>
```

### 🟢 XSS — `init.php:1537` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/init.php
+++ b/init.php
@@ -1537 +1537 @@
+// FIX: esc_html( $global_code )   /* or esc_attr / wp_kses_post depending on context */
 echo $global_code."\n";
```

### 🟢 XSS — `init.php:1558` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/init.php
+++ b/init.php
@@ -1558 +1558 @@
+// FIX: esc_html( $global_code )   /* or esc_attr / wp_kses_post depending on context */
 echo $global_code."\n";
```

### 🟢 XSS — `init.php:1593` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/init.php
+++ b/init.php
@@ -1593 +1593 @@
+// FIX: esc_html( $global_code )   /* or esc_attr / wp_kses_post depending on context */
 echo $global_code."\n";
```

### 🟢 XSS — `main/ajax.php:679` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/main/ajax.php
+++ b/main/ajax.php
@@ -679 +679 @@
+// FIX: esc_html( $node )   /* or esc_attr / wp_kses_post depending on context */
 echo $node->html();
```

### 🟢 XSS — `main/ajax.php:1825` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/main/ajax.php
+++ b/main/ajax.php
@@ -1825 +1825 @@
+// FIX: esc_html( $shortcode )   /* or esc_attr / wp_kses_post depending on context */
 echo pagelayer_the_content($shortcode);
```

### 🟢 XSS — `main/ajax.php:1883` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/main/ajax.php
+++ b/main/ajax.php
@@ -1883 +1883 @@
+// FIX: esc_html( $shortcode )   /* or esc_attr / wp_kses_post depending on context */
 echo $shortcode->get_content();
```

### 🟢 XSS — `main/post_metas.php:527` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/main/post_metas.php
+++ b/main/post_metas.php
@@ -527 +527 @@
+// FIX: esc_html( $post_ID )   /* or esc_attr / wp_kses_post depending on context */
 <textarea name="pagelayer_header_code" placeholder="Enter your code to add in header" rows="10" class="pagelayer-textarea"><?php echo get_post_meta( $post_ID, 'pagelayer_header_code', true ); ?></textarea>
```

### 🟢 XSS — `main/post_metas.php:532` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/main/post_metas.php
+++ b/main/post_metas.php
@@ -532 +532 @@
+// FIX: esc_html( $post_ID )   /* or esc_attr / wp_kses_post depending on context */
 <textarea name="pagelayer_body_open_code" placeholder="Enter your code to add in body open" rows="10" class="pagelayer-textarea"><?php echo get_post_meta( $post_ID, 'pagelayer_body_open_code', true ); ?></textarea>
```

### 🟢 XSS — `main/post_metas.php:537` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/main/post_metas.php
+++ b/main/post_metas.php
@@ -537 +537 @@
+// FIX: esc_html( $post_ID )   /* or esc_attr / wp_kses_post depending on context */
 <textarea name="pagelayer_footer_code" placeholder="Enter your code to add in Footer" rows="10" class="pagelayer-textarea"><?php echo get_post_meta( $post_ID, 'pagelayer_footer_code', true ); ?></textarea>
```

### 🟢 FILE_UPLOAD — `main/replace-media.php:167` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [interprocedural (param $file)]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/main/replace-media.php
+++ b/main/replace-media.php
@@ -167 +167 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $result_moved = move_uploaded_file($file, $targetFile);
```

### 🟢 XSS — `main/template.php:511` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/main/template.php
+++ b/main/template.php
@@ -511 +511 @@
+// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 echo '<span>' . $type . '</span>';
```

### 🔵 XSS — `main/ajax.php:1877` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/main/ajax.php
+++ b/main/ajax.php
@@ -1877 +1877 @@
+			// FIX: esc_html( $no_found )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<div class="pagelayer-product-no-found">'.$no_found.'</div>';
```

### 🔵 XSS — `main/ajax.php:1896` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/main/ajax.php
+++ b/main/ajax.php
@@ -1896 +1896 @@
+	// FIX: esc_html( $content )   /* or esc_attr / wp_kses_post depending on context */
 	echo $content;
```

### 🔵 PATH_TRAVERSAL — `main/ajax.php:2088` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/main/ajax.php
+++ b/main/ajax.php
@@ -2088 +2088 @@
+				// FIX: sanitize_file_name( basename( $theme_dir ) ) + base-dir containment check
 				file_put_contents($theme_dir.'/data/'.$type.'/'.$v->post_name, pagelayer_export_content($v->post_content));
```

### 🔵 PATH_TRAVERSAL — `main/ajax.php:2107` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/main/ajax.php
+++ b/main/ajax.php
@@ -2107 +2107 @@
+				// FIX: sanitize_file_name( basename( $theme_dir ) ) + base-dir containment check
 				file_put_contents($theme_dir.'/data/'.$type.'/'.$v->post_name.'.meta', json_encode($meta, JSON_PRETTY_PRINT));
```

### 🔵 PATH_TRAVERSAL — `main/ajax.php:2179` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/main/ajax.php
+++ b/main/ajax.php
@@ -2179 +2179 @@
+			// FIX: sanitize_file_name( basename( $theme_dir ) ) + base-dir containment check
 			file_put_contents($theme_dir.'/data/menus/'.$menu->slug, json_encode($data, JSON_PRETTY_PRINT));
```

### 🔵 XSS — `main/settings.php:786` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/main/settings.php
+++ b/main/settings.php
@@ -786 +786 @@
+								// FIX: esc_html( $disable_clone )   /* or esc_attr / wp_kses_post depending on context */
 								<input type="checkbox" name="pagelayer_disable_clone" <?php echo (!empty($disable_clone) ? 'checked' : ''); ?>>
```

### 🔵 XSS — `main/settings.php:801` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/main/settings.php
+++ b/main/settings.php
@@ -801 +801 @@
+								// FIX: esc_html( $enable_dark_mode )   /* or esc_attr / wp_kses_post depending on context */
 								<input type="checkbox" name="pagelayer_enable_dark_mode" <?php echo (!empty($enable_dark_mode) ? 'checked' : ''); ?>>
```

### 🔵 XSS — `main/settings.php:815` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/main/settings.php
+++ b/main/settings.php
@@ -815 +815 @@
+								// FIX: esc_html( $enable_jscss_giver )   /* or esc_attr / wp_kses_post depending on context */
 								<input type="checkbox" name="pagelayer_enable_jscss_giver" <?php echo ((!empty($enable_jscss_giver) && $enable_jscss_giver == 1) ? 'checked' : ''); ?>>
```

### 🔵 XSS — `main/settings.php:833` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/main/settings.php
+++ b/main/settings.php
@@ -833 +833 @@
+								// FIX: esc_html( $enable_gfont_downloader )   /* or esc_attr / wp_kses_post depending on context */
 								<input type="checkbox" name="pagelayer_local_gfont" <?php echo ((!empty($enable_gfont_downloader) && $enable_gfont_downloader == 1) ? 'checked' : ''); ?>>
```

## Cross-verified false positives

### ⚫ XSS — `main/website.php:410` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/main/website.php
+++ b/main/website.php
@@ -410 +410 @@
+						// FIX: esc_html( $sidebar_width )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="number" name="sidebar[width]" min="1" step="1" value="<?php echo esc_attr($sidebar_width); ?>" style="width: 100px;" /><span>%</span>
```

### ⚫ XSS — `main/website.php:580` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/main/website.php
+++ b/main/website.php
@@ -580 +580 @@
+	// FIX: esc_html( $name )   /* or esc_attr / wp_kses_post depending on context */
 	<input type="number" name="<?php echo esc_attr($name);?>[0]" step="1" class="pagelayer-website-padding" <?php echo (!empty($val[0]) ? 'value="'.esc_attr($val[0]).'"' : '');?> />
```

### ⚫ XSS — `main/website.php:581` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/main/website.php
+++ b/main/website.php
@@ -581 +581 @@
+	// FIX: esc_html( $name )   /* or esc_attr / wp_kses_post depending on context */
 	<input type="number" name="<?php echo esc_attr($name);?>[1]" step="1" class="pagelayer-website-padding" <?php echo (!empty($val[1]) ? 'value="'.esc_attr($val[1]).'"' : '');?> />
```

### ⚫ XSS — `main/website.php:582` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/main/website.php
+++ b/main/website.php
@@ -582 +582 @@
+	// FIX: esc_html( $name )   /* or esc_attr / wp_kses_post depending on context */
 	<input type="number" name="<?php echo esc_attr($name);?>[2]" step="1" class="pagelayer-website-padding" <?php echo (!empty($val[2]) ? 'value="'.esc_attr($val[2]).'"' : '');?> />
```

### ⚫ XSS — `main/website.php:583` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/main/website.php
+++ b/main/website.php
@@ -583 +583 @@
+	// FIX: esc_html( $name )   /* or esc_attr / wp_kses_post depending on context */
 	<input type="number" name="<?php echo esc_attr($name);?>[3]" step="1" class="pagelayer-website-padding" <?php echo (!empty($val[3]) ? 'value="'.esc_attr($val[3]).'"' : '');?> /><span>px</span>
```

### ⚫ XSS — `main/website.php:647` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/main/website.php
+++ b/main/website.php
@@ -647 +647 @@
+						// FIX: esc_html( $vals[$prefix] )   /* or esc_attr / wp_kses_post depending on context */
 						echo '<option value="'.esc_attr(empty($vals[$prefix]['font-family']) ? 'Default': $vals[$prefix]['font-family']).'">'.esc_html(empty($vals[$prefix]['font-family']) ? 'Default': $vals[$prefix]['font-family']).'</option>';
```

### ⚫ XSS — `main/website.php:664` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/main/website.php
+++ b/main/website.php
@@ -664 +664 @@
+					// FIX: esc_html( $prefix )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="number" name="<?php echo esc_attr($prefix);?>[font-size]" <?php echo (!empty($vals[$prefix]['font-size']) ? 'value="'.esc_attr($vals[$prefix]['font-size']).'"' : '');?> style="width:100px;" /><span>px</span>
```

### ⚫ XSS — `main/website.php:678` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/main/website.php
+++ b/main/website.php
@@ -678 +678 @@
+							// FIX: esc_html( $k )   /* or esc_attr / wp_kses_post depending on context */
 							echo '<option value="'.esc_attr($k).'" '.(@$vals[$prefix]['font-style'] == $k ? 'selected' : '').'>'.esc_html($var).'</option>';
```

### ⚫ XSS — `main/website.php:695` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/main/website.php
+++ b/main/website.php
@@ -695 +695 @@
+							// FIX: esc_html( $k )   /* or esc_attr / wp_kses_post depending on context */
 							echo '<option value="'.esc_attr($k).'" '.(@$vals[$prefix]['font-weight'] == $k ? 'selected' : '').'>'.esc_html($var).'</option>';
```

### ⚫ XSS — `main/website.php:712` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/main/website.php
+++ b/main/website.php
@@ -712 +712 @@
+							// FIX: esc_html( $k )   /* or esc_attr / wp_kses_post depending on context */
 							echo '<option value="'.esc_attr($k).'" '.(@$vals[$prefix]['text-transform'] == $k ? 'selected' : '').'>'.esc_html($var).'</option>';
```

### ⚫ XSS — `main/website.php:730` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/main/website.php
+++ b/main/website.php
@@ -730 +730 @@
+					// FIX: esc_html( $prefix )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="number" name="<?php echo esc_attr($prefix);?>[line-height]" min="0.1" step="0.1" <?php echo (!empty($vals[$prefix]['line-height']) ? 'value="'.esc_attr($vals[$prefix]['line-height']).'"' : '');?> style="width:100px;" />
```

### ⚫ XSS — `main/website.php:745` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/main/website.php
+++ b/main/website.php
@@ -745 +745 @@
+					// FIX: esc_html( $prefix )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="number" name="<?php echo esc_attr($prefix);?>[letter-spacing]" min="1" step="1" <?php echo (!empty($vals[$prefix]['letter-spacing']) ? 'value="'.esc_attr($vals[$prefix]['letter-spacing']).'"' : '');?> style="width:100px;" /><span>px</span>
```

### ⚫ XSS — `main/website.php:760` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/main/website.php
+++ b/main/website.php
@@ -760 +760 @@
+					// FIX: esc_html( $prefix )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="number" name="<?php echo esc_attr($prefix);?>[word-spacing]" min="1" step="1" <?php echo (!empty($vals[$prefix]['word-spacing']) ? 'value="'.esc_attr($vals[$prefix]['word-spacing']).'"' : '');?> style="width:100px;" /><span>px</span>
```

### ⚫ XSS — `main/website.php:777` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/main/website.php
+++ b/main/website.php
@@ -777 +777 @@
+									// FIX: esc_html( $k )   /* or esc_attr / wp_kses_post depending on context */
 									echo '<option value="'.esc_attr($k).'" '.(@$vals[$prefix]['text-decoration-line'] == $k ? 'selected' : '').'>'.esc_html($var).'</option>';
```

### ⚫ XSS — `main/website.php:786` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/main/website.php
+++ b/main/website.php
@@ -786 +786 @@
+									// FIX: esc_html( $k )   /* or esc_attr / wp_kses_post depending on context */
 									echo '<option value="'.esc_attr($k).'" '.(@$vals[$prefix]['text-decoration-style'] == $k ? 'selected' : '').'>'.esc_html($var).'</option>';
```

### ⚫ XSS — `main/website.php:806` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/main/website.php
+++ b/main/website.php
@@ -806 +806 @@
+				// FIX: esc_html( $prefix )   /* or esc_attr / wp_kses_post depending on context */
 				<a href="#" class="pagelayer-show-vanilla"><div class="pagelayer-color-div pagelayer-color-none"></div><span class="dashicons dashicons-no"></span></a><input type="hidden" name="<?php echo esc_attr($prefix);?>[background-color]" <?php echo (!empty($vals[$prefix]['background-color']) ? 'value="'.esc_attr($vals[$prefix]['background-color']).'"' : '');?>>
```

### ⚫ XSS — `main/website.php:815` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/main/website.php
+++ b/main/website.php
@@ -815 +815 @@
+				// FIX: esc_html( $prefix )   /* or esc_attr / wp_kses_post depending on context */
 				<a href="#" class="pagelayer-show-vanilla"><div class="pagelayer-color-div pagelayer-color-none"></div><span class="dashicons dashicons-no"></span></a><input type="hidden" name="<?php echo esc_attr($prefix);?>[color]" <?php echo (!empty($vals[$prefix]['color']) ? 'value="'.esc_attr($vals[$prefix]['color']).'"' : '');?>>
```

---

```
======================================
Round Summary

Target:          pagelayer
Version:         2.1.4
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      35  FalsePositives(x-verified): 17
Root Cause:      echo $header_code."\n";
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
