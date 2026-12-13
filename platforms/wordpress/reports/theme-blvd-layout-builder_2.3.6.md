# Vulnerability Scan Report — `theme-blvd-layout-builder` v2.3.6

- Generated: 2026-12-12 11:36:29Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `fa513a8119e8df4076f4e25dcc54dad557a858259aaa3b128fe953220046b98c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 6 |
| 🟣 authz_review | 3 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 4 |
| 🟣 authz_review | 3 |
| ⚪ needs_review | 3 |
| ⚫ likely_false_positive | 7 |

## Findings (candidates / confirmed)

### 🟠 XSS — `inc/admin/class-tb-layout-builder-ajax.php:300` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/admin/class-tb-layout-builder-ajax.php
+++ b/inc/admin/class-tb-layout-builder-ajax.php
@@ -300 +300 @@
+		// FIX: esc_html( $layout_id )   /* or esc_attr / wp_kses_post depending on context */
 		echo $layout_id.'[(=>)]';
```

### 🟠 XSS — `inc/admin/class-tb-layout-builder-ajax.php:326` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/admin/class-tb-layout-builder-ajax.php
+++ b/inc/admin/class-tb-layout-builder-ajax.php
@@ -326 +326 @@
+		// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 		echo $this->admin_page->layout_select( $_POST['data'] );
```

### 🟠 XSS — `inc/admin/class-tb-layout-builder.php:893` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/admin/class-tb-layout-builder.php
+++ b/inc/admin/class-tb-layout-builder.php
@@ -893 +893 @@
+					// FIX: esc_html( $labels )   /* or esc_attr / wp_kses_post depending on context */
 					echo $labels->edit_item;
```

### 🟠 XSS — `inc/admin/class-tb-layout-builder.php:1104` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/admin/class-tb-layout-builder.php
+++ b/inc/admin/class-tb-layout-builder.php
@@ -1104 +1104 @@
+												// FIX: esc_html( $labels )   /* or esc_attr / wp_kses_post depending on context */
 												<?php echo $labels->edit_item; ?>
```

### 🟠 XSS — `inc/admin/class-tb-layout-builder.php:1107` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/admin/class-tb-layout-builder.php
+++ b/inc/admin/class-tb-layout-builder.php
@@ -1107 +1107 @@
+												// FIX: esc_html( $labels )   /* or esc_attr / wp_kses_post depending on context */
 												<?php echo $labels->view_item; ?>
```

### 🟠 XSS — `inc/admin/class-tb-layout-builder.php:2584` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/admin/class-tb-layout-builder.php
+++ b/inc/admin/class-tb-layout-builder.php
@@ -2584 +2584 @@
+		// FIX: esc_html( $page_template )   /* or esc_attr / wp_kses_post depending on context */
 		<div id="tb-editor-builder" class="<?php if ( $page_template === 'template_builder.php' ) { echo 'template-active'; } ?>">
```

### 🟢 HEADER_INJECTION — `inc/admin/class-tb-export-layout.php:41` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/inc/admin/class-tb-export-layout.php
+++ b/inc/admin/class-tb-export-layout.php
@@ -41 +41 @@
+// FIX: strip CR/LF and sanitize before header( $filename )
 header( 'Content-Disposition: attachment; filename='.$filename );
```

### 🔵 XXE — `inc/admin/class-tb-import-layout.php:109` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `simplexml_load`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches simplexml_load, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/admin/class-tb-import-layout.php
+++ b/inc/admin/class-tb-import-layout.php
@@ -109 +109 @@
+			// FIX: libxml_disable_entity_loader(true) / pass LIBXML_NONET|LIBXML_NOENT-free flags and reject DOCTYPE declarations
 			$import = simplexml_load_file( $file );
```

### 🔵 XSS — `inc/admin/class-tb-layout-builder-ajax.php:76` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/admin/class-tb-layout-builder-ajax.php
+++ b/inc/admin/class-tb-layout-builder-ajax.php
@@ -76 +76 @@
+		// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 		echo $this->admin_page->layout_select( '', 'apply', '_tb_apply_layout', $post_id );
```

### 🔵 XSS — `inc/admin/class-tb-layout-builder-ajax.php:488` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 3 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/admin/class-tb-layout-builder-ajax.php
+++ b/inc/admin/class-tb-layout-builder-ajax.php
@@ -488 +488 @@
+		// FIX: esc_html( $_POST['post_id'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo get_post_meta( $_POST['post_id'], $_POST['key'], true );
```

### 🔵 CONTENT_DELETE — `inc/admin/class-tb-layout-builder.php:504` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_delete_post`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_delete_post, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/admin/class-tb-layout-builder.php
+++ b/inc/admin/class-tb-layout-builder.php
@@ -504 +504 @@
+				// FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
 				wp_delete_post( $_GET['delete'], true );
```

### ⚪ XSS — `inc/admin/class-tb-layout-builder.php:960` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/admin/class-tb-layout-builder.php
+++ b/inc/admin/class-tb-layout-builder.php
@@ -960 +960 @@
+									// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 									<?php echo $this->layout_select( '', 'apply', '_tb_apply_layout', $template_id ); ?>
```

### ⚪ XSS — `inc/admin/class-tb-layout-builder.php:984` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/admin/class-tb-layout-builder.php
+++ b/inc/admin/class-tb-layout-builder.php
@@ -984 +984 @@
+											// FIX: esc_html( $template_id )   /* or esc_attr / wp_kses_post depending on context */
 											<textarea id="tb-custom-styles-textarea" data-code-lang="css" name="_tb_builder_styles"><?php echo get_post_meta($template_id, '_tb_builder_styles', true); ?></textarea>
```

### ⚪ XSS — `inc/admin/class-tb-layout-builder.php:993` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/admin/class-tb-layout-builder.php
+++ b/inc/admin/class-tb-layout-builder.php
@@ -993 +993 @@
+										// FIX: esc_html( $template_id )   /* or esc_attr / wp_kses_post depending on context */
 										<textarea id="tb-custom-styles-textarea" name="_tb_builder_styles" class="of-input hide"><?php echo get_post_meta($template_id, '_tb_builder_styles', true); ?></textarea>
```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/admin/class-tb-layout-builder-ajax.php:23` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:themeblvd_apply_template`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax apply_template() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/admin/class-tb-layout-builder-ajax.php:30` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:themeblvd_delete_layout`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax delete_layout() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/admin/class-tb-layout-builder-screen.php:38` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:themeblvd_save_screen_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `inc/admin/class-tb-layout-builder.php:890` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/class-tb-layout-builder.php
+++ b/inc/admin/class-tb-layout-builder.php
@@ -890 +890 @@
+				// FIX: esc_html( $template_id )   /* or esc_attr / wp_kses_post depending on context */
 				<a href="<?php echo esc_url( admin_url( 'post.php?post=' . $template_id . '&action=edit' ) ); ?>" class="page-title-action">
```

### ⚫ XSS — `inc/admin/class-tb-layout-builder.php:900` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/class-tb-layout-builder.php
+++ b/inc/admin/class-tb-layout-builder.php
@@ -900 +900 @@
+					// FIX: esc_html( $template_id )   /* or esc_attr / wp_kses_post depending on context */
 					<a href="<?php echo esc_url( admin_url( 'post.php?post=' . $template_id . '&action=edit' ) ); ?>">
```

### ⚫ XSS — `inc/admin/class-tb-layout-builder.php:913` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/class-tb-layout-builder.php
+++ b/inc/admin/class-tb-layout-builder.php
@@ -913 +913 @@
+				// FIX: esc_html( $template_id )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" name="template_id" value="<?php echo esc_attr($template_id); ?>">
```

### ⚫ XSS — `inc/admin/class-tb-layout-builder.php:915` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/class-tb-layout-builder.php
+++ b/inc/admin/class-tb-layout-builder.php
@@ -915 +915 @@
+				// FIX: esc_html( $template_id )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" name="tb_post_id" value="<?php echo esc_attr($template_id); ?>">
```

### ⚫ XSS — `inc/admin/class-tb-layout-builder.php:1078` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/class-tb-layout-builder.php
+++ b/inc/admin/class-tb-layout-builder.php
@@ -1078 +1078 @@
+											// FIX: esc_html( $template_id )   /* or esc_attr / wp_kses_post depending on context */
 											<span class="value"><?php echo esc_html( $template_id ); ?></span>
```

### ⚫ XSS — `inc/admin/class-tb-layout-builder.php:1103` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/class-tb-layout-builder.php
+++ b/inc/admin/class-tb-layout-builder.php
@@ -1103 +1103 @@
+											// FIX: esc_html( $template_id )   /* or esc_attr / wp_kses_post depending on context */
 											<a href="<?php echo esc_url( admin_url( 'post.php?post=' . $template_id . '&action=edit' ) ); ?>" class="button-secondary">
```

### ⚫ XSS — `inc/admin/class-tb-layout-builder.php:1106` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/class-tb-layout-builder.php
+++ b/inc/admin/class-tb-layout-builder.php
@@ -1106 +1106 @@
+											// FIX: esc_html( $template_id )   /* or esc_attr / wp_kses_post depending on context */
 											<a href="<?php echo esc_url( get_permalink( $template_id ) ); ?>" target="_blank" class="button-secondary">
```

---

```
======================================
Round Summary

Target:          theme-blvd-layout-builder
Version:         2.3.6
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      17  FalsePositives(x-verified): 7
Root Cause:      echo $layout_id.'[(=>)]';
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
