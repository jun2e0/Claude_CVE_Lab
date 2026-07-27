# Vulnerability Scan Report — `ultimate-faqs` v2.4.12

- Generated: 2026-07-27 06:18:03Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `973b55f68d4951ad16b4ee56254ee7d778f2af349d88ae146803bde581ef5452`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🟣 authz_review | 5 |
| ⚫ likely_false_positive | 14 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `includes/AIAssist.class.php:272` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/AIAssist.class.php
+++ b/includes/AIAssist.class.php
@@ -272 +272 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( $url, $args );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Ajax.class.php:18` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:ewd_ufaq_record_search_term`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler save_search_term() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Ajax.class.php:26` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:ewd_ufaq_update_rating`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler update_rating() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Ajax.class.php:17` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ewd_ufaq_record_search_term`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_search_term() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Ajax.class.php:20` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ewd_ufaq_reset_saved_search_terms`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax reset_saved_search_term() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Ajax.class.php:25` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ewd_ufaq_update_rating`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax update_rating() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `ewd-ufaq-templates/submit-faq-custom-field-radio.php:14` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/ewd-ufaq-templates/submit-faq-custom-field-radio.php
+++ b/ewd-ufaq-templates/submit-faq-custom-field-radio.php
@@ -14 +14 @@
+				// FIX: esc_html( $input_name )   /* or esc_attr / wp_kses_post depending on context */
 				<input type='radio' name='<?php echo esc_attr( $input_name ); ?>' value='<?php echo esc_attr( $option ); ?>' <?php echo ( ! empty( $_POST[ $input_name ] ) and $option == $_POST[ $input_name ] ? 'checked' : '' ); ?> <?php echo $this->get_field_required(); ?>/><?php echo esc_html( $option ); ?>
```

### ⚫ XSS — `ewd-ufaq-templates/submit-faq-custom-field-select.php:12` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/ewd-ufaq-templates/submit-faq-custom-field-select.php
+++ b/ewd-ufaq-templates/submit-faq-custom-field-select.php
@@ -12 +12 @@
+			// FIX: esc_html( $option )   /* or esc_attr / wp_kses_post depending on context */
 			<option value='<?php echo esc_attr( $option ); ?>' <?php echo ( ! empty( $_POST[ $input_name ] ) and $option == $_POST[ $input_name ] ? 'selected' : '' ); ?>><?php echo esc_html( $option ); ?></option>
```

### ⚫ FILE_UPLOAD — `includes/CustomPostTypes.class.php:395` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches wp_handle_upload, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/CustomPostTypes.class.php
+++ b/includes/CustomPostTypes.class.php
@@ -395 +395 @@
+				// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 				$uploaded_file = wp_handle_upload( $_FILES[ $input_name ], array( 'test_form' => false ) );
```

### ⚫ XSS — `ewd-ufaq-templates/faqs-search.php:15` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ewd-ufaq-templates/faqs-search.php
+++ b/ewd-ufaq-templates/faqs-search.php
@@ -15 +15 @@
+			// FIX: esc_html( $_GET['faq_search_term'] )   /* or esc_attr / wp_kses_post depending on context */
 			value='<?php echo ( isset( $_GET['faq_search_term'] ) ? esc_attr( $_GET['faq_search_term'] ) : '' ); ?>' />
```

### ⚫ XSS — `ewd-ufaq-templates/faqs-shortcode-args.php:7` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ewd-ufaq-templates/faqs-shortcode-args.php
+++ b/ewd-ufaq-templates/faqs-shortcode-args.php
@@ -7 +7 @@
+// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 <input type='hidden' name='current_url' value='<?php echo esc_attr( $_SERVER['REQUEST_URI'] ); ?>' id='ewd-ufaq-current-url' />
```

### ⚫ XSS — `ewd-ufaq-templates/submit-faq-custom-field-checkbox.php:14` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ewd-ufaq-templates/submit-faq-custom-field-checkbox.php
+++ b/ewd-ufaq-templates/submit-faq-custom-field-checkbox.php
@@ -14 +14 @@
+				// FIX: esc_html( $input_name )   /* or esc_attr / wp_kses_post depending on context */
 				<input type='checkbox' name='<?php echo esc_attr( $input_name ); ?>[]' value='<?php echo esc_attr( $option ); ?>' <?php echo ( ( ! empty( $_POST[ $input_name ] ) and is_array( $_POST[ $input_name ] ) and in_array( $option, $_POST[ $input_name ] ) ) ? 'checked' : '' ); ?> <?php echo $this->get_field_required(); ?>/><?php echo esc_html( $option ); ?>
```

### ⚫ XSS — `ewd-ufaq-templates/submit-faq-custom-field-date.php:9` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ewd-ufaq-templates/submit-faq-custom-field-date.php
+++ b/ewd-ufaq-templates/submit-faq-custom-field-date.php
@@ -9 +9 @@
+	// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 	<input type='date' class='ewd-ufaq-jquery-datepicker' id='ewd-ufaq-<?php echo esc_attr( $this->get_custom_field_name() ); ?>' name='<?php echo esc_attr( $input_name ); ?>' value='<?php echo ( ! empty( $_POST[ $input_name ] ) ? esc_attr( $_POST[ $input_name ] ) : '' ); ?>' <?php echo $this->get_field_required(); ?>/>
```

### ⚫ XSS — `ewd-ufaq-templates/submit-faq-custom-field-datetime.php:9` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ewd-ufaq-templates/submit-faq-custom-field-datetime.php
+++ b/ewd-ufaq-templates/submit-faq-custom-field-datetime.php
@@ -9 +9 @@
+	// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 	<input type='datetime-local' id='ewd-ufaq-<?php echo esc_attr( $this->get_custom_field_name() ); ?>' name='<?php echo esc_attr( $input_name ); ?>' value='<?php echo ( ! empty( $_POST[ $input_name ] ) ? esc_attr( $_POST[ $input_name ] ) : '' ); ?>' <?php echo $this->get_field_required(); ?> />
```

### ⚫ XSS — `ewd-ufaq-templates/submit-faq-custom-field-text.php:9` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ewd-ufaq-templates/submit-faq-custom-field-text.php
+++ b/ewd-ufaq-templates/submit-faq-custom-field-text.php
@@ -9 +9 @@
+	// FIX: esc_html( $input_name )   /* or esc_attr / wp_kses_post depending on context */
 	<input type='text' name='<?php echo esc_attr( $input_name ); ?>' class='ewd-ufaq-text-input' value='<?php echo ( ! empty( $_POST[ $input_name ] ) ? esc_attr( $_POST[ $input_name ] ) : '' ); ?>' <?php echo $this->get_field_required(); ?>/>
```

### ⚫ XSS — `ewd-ufaq-templates/submit-faq-custom-field-textarea.php:9` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ewd-ufaq-templates/submit-faq-custom-field-textarea.php
+++ b/ewd-ufaq-templates/submit-faq-custom-field-textarea.php
@@ -9 +9 @@
+	// FIX: esc_html( $input_name )   /* or esc_attr / wp_kses_post depending on context */
 	<textarea name='<?php echo esc_attr( $input_name ); ?>' class='ewd-ufaq-faq-textarea' <?php echo $this->get_field_required(); ?>><?php echo ( ! empty( $_POST[ $input_name ] ) ? esc_attr( $_POST[ $input_name ] ) : '' ); ?></textarea>
```

### ⚫ XSS — `ewd-ufaq-templates/submit-faq-field-author-email.php:7` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ewd-ufaq-templates/submit-faq-field-author-email.php
+++ b/ewd-ufaq-templates/submit-faq-field-author-email.php
@@ -7 +7 @@
+	// FIX: esc_html( $_POST['post_author_email'] )   /* or esc_attr / wp_kses_post depending on context */
 	<input type='text' name='post_author_email' id='post_author_email' value='<?php echo ( ! empty( $_POST['post_author_email'] ) ? esc_attr( $_POST['post_author_email'] ) : ''); ?>' <?php echo $this->get_field_required( 'author_email' ); ?> />
```

### ⚫ XSS — `ewd-ufaq-templates/submit-faq-field-author.php:7` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ewd-ufaq-templates/submit-faq-field-author.php
+++ b/ewd-ufaq-templates/submit-faq-field-author.php
@@ -7 +7 @@
+	// FIX: esc_html( $_POST['post_author'] )   /* or esc_attr / wp_kses_post depending on context */
 	<input type='text' name='post_author' id='post_author' value='<?php echo ( ! empty( $_POST['post_author'] ) ? esc_attr( $_POST['post_author'] ) : ''); ?>' <?php echo $this->get_field_required( 'author' ); ?> />
```

### ⚫ XSS — `ewd-ufaq-templates/submit-faq-field-faq-answer.php:7` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ewd-ufaq-templates/submit-faq-field-faq-answer.php
+++ b/ewd-ufaq-templates/submit-faq-field-faq-answer.php
@@ -7 +7 @@
+	// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 	<textarea name='faq_answer' class='ewd-ufaq-faq-textarea'  <?php echo $this->get_field_required( 'answer' ); ?>><?php echo ( ! empty( $_POST['faq_answer'] ) ? esc_html( $_POST['faq_answer'] ) : '' ); ?></textarea>
```

### ⚫ XSS — `ewd-ufaq-templates/submit-faq-field-faq-question.php:7` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ewd-ufaq-templates/submit-faq-field-faq-question.php
+++ b/ewd-ufaq-templates/submit-faq-field-faq-question.php
@@ -7 +7 @@
+	// FIX: esc_html( $_POST['faq_question'] )   /* or esc_attr / wp_kses_post depending on context */
 	<input type='text' name='faq_question' id='faq_question' value='<?php echo ( ! empty( $_POST['faq_question'] ) ? esc_attr( $_POST['faq_question'] ) : '' ); ?>'  <?php echo $this->get_field_required( 'question' ); ?> />
```

---

```
======================================
Round Summary

Target:          ultimate-faqs
Version:         2.4.12
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      6  FalsePositives(x-verified): 14
Root Cause:      $response = wp_remote_post( $url, $args );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
