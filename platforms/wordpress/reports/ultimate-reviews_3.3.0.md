# Vulnerability Scan Report — `ultimate-reviews` v3.3.0

- Generated: 2026-09-20 00:47:24Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c9ed219edd1c9035ea513fcae1ff2cafe6a596d0be60cb593ff2c0c2f63a2260`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🔶 axis_review | 7 |
| 🟣 authz_review | 7 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 7 |
| ⚫ likely_false_positive | 10 |

## Findings (candidates / confirmed)

### 🟠 XSS — `ultimate-reviews.php:443` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/ultimate-reviews.php
+++ b/ultimate-reviews.php
@@ -443 +443 @@
+				// FIX: esc_html( $screen )   /* or esc_attr / wp_kses_post depending on context */
 				<a id="approved-reviews-menu" href='edit.php?post_type=urp_review&post_status=publish' class="menu-tab nav-tab <?php if ( $screen->id == 'edit-urp_review' and ( ! isset( $_GET['post_status'] ) or $_GET['post_status'] == 'publish' ) ) {echo 'nav-tab-active';}?>"><?php _e("Approved Reviews", 'ultimate-reviews'); ?></a>
```

### 🟠 XSS — `ultimate-reviews.php:444` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/ultimate-reviews.php
+++ b/ultimate-reviews.php
@@ -444 +444 @@
+				// FIX: esc_html( $screen )   /* or esc_attr / wp_kses_post depending on context */
 				<a id="awaiting-approval-reviews-menu" href='edit.php?post_type=urp_review&post_status=draft' class="menu-tab nav-tab <?php if ( $screen->id == 'edit-urp_review' and ( isset( $_GET['post_status'] ) and $_GET['post_status'] == 'draft' ) ) {echo 'nav-tab-active';}?>"><?php _e("Awaiting Approval", 'ultimate-reviews'); ?></a>
```

### 🟢 XSS — `includes/CustomPostTypes.class.php:230` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/CustomPostTypes.class.php
+++ b/includes/CustomPostTypes.class.php
@@ -230 +230 @@
+// FIX: esc_html( $email_confirmed )   /* or esc_attr / wp_kses_post depending on context */
 <input type="radio" id="ewd-urp-email-confirmed" name="email_confirmed" value='Yes' <?php if ( $email_confirmed == "Yes" ) {echo "checked=checked";} ?> />Yes &nbsp;&nbsp;&nbsp;
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Ajax.class.php:18` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:ewd_urp_record_view`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler record_view() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['ewd-urp-js'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Ajax.class.php:21` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:ewd_urp_update_karma`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler update_karma() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['ewd-urp-js'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Ajax.class.php:24` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:ewd_urp_get_review_body`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler get_review_body() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['ewd-urp-js'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Ajax.class.php:27` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:ewd_urp_flag_inappropriate`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler flag_inappropriate() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['ewd-urp-js'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Ajax.class.php:17` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ewd_urp_record_view`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax record_view() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Ajax.class.php:20` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ewd_urp_update_karma`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax update_karma() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Ajax.class.php:26` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ewd_urp_flag_inappropriate`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax flag_inappropriate() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `includes/Import.class.php:104` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `TEST_TYPE=false`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: TEST_TYPE=false in prepare_upload (reach=ADMIN) - core mime check disabled

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `includes/Review.class.php:810` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in maybe_save_review_image (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/Ajax.class.php:134` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=urp_view_count, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/Ajax.class.php:216` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=EWD_URP_Flag_Inappropriate, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/ReviewAsk.class.php:27` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=ewd-urp-installation-time, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `includes/Review.class.php:947` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `secret compared with == not hash_equals`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: secret compared with == not hash_equals (HIGH) from SLASHED-REQUEST in confirm_email - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `includes/template-functions.php:593` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `secret compared with == not hash_equals`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: secret compared with == not hash_equals (HIGH) from SLASHED-REQUEST in ewd_urp_validate_captcha - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `ewd-urp-templates/submit-review-display-order-id-input.php:1` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ewd-urp-templates/submit-review-display-order-id-input.php
+++ b/ewd-urp-templates/submit-review-display-order-id-input.php
@@ -1 +1 @@
+// FIX: esc_html( $_REQUEST['order_id'] )   /* or esc_attr / wp_kses_post depending on context */
 <input type="hidden" name="order_id" value="<?php echo esc_attr( intval( $_REQUEST['order_id'] ) ); ?>" />
```

### ⚫ XSS — `ewd-urp-templates/submit-review-display-order-id-input.php:3` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ewd-urp-templates/submit-review-display-order-id-input.php
+++ b/ewd-urp-templates/submit-review-display-order-id-input.php
@@ -3 +3 @@
+	// FIX: esc_html( $_REQUEST['order_key'] )   /* or esc_attr / wp_kses_post depending on context */
 	<input type="hidden" name="order_key" value="<?php echo esc_attr( sanitize_text_field( wp_unslash( $_REQUEST['order_key'] ) ) ); ?>" />
```

### ⚫ XSS — `ewd-urp-templates/submit-review-field-author-email.php:7` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ewd-urp-templates/submit-review-field-author-email.php
+++ b/ewd-urp-templates/submit-review-field-author-email.php
@@ -7 +7 @@
+	// FIX: esc_html( $_REQUEST['post_email'] )   /* or esc_attr / wp_kses_post depending on context */
 	<input type='email' name='post_email' id='post_email' value='<?php echo ( ! empty( $_REQUEST['post_email'] ) ? esc_attr( sanitize_email( wp_unslash( $_REQUEST['post_email'] ) ) ) : '' ); ?>' aria-describedby='ewd-urp-author-email-explanation' <?php echo $this->element_required(); ?> />
```

### ⚫ XSS — `ewd-urp-templates/submit-review-field-author-name-text.php:8` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ewd-urp-templates/submit-review-field-author-name-text.php
+++ b/ewd-urp-templates/submit-review-field-author-name-text.php
@@ -8 +8 @@
+	// FIX: esc_html( $_POST['post_author'] )   /* or esc_attr / wp_kses_post depending on context */
 	<input type='text' name='post_author' id='post_author' value='<?php echo ( ! empty( $_POST['post_author'] ) ? esc_attr( sanitize_text_field( wp_unslash( $_POST['post_author'] ) ) ) : ''); ?>' aria-describedby='ewd-urp-author-explanation' <?php echo $this->element_required(); ?> />
```

### ⚫ XSS — `ewd-urp-templates/submit-review-field-explanation.php:9` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ewd-urp-templates/submit-review-field-explanation.php
+++ b/ewd-urp-templates/submit-review-field-explanation.php
@@ -9 +9 @@
+	// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 	<textarea name='<?php echo esc_attr( $this->get_element_input_name() ); ?>_explanation' class='ewd-urp-review-textarea' <?php echo $this->element_required(); ?> ><?php echo ( isset( $_POST[ $this->get_element_input_name() . "_explanation"] ) ? esc_html( sanitize_textarea_field( $_POST[ $this->get_element_input_name() . "_explanation"] ) ) : '' ); ?></textarea>
```

### ⚫ XSS — `ewd-urp-templates/submit-review-field-product-name-text.php:7` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ewd-urp-templates/submit-review-field-product-name-text.php
+++ b/ewd-urp-templates/submit-review-field-product-name-text.php
@@ -7 +7 @@
+	// FIX: esc_html( $_POST['product_name'] )   /* or esc_attr / wp_kses_post depending on context */
 	<input name='product_name' id='product_name' type='text' class='ewd-urp-product-name-text-input' value='<?php echo ( ! empty( $_POST['product_name'] ) ? esc_attr( sanitize_text_field( wp_unslash( $_POST['product_name'] ) ) ) : '' ); ?>' size='60' <?php echo $this->element_required(); ?> />
```

### ⚫ XSS — `ewd-urp-templates/submit-review-field-review-body.php:9` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ewd-urp-templates/submit-review-field-review-body.php
+++ b/ewd-urp-templates/submit-review-field-review-body.php
@@ -9 +9 @@
+	// FIX: esc_html( $_POST['review_body'] )   /* or esc_attr / wp_kses_post depending on context */
 	<textarea id='review_body' name='review_body' class='ewd-urp-review-textarea' aria-describedby='ewd-urp-review-character-count' required><?php echo ( ! empty( $_POST['review_body'] ) ? esc_textarea( sanitize_textarea_field( wp_unslash( $_POST['review_body'] ) ) ) : '' ); ?></textarea>
```

### ⚫ XSS — `ewd-urp-templates/submit-review-field-review-element-review-item-text.php:9` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ewd-urp-templates/submit-review-field-review-element-review-item-text.php
+++ b/ewd-urp-templates/submit-review-field-review-element-review-item-text.php
@@ -9 +9 @@
+	// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 	<input type='text' id='ewd-urp-<?php echo esc_attr( $this->get_element_input_name() ); ?>' name='<?php echo esc_attr( $this->get_element_input_name() ); ?>' value='<?php echo ( ! empty( $_POST[ esc_attr( $this->get_element_input_name() ) ] ) ? esc_attr( intval( $_POST[ esc_attr( $this->get_element_input_name() ) ] ) ) : '' ); ?>' <?php echo $this->element_required(); ?> />
```

### ⚫ XSS — `ewd-urp-templates/submit-review-field-review-title.php:7` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ewd-urp-templates/submit-review-field-review-title.php
+++ b/ewd-urp-templates/submit-review-field-review-title.php
@@ -7 +7 @@
+	// FIX: esc_html( $_POST['review_title'] )   /* or esc_attr / wp_kses_post depending on context */
 	<input type='text' name='review_title' id='review_title' value='<?php echo ( ! empty( $_POST['review_title'] ) ? esc_attr( sanitize_text_field( wp_unslash( $_POST['review_title'] ) ) ) : '' ); ?>' aria-describedby='ewd-urp-title-explanation' <?php echo $this->element_required(); ?> />
```

### ⚫ XSS — `ewd-urp-templates/submit-review-field-review-video.php:7` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ewd-urp-templates/submit-review-field-review-video.php
+++ b/ewd-urp-templates/submit-review-field-review-video.php
@@ -7 +7 @@
+	// FIX: esc_html( $_POST['review_video'] )   /* or esc_attr / wp_kses_post depending on context */
 	<input type='url' name='review_video' id='review_video' value='<?php echo ( ! empty( $_POST['review_video'] ) ? esc_attr( esc_url_raw( wp_unslash( $_POST['review_video'] ) ) ) : '' ); ?>' aria-describedby='ewd-urp-video-explanation' <?php echo $this->element_required(); ?>/>
```

---

```
======================================
Round Summary

Target:          ultimate-reviews
Version:         3.3.0
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      17  FalsePositives(x-verified): 10
Root Cause:      <a id="approved-reviews-menu" href='edit.php?post_type=urp_review&post_status=pu
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
