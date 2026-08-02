# Vulnerability Scan Report — `icegram` v3.1.43

- Generated: 2026-08-02 05:05:56Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f188a0ab421d36bc973da9add915fef3b76bb2c95468bb8d957d13c38a9a0bfe`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 5 |
| 🔵 inconclusive_authgated | 7 |
| 🟣 authz_review | 4 |
| ⚫ likely_false_positive | 19 |

## Findings (candidates / confirmed)

### 🟢 DESERIALIZE — `lite/class-icegram.php:2909` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $original_id)]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/lite/class-icegram.php
+++ b/lite/class-icegram.php
@@ -2909 +2909 @@
+// FIX: json_decode($duplicate_id) OR unserialize($duplicate_id, ['allowed_classes' => false])
 add_post_meta( $duplicate_id, $key, maybe_unserialize( $value[0] ) );
```

### 🟢 OPEN_REDIRECT — `lite/class-icegram.php:2918` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [interprocedural (param $original_id)]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/lite/class-icegram.php
+++ b/lite/class-icegram.php
@@ -2918 +2918 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $location, home_url() ) )
 header( 'Location:' . $location );
```

### 🟢 HEADER_INJECTION — `lite/class-icegram.php:2918` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [interprocedural (param $original_id)]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/lite/class-icegram.php
+++ b/lite/class-icegram.php
@@ -2918 +2918 @@
+// FIX: strip CR/LF and sanitize before header( $location )
 header( 'Location:' . $location );
```

### 🟢 XSS — `lite/classes/class-icegram-campaign-admin.php:804` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/lite/classes/class-icegram-campaign-admin.php
+++ b/lite/classes/class-icegram-campaign-admin.php
@@ -804 +804 @@
+// FIX: esc_html( $term )   /* or esc_attr / wp_kses_post depending on context */
 if ( empty( $term ) ) die();
```

### 🟢 SSRF — `lite/classes/feedback/class-ig-feedback.php:1937` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/lite/classes/feedback/class-ig-feedback.php
+++ b/lite/classes/feedback/class-ig-feedback.php
@@ -1937 +1937 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response         = wp_remote_post( $this->get_api_url( $is_dev_mode ), $args );
```

### 🔵 XSS — `lite/classes/class-icegram-campaign-admin.php:1124` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches die/exit, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/lite/classes/class-icegram-campaign-admin.php
+++ b/lite/classes/class-icegram-campaign-admin.php
@@ -1124 +1124 @@
+				// FIX: esc_html( $_POST['post_ID'] )   /* or esc_attr / wp_kses_post depending on context */
 				if ( empty($_POST['post_ID']) ) die();
```

### 🔵 XSS — `lite/classes/class-icegram-message-admin.php:602` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/lite/classes/class-icegram-message-admin.php
+++ b/lite/classes/class-icegram-message-admin.php
@@ -602 +602 @@
+														// FIX: esc_html( $message_data['form_layout'] )   /* or esc_attr / wp_kses_post depending on context */
 														value="left" <?php echo ( ! empty( $message_data['form_layout'] ) && "left" == $message_data['form_layout'] ) ? 'checked' : ( empty( $message_data['form_layout'] ) && "left" == $default_form_layout ? 'checked' : '' ); ?> />
```

### 🔵 XSS — `lite/classes/class-icegram-message-admin.php:625` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/lite/classes/class-icegram-message-admin.php
+++ b/lite/classes/class-icegram-message-admin.php
@@ -625 +625 @@
+														// FIX: esc_html( $message_data['form_layout'] )   /* or esc_attr / wp_kses_post depending on context */
 														value="right" <?php echo ( ! empty( $message_data['form_layout'] ) && "right" == $message_data['form_layout'] ) ? 'checked' : ( empty( $message_data['form_layout'] ) && "right" == $default_form_layout ? 'checked' : '' ); ?> />
```

### 🔵 XSS — `lite/classes/class-icegram-message-admin.php:641` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/lite/classes/class-icegram-message-admin.php
+++ b/lite/classes/class-icegram-message-admin.php
@@ -641 +641 @@
+														// FIX: esc_html( $message_data['form_layout'] )   /* or esc_attr / wp_kses_post depending on context */
 														value="bottom" <?php echo ( ! empty( $message_data['form_layout'] ) && "bottom" == $message_data['form_layout'] ) ? 'checked' : ( empty( $message_data['form_layout'] ) && "bottom" == $default_form_layout ? 'checked' : '' ); ?> />
```

### 🔵 OPTIONS_WRITE — `lite/settings.php:8` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/lite/settings.php
+++ b/lite/settings.php
@@ -8 +8 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( 'icegram_share_love', sanitize_text_field(wp_unslash( $_POST['icegram_share_love']) ) );
```

### 🔵 OPTIONS_WRITE — `lite/settings.php:13` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/lite/settings.php
+++ b/lite/settings.php
@@ -13 +13 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( 'icegram_cache_compatibility', sanitize_text_field(wp_unslash( $_POST['icegram_cache_compatibility']) ) );
```

### 🔵 OPTIONS_WRITE — `lite/settings.php:18` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/lite/settings.php
+++ b/lite/settings.php
@@ -18 +18 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( 'ig_allow_tracking', sanitize_text_field(wp_unslash( $_POST['icegram_track_usage_enable']) ) );
```

### 🟣 BROKEN_ACCESS_CONTROL — `lite/class-icegram.php:64` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ig_dismiss_mailer_promotion_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax dismiss_ig_mailer_promotion_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `lite/class-icegram.php:65` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ig_mailer_notice_clickable`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax mailer_notice_clickable() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `lite/class-icegram.php:76` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ig_dismiss_discount_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax dismiss_discount_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `lite/class-icegram.php:77` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ig_unlock_discount_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax unlock_discount_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `lite/class-icegram.php:550` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lite/class-icegram.php
+++ b/lite/class-icegram.php
@@ -550 +550 @@
+// FIX: wp_http_validate_url( $api_response ) + host allowlist before the request
 $api_response = wp_remote_get( $ig_url, $args );
```

### ⚫ SSRF — `lite/class-icegram.php:2263` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lite/class-icegram.php
+++ b/lite/class-icegram.php
@@ -2263 +2263 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response               = wp_remote_request( $url, $options );
```

### ⚫ XSS — `lite/classes/class-icegram-message-admin.php:154` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lite/classes/class-icegram-message-admin.php
+++ b/lite/classes/class-icegram-message-admin.php
@@ -154 +154 @@
+										// FIX: esc_html( $message_type )   /* or esc_attr / wp_kses_post depending on context */
 										<input id="message_theme_ig_<?php echo esc_attr( $message_type ) ?>" name="message_data[<?php echo esc_attr( $message_id ); ?>][theme][<?php echo esc_attr( $message_type ) ?>]" type="hidden" value="<?php echo esc_attr( $message_data['theme'] ) ?>"></input>
```

### ⚫ XSS — `lite/classes/class-icegram-message-admin.php:183` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lite/classes/class-icegram-message-admin.php
+++ b/lite/classes/class-icegram-message-admin.php
@@ -183 +183 @@
+											// FIX: esc_html( $message_id )   /* or esc_attr / wp_kses_post depending on context */
 											<input id="upload_image" type="text" class="message_field form-input" name="message_data[<?php echo esc_attr( $message_id ); ?>][icon]" value="<?php if ( isset( $message_data['icon'] ) ) {
```

### ⚫ XSS — `lite/classes/class-icegram-message-admin.php:184` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lite/classes/class-icegram-message-admin.php
+++ b/lite/classes/class-icegram-message-admin.php
@@ -184 +184 @@
+												// FIX: esc_html( $message_data['icon'] )   /* or esc_attr / wp_kses_post depending on context */
 												echo esc_attr( $message_data['icon'] );
```

### ⚫ XSS — `lite/classes/class-icegram-message-admin.php:229` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lite/classes/class-icegram-message-admin.php
+++ b/lite/classes/class-icegram-message-admin.php
@@ -229 +229 @@
+														// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 														<option value="<?php echo esc_attr( $value ) ?>" <?php echo ( ! empty( $message_data['animation'] ) && esc_attr( $value ) == $message_data['animation'] ) ? 'selected' : ''; ?>><?php echo esc_html( $label ) ?></option>
```

### ⚫ XSS — `lite/classes/class-icegram-message-admin.php:459` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lite/classes/class-icegram-message-admin.php
+++ b/lite/classes/class-icegram-message-admin.php
@@ -459 +459 @@
+												// FIX: esc_html( $message_id )   /* or esc_attr / wp_kses_post depending on context */
 												<input style="width:auto" type="text" class="message_field form-input" name="message_data[<?php echo esc_attr($message_id); ?>][label]" id="message_label" value="<?php if ( isset( $message_data['label'] ) ) {
```

### ⚫ XSS — `lite/classes/class-icegram-message-admin.php:460` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lite/classes/class-icegram-message-admin.php
+++ b/lite/classes/class-icegram-message-admin.php
@@ -460 +460 @@
+												// FIX: esc_html( $message_data['label'] )   /* or esc_attr / wp_kses_post depending on context */
 												echo esc_attr( $message_data['label'] );
```

### ⚫ XSS — `lite/classes/class-icegram-message-admin.php:512` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lite/classes/class-icegram-message-admin.php
+++ b/lite/classes/class-icegram-message-admin.php
@@ -512 +512 @@
+										// FIX: esc_html( $message_id )   /* or esc_attr / wp_kses_post depending on context */
 										<label><input class="form-checkbox mr-1 show_custom_code_options" type="checkbox" name="message_data[<?php echo esc_attr($message_id); ?>][use_custom_code]" id="message_use_custom_code" value="yes" <?php checked( ! empty( $message_data['use_custom_code'] ) ? $message_data['use_custom_code'] : '', 'yes' ); ?>/> <?php esc_html_e( 'Add custom code for this message', 'icegram' ); ?></label>
```

### ⚫ XSS — `lite/classes/class-icegram-message-admin.php:582` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lite/classes/class-icegram-message-admin.php
+++ b/lite/classes/class-icegram-message-admin.php
@@ -582 +582 @@
+													// FIX: esc_html( $bg_img )   /* or esc_attr / wp_kses_post depending on context */
 													<option style="<?php echo esc_attr( $bg_img ); ?>" <?php echo ( ! empty( $message_data['form_style'] ) && strtolower( str_replace( ' ', '_', $style['name'] ) ) == $message_data['form_style'] ) ? 'selected' : ''; ?> value="<?php echo esc_attr( $style_key ); ?>"
```

### ⚫ XSS — `lite/classes/class-icegram-message-admin.php:761` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lite/classes/class-icegram-message-admin.php
+++ b/lite/classes/class-icegram-message-admin.php
@@ -761 +761 @@
+												// FIX: esc_html( $message_id )   /* or esc_attr / wp_kses_post depending on context */
 												<input class="form-radio" type="radio" id="radio01_<?php echo esc_attr( $message_id ); ?>" name="message_data[<?php echo esc_attr( $message_id ); ?>][position][ig_default]" value="00" <?php echo ( ! empty( $message_data['position'] ) && "00" == $message_data['position'] ) ? 'checked' : ''; ?> />
```

### ⚫ XSS — `lite/classes/class-icegram-message-admin.php:775` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lite/classes/class-icegram-message-admin.php
+++ b/lite/classes/class-icegram-message-admin.php
@@ -775 +775 @@
+												// FIX: esc_html( $message_id )   /* or esc_attr / wp_kses_post depending on context */
 												<input class="form-radio" type="radio" id="radio02_<?php echo esc_attr( $message_id ); ?>" name="message_data[<?php echo esc_attr( $message_id ); ?>][position][ig_default]" value="01" <?php echo ( ! empty( $message_data['position'] ) && "01" == $message_data['position'] ) ? 'checked' : ''; ?> />
```

### ⚫ XSS — `lite/classes/class-icegram-message-admin.php:787` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lite/classes/class-icegram-message-admin.php
+++ b/lite/classes/class-icegram-message-admin.php
@@ -787 +787 @@
+												// FIX: esc_html( $message_id )   /* or esc_attr / wp_kses_post depending on context */
 												<input class="form-radio" type="radio" id="radio03_<?php echo esc_attr( $message_id ); ?>" name="message_data[<?php echo esc_attr( $message_id ); ?>][position][ig_default]" value="02" <?php echo ( ! empty( $message_data['position'] ) && "02" == $message_data['position'] ) ? 'checked' : ''; ?> />
```

### ⚫ XSS — `lite/classes/class-icegram-message-admin.php:799` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lite/classes/class-icegram-message-admin.php
+++ b/lite/classes/class-icegram-message-admin.php
@@ -799 +799 @@
+												// FIX: esc_html( $message_id )   /* or esc_attr / wp_kses_post depending on context */
 												<input class="form-radio" type="radio" id="radio04_<?php echo esc_attr( $message_id ); ?>" name="message_data[<?php echo esc_attr( $message_id ); ?>][position][ig_default]" value="10" <?php echo ( ! empty( $message_data['position'] ) && "10" == $message_data['position'] ) ? 'checked' : ''; ?> />
```

### ⚫ XSS — `lite/classes/class-icegram-message-admin.php:812` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lite/classes/class-icegram-message-admin.php
+++ b/lite/classes/class-icegram-message-admin.php
@@ -812 +812 @@
-												<input class="form-radio" type="radio" id="radio05_<?php echo esc_attr( $message_id ); ?>" name="message_data[<?php echo esc_attr( $message_id ); ?>][position][ig_default]" value="11" <?php echo ( ! empty( $message_data['position'] ) && "11" == $message_data['position'] ) ? 'checked' : ''; ?> />												
+												// FIX: esc_html( $message_id )   /* or esc_attr / wp_kses_post depending on context */
+												<input class="form-radio" type="radio" id="radio05_<?php echo esc_attr( $message_id ); ?>" name="message_data[<?php echo esc_attr( $message_id ); ?>][position][ig_default]" value="11" <?php echo ( ! empty( $message_data['position'] ) && "11" == $message_data['position'] ) ? 'checked' : ''; ?> />
```

### ⚫ XSS — `lite/classes/class-icegram-message-admin.php:822` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lite/classes/class-icegram-message-admin.php
+++ b/lite/classes/class-icegram-message-admin.php
@@ -822 +822 @@
+												// FIX: esc_html( $message_id )   /* or esc_attr / wp_kses_post depending on context */
 												<input class="form-radio" type="radio" id="radio06_<?php echo esc_attr( $message_id ); ?>" name="message_data[<?php echo esc_attr( $message_id ); ?>][position][ig_default]" value="12" <?php echo ( ! empty( $message_data['position'] ) && "12" == $message_data['position'] ) ? 'checked' : ''; ?> />
```

### ⚫ XSS — `lite/classes/class-icegram-message-admin.php:837` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lite/classes/class-icegram-message-admin.php
+++ b/lite/classes/class-icegram-message-admin.php
@@ -837 +837 @@
+												// FIX: esc_html( $message_id )   /* or esc_attr / wp_kses_post depending on context */
 												<input class="form-radio" type="radio" id="radio07_<?php echo esc_attr( $message_id ); ?>" name="message_data[<?php echo esc_attr( $message_id ); ?>][position][ig_default]" value="20" <?php echo ( ! empty( $message_data['position'] ) && "20" == $message_data['position'] ) ? 'checked' : ''; ?> />
```

### ⚫ XSS — `lite/classes/class-icegram-message-admin.php:854` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lite/classes/class-icegram-message-admin.php
+++ b/lite/classes/class-icegram-message-admin.php
@@ -854 +854 @@
+												// FIX: esc_html( $message_id )   /* or esc_attr / wp_kses_post depending on context */
 												<input class="form-radio" type="radio" id="radio08_<?php echo esc_attr( $message_id ); ?>" name="message_data[<?php echo esc_attr( $message_id ); ?>][position][ig_default]" value="21" <?php echo ( ! empty( $message_data['position'] ) && "21" == $message_data['position'] || ! isset( $message_data['position'] ) ) ? 'checked' : ''; ?> />
```

### ⚫ XSS — `lite/classes/class-icegram-message-admin.php:870` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lite/classes/class-icegram-message-admin.php
+++ b/lite/classes/class-icegram-message-admin.php
@@ -870 +870 @@
+												// FIX: esc_html( $message_id )   /* or esc_attr / wp_kses_post depending on context */
 												<input class="form-radio" type="radio" id="radio09_<?php echo esc_attr( $message_id ); ?>" name="message_data[<?php echo esc_attr( $message_id ); ?>][position][ig_default]" value="22" <?php echo ( ! empty( $message_data['position'] ) && "22" == $message_data['position'] ) ? 'checked' : ''; ?> />
```

---

```
======================================
Round Summary

Target:          icegram
Version:         3.1.43
Finding:         deserialize via maybe_unserialize
Status:          likely_true_positive_dataflow
Candidates:      16  FalsePositives(x-verified): 19
Root Cause:      add_post_meta( $duplicate_id, $key, maybe_unserialize( $value[0] ) );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
