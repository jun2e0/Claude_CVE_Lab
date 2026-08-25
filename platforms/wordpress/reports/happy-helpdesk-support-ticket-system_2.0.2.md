# Vulnerability Scan Report — `happy-helpdesk-support-ticket-system` v2.0.2

- Generated: 2026-08-25 10:20:18Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `dc0b63953bb39db24a8ba778c2db5a912a4d3f5620ec84917d18877ebb6ab0bb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 4 |
| 🟣 authz_review | 2 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 13 |

## Findings (candidates / confirmed)

### 🟠 XSS — `admin/settings-helper.php:505` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches printf with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/admin/settings-helper.php
+++ b/admin/settings-helper.php
@@ -505 +505 @@
+				// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 				printf( "<option value='%s' %s>%s</option>", esc_attr( $value ), selected( $saved, $value ), esc_html( $text ) );
```

### 🟡 XSS — `frontend/problem-form.php:611` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/frontend/problem-form.php
+++ b/frontend/problem-form.php
@@ -611 +611 @@
+// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 printf( '<option value="%s" %s>%s</option>', esc_attr( $value ), selected( $submit_value, $value ), esc_html( $label ) );
```

### 🟡 SSRF — `inc/functions.php:1937` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/functions.php
+++ b/inc/functions.php
@@ -1937 +1937 @@
+// FIX: wp_http_validate_url( $verify ) + host allowlist before the request
 $verify = wp_remote_post(
```

### 🟡 DESERIALIZE — `inc/happy-categories.php:428` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/happy-categories.php
+++ b/inc/happy-categories.php
@@ -428 +428 @@
+// FIX: json_decode($conditions) OR unserialize($conditions, ['allowed_classes' => false])
 $conditions             = maybe_unserialize( $raw_conditions );
```

### 🟡 DESERIALIZE — `inc/happy-categories.php:607` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/happy-categories.php
+++ b/inc/happy-categories.php
@@ -607 +607 @@
+// FIX: json_decode($conditions) OR unserialize($conditions, ['allowed_classes' => false])
 $conditions = maybe_unserialize( $conditions );
```

### 🟢 XSS — `admin/happy-settings.php:1391` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/happy-settings.php
+++ b/admin/happy-settings.php
@@ -1391 +1391 @@
+// FIX: esc_html( $is_day_off )   /* or esc_attr / wp_kses_post depending on context */
 <tr class="<?php echo $is_day_off ? 'is-day-off' : ''; ?>">
```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/ajax.php:31` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:happy_reply_autosearch`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler happy_reply_autosearch() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['helpdesk_security'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/setup-wizard.php:19` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:happy_setup_wizard_action`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler happy_reply_autosearch() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['helpdesk_security'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ DESERIALIZE — `admin/admin.php:503` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/admin.php
+++ b/admin/admin.php
@@ -503 +503 @@
+// FIX: json_decode($new_post_id) OR unserialize($new_post_id, ['allowed_classes' => false])
 add_post_meta( $new_post_id, $key, maybe_unserialize( $value ) );
```

### ⚫ XSS — `admin/happy-settings.php:1609` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/happy-settings.php
+++ b/admin/happy-settings.php
@@ -1609 +1609 @@
+                        // FIX: esc_html( $helpdesk_field_mapping_setting['subject'] )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="text" name="helpdesk_field_mapping[subject]" class="happy_field" placeholder="Enter slug field" value="<?php echo esc_attr( $helpdesk_field_mapping_setting['subject'] ?? '' ); ?>">
```

### ⚫ XSS — `admin/happy-settings.php:1619` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/happy-settings.php
+++ b/admin/happy-settings.php
@@ -1619 +1619 @@
+                        // FIX: esc_html( $helpdesk_field_mapping_setting['description'] )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="text" name="helpdesk_field_mapping[description]" class="happy_field" placeholder="Enter slug field" value="<?php echo esc_attr( $helpdesk_field_mapping_setting['description'] ?? '' ); ?>">
```

### ⚫ XSS — `admin/happy-settings.php:1629` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/happy-settings.php
+++ b/admin/happy-settings.php
@@ -1629 +1629 @@
+                        // FIX: esc_html( $helpdesk_field_mapping_setting['category'] )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="text" name="helpdesk_field_mapping[category]" class="happy_field" placeholder="Enter slug field" value="<?php echo esc_attr( $helpdesk_field_mapping_setting['category'] ?? '' ); ?>">
```

### ⚫ XSS — `frontend/frontend.php:472` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/frontend/frontend.php
+++ b/frontend/frontend.php
@@ -472 +472 @@
+							// FIX: esc_html( $create_ticket_page_id )   /* or esc_attr / wp_kses_post depending on context */
 							<a href="<?php echo esc_url( get_permalink( $create_ticket_page_id ) ); ?>" target="_blank" class="happy-btn happy-create-ticket-button"><i
```

### ⚫ XSS — `frontend/frontend.php:776` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/frontend/frontend.php
+++ b/frontend/frontend.php
@@ -776 +776 @@
+                                // FIX: esc_html( $create_ticket_page_id )   /* or esc_attr / wp_kses_post depending on context */
                                 <a href="<?php echo esc_url( get_permalink( $create_ticket_page_id ) ); ?>" target="_blank" class="happy-btn happy-create-ticket-button"><i
```

### ⚫ XSS — `frontend/problem-form.php:694` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/frontend/problem-form.php
+++ b/frontend/problem-form.php
@@ -694 +694 @@
+            // FIX: esc_html( $message_term_conditional )   /* or esc_attr / wp_kses_post depending on context */
             <label class="form-check-label" for="happy_term_conditional"><?php echo esc_html( $message_term_conditional ); ?></label>
```

### ⚫ XSS — `frontend/problem-form.php:708` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/frontend/problem-form.php
+++ b/frontend/problem-form.php
@@ -708 +708 @@
+            // FIX: esc_html( $message_gdpr )   /* or esc_attr / wp_kses_post depending on context */
             <label class="form-check-label" for="happy_gdpr"><?php echo esc_html( $message_gdpr ); ?></label>
```

### ⚫ XSS — `inc/happy-replies.php:527` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/happy-replies.php
+++ b/inc/happy-replies.php
@@ -527 +527 @@
+                                                        // FIX: esc_html( $upload_button_text )   /* or esc_attr / wp_kses_post depending on context */
                                                         <button class="happy_upload_button button normal happy-button" type="button"><?php echo wp_kses_post( $upload_button_text ); ?></button>
```

### ⚫ XSS — `inc/happy-replies.php:537` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/happy-replies.php
+++ b/inc/happy-replies.php
@@ -537 +537 @@
+                                                // FIX: esc_html( $file_size )   /* or esc_attr / wp_kses_post depending on context */
                                                 <span><?php printf( esc_html__( 'Maximum file size allowed is %s KB.', 'happy-helpdesk-support-ticket-system' ), esc_html( $file_size ) );//phpcs:ignore WordPress.WP.I18n.MissingTranslatorsComment
```

### ⚫ XSS — `templates/pages/page-thank-you.php:64` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/pages/page-thank-you.php
+++ b/templates/pages/page-thank-you.php
@@ -64 +64 @@
+				// FIX: esc_html( $thank_you_editor )   /* or esc_attr / wp_kses_post depending on context */
 				echo wp_kses_post( $thank_you_editor );
```

### ⚫ XSS — `templates/pages/page-thank-you.php:72` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/pages/page-thank-you.php
+++ b/templates/pages/page-thank-you.php
@@ -72 +72 @@
+				// FIX: esc_html( $ticket_link )   /* or esc_attr / wp_kses_post depending on context */
 				<a class="happy-thank-you-btn happy-thank-you-btn-primary" href="<?php echo esc_url( apply_filters( 'happy_get_thank_you_url', $ticket_link, $support_page_id ) ); ?>">
```

### ⚫ XSS — `templates/template-404.php:13` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/template-404.php
+++ b/templates/template-404.php
@@ -13 +13 @@
+            // FIX: esc_html( $page_404_mess )   /* or esc_attr / wp_kses_post depending on context */
             <p><?php echo esc_html( $page_404_mess ) ?></p>
```

---

```
======================================
Round Summary

Target:          happy-helpdesk-support-ticket-system
Version:         2.0.2
Finding:         xss via printf
Status:          likely_true_positive
Candidates:      8  FalsePositives(x-verified): 13
Root Cause:      printf( "<option value='%s' %s>%s</option>", esc_attr( $value ), selected( $save
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
