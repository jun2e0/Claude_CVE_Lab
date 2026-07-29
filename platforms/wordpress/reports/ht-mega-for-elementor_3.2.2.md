# Vulnerability Scan Report — `ht-mega-for-elementor` v3.2.2

- Generated: 2026-07-29 03:10:15Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `692a1cb046f676dcb0b68c79fe63ca1fa2313374c9de883b13bd69b654653f5c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 5 |
| ⚫ likely_false_positive | 7 |

## Findings (candidates / confirmed)

### 🟠 XSS — `admin/include/class.theme-builder.php:252` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/include/class.theme-builder.php
+++ b/admin/include/class.theme-builder.php
@@ -252 +252 @@
-                <a class="nav-tab <?php echo !$current_type ? 'nav-tab-active' : ''; ?>" 
+                // FIX: esc_html( $current_type )   /* or esc_attr / wp_kses_post depending on context */
+                <a class="nav-tab <?php echo !$current_type ? 'nav-tab-active' : ''; ?>"
```

### 🟢 XSS — `admin/include/class.theme-builder.php:261` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/include/class.theme-builder.php
+++ b/admin/include/class.theme-builder.php
@@ -261 +261 @@
+// FIX: esc_html( $active )   /* or esc_attr / wp_kses_post depending on context */
 <a class="nav-tab <?php echo $active; ?> <?php echo $is_pro ? 'htmega-pro-tab' : ''; ?>"
```

### 🔵 XSS — `includes/helper-function.php:529` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 3 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/helper-function.php
+++ b/includes/helper-function.php
@@ -529 +529 @@
+        // FIX: esc_html( $user_data )   /* or esc_attr / wp_kses_post depending on context */
         echo htmega_validation_data( $user_data, $messages  ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/helper-function.php:488` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:htmega_ajax_register`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler htmega_ajax_register() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['htmega_register_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `extensions/wc-sales-notification/classes/class.sale_notification.php:20` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wcsales_purchased_products`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler purchased_products() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wcsales-ajax-request'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/include/class.newsletter-data.php:38` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:htmega_newsletter_subscribe`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler process_data() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['htmega-admin-ajax-request'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/include/class.newsletter-data.php:37` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:htmega_newsletter_subscribe`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax process_data() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/include/template-library.php:33` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:htmega_get_templates`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax get_templates_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `admin/include/class-deactivation.php:72` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/include/class-deactivation.php
+++ b/admin/include/class-deactivation.php
@@ -72 +72 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post($this->DATA_CENTER, [
```

### ⚫ XSS — `includes/widgets/htmega_user_register_form.php:2799` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/widgets/htmega_user_register_form.php
+++ b/includes/widgets/htmega_user_register_form.php
@@ -2799 +2799 @@
+                                            // FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
                                             echo sprintf( '<textarea %1$s>%2$s</textarea>', $this->get_render_attribute_string( 'bio_textarea_attr' ), ( isset( $_REQUEST['reg_bio'] ) ? esc_html( $_REQUEST['reg_bio'] ) : NULL ));
```

### ⚫ XSS — `includes/widgets/htmega_user_register_form.php:2912` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/widgets/htmega_user_register_form.php
+++ b/includes/widgets/htmega_user_register_form.php
@@ -2912 +2912 @@
+                                            // FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
                                             echo sprintf( '<textarea %1$s>%2$s</textarea>', $this->get_render_attribute_string( 'bio_textarea_attr' ), ( isset( $_REQUEST['reg_bio'] ) ? esc_html( $_REQUEST['reg_bio'] ) : NULL ));
```

### ⚫ XSS — `includes/widgets/htmega_user_register_form.php:3020` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/widgets/htmega_user_register_form.php
+++ b/includes/widgets/htmega_user_register_form.php
@@ -3020 +3020 @@
+                                                // FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
                                                 echo sprintf( '<textarea %1$s>%2$s</textarea>' ,$this->get_render_attribute_string( 'bio_textarea_attr' ), ( isset( $_REQUEST['reg_bio'] ) ? esc_html( $_REQUEST['reg_bio'] ) : NULL ) );
```

### ⚫ XSS — `includes/widgets/htmega_user_register_form.php:3131` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/widgets/htmega_user_register_form.php
+++ b/includes/widgets/htmega_user_register_form.php
@@ -3131 +3131 @@
+                                            // FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
                                             echo sprintf( '<textarea %1$s>%2$s</textarea>', $this->get_render_attribute_string( 'bio_textarea_attr' ), ( isset( $_REQUEST['reg_bio'] ) ? esc_html( $_REQUEST['reg_bio'] ) : NULL ) );
```

### ⚫ XSS — `includes/widgets/htmega_user_register_form.php:3247` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/widgets/htmega_user_register_form.php
+++ b/includes/widgets/htmega_user_register_form.php
@@ -3247 +3247 @@
+                                            // FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
                                             echo sprintf( '<textarea %1$s>%2$s</textarea>', $this->get_render_attribute_string( 'bio_textarea_attr' ), ( isset( $_REQUEST['reg_bio'] ) ? esc_html( $_REQUEST['reg_bio'] ) : NULL ) );
```

### ⚫ XSS — `includes/widgets/htmega_user_register_form.php:3331` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/widgets/htmega_user_register_form.php
+++ b/includes/widgets/htmega_user_register_form.php
@@ -3331 +3331 @@
+                                        // FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
                                         echo sprintf( '<textarea %1$s>%2$s</textarea>', $this->get_render_attribute_string( 'bio_textarea_attr' ), ( isset( $_REQUEST['reg_bio'] ) ? esc_html( $_REQUEST['reg_bio'] ) : NULL ));
```

---

```
======================================
Round Summary

Target:          ht-mega-for-elementor
Version:         3.2.2
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      8  FalsePositives(x-verified): 7
Root Cause:      <a class="nav-tab <?php echo !$current_type ? 'nav-tab-active' : ''; ?>"
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
