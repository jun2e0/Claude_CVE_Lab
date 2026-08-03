# Vulnerability Scan Report — `mailchimp-subscribe-sm` v4.3.4

- Generated: 2026-08-03 07:44:04Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `20bd416e3715e79030f676b28c63e1726640c1bc545b7643269ce968edc65d39`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 4 |
| 🟣 authz_review | 34 |
| ⚫ likely_false_positive | 14 |

## Findings (candidates / confirmed)

### 🟠 XSS — `admin/classes/ajax-requests-class.php:2613` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/classes/ajax-requests-class.php
+++ b/admin/classes/ajax-requests-class.php
@@ -2613 +2613 @@
+// FIX: esc_html( $result )   /* or esc_attr / wp_kses_post depending on context */
 echo $result;
```

### 🟢 XSS — `admin/classes/ajax-requests-class.php:2574` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/classes/ajax-requests-class.php
+++ b/admin/classes/ajax-requests-class.php
@@ -2574 +2574 @@
+// FIX: esc_html( $result )   /* or esc_attr / wp_kses_post depending on context */
 echo $result;
```

### 🔵 OPTIONS_WRITE — `admin/classes/ajax-requests-class-older-php-version.php:200` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/classes/ajax-requests-class-older-php-version.php
+++ b/admin/classes/ajax-requests-class-older-php-version.php
@@ -200 +200 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		$ulpb_setting_option =	update_option( 'page_builder_SupportedPostTypes',$selectedPostTypes);
```

### 🔵 XSS — `admin/classes/ajax-requests-class-older-php-version.php:2256` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/classes/ajax-requests-class-older-php-version.php
+++ b/admin/classes/ajax-requests-class-older-php-version.php
@@ -2256 +2256 @@
+			// FIX: esc_html( $ulpb_entered_shortcode )   /* or esc_attr / wp_kses_post depending on context */
 			echo do_shortcode( $ulpb_entered_shortcode );
```

### 🔵 OPTIONS_WRITE — `admin/classes/ajax-requests-class.php:250` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/classes/ajax-requests-class.php
+++ b/admin/classes/ajax-requests-class.php
@@ -250 +250 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		$ulpb_setting_option =	update_option( 'page_builder_SupportedPostTypes',$selectedPostTypes);
```

### 🔵 XSS — `admin/classes/ajax-requests-class.php:2756` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/classes/ajax-requests-class.php
+++ b/admin/classes/ajax-requests-class.php
@@ -2756 +2756 @@
+			// FIX: esc_html( $ulpb_entered_shortcode )   /* or esc_attr / wp_kses_post depending on context */
 			echo do_shortcode( $ulpb_entered_shortcode );
```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/ajax-requests-class-older-php-version.php:23` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:smfb_subscribeForm_data`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler smfb_subscribeForm_ajax() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['POPB_send_Subsform_data'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/ajax-requests-class-older-php-version.php:26` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:smfb_formBuilderEmail_ajax`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler smfb_formBuilderEmail_ajax() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['POPB_send_form_data'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/ajax-requests-class-older-php-version.php:29` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:smfb_subscribeForm_mailchimp_data`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler smfb_subscribeForm_mailchimp_ajax() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['POPB_send_Subsform_data'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/ajax-requests-class-older-php-version.php:32` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:smfb_cta_click_conversion_record`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler smfb_cta_click_conversion_record() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/ajax-requests-class-older-php-version.php:58` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:smfb_popup_closed`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler smfb_popup_closed() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['MSFB_close_confirmation'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/ajax-requests-class-older-php-version.php:21` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:smfb_settings_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax smfb_settings_page_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/ajax-requests-class-older-php-version.php:24` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:smfb_subscribeForm_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax smfb_subscribeForm_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/ajax-requests-class-older-php-version.php:27` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:smfb_formBuilderEmail_ajax`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax smfb_formBuilderEmail_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/ajax-requests-class-older-php-version.php:30` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:smfb_subscribeForm_mailchimp_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax smfb_subscribeForm_mailchimp_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/ajax-requests-class-older-php-version.php:33` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:smfb_cta_click_conversion_record`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax smfb_cta_click_conversion_record() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/ajax-requests-class-older-php-version.php:50` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:smfb_empty_form_builder_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax smfb_empty_form_builder_data() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/ajax-requests-class-older-php-version.php:52` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:smfb_delete_form_builder_entry`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax smfb_delete_form_builder_entry() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/ajax-requests-class-older-php-version.php:54` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:smfb_delete_optin_analytics`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax smfb_delete_optin_analytics() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/ajax-requests-class-older-php-version.php:59` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:smfb_popup_closed`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax smfb_popup_closed() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/ajax-requests-class-older-php-version.php:63` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:smfb_aweber_connect`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax smfb_aweber_connect() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/ajax-requests-class-older-php-version.php:68` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:smfb_getConstantContactLists`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax smfb_getConstantContactLists() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/ajax-requests-class.php:23` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:smfb_subscribeForm_data`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler smfb_subscribeForm_ajax() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['POPB_send_Subsform_data'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/ajax-requests-class.php:26` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:smfb_formBuilderEmail_ajax`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler smfb_formBuilderEmail_ajax() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['POPB_send_form_data'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/ajax-requests-class.php:29` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:smfb_subscribeForm_mailchimp_data`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler smfb_subscribeForm_mailchimp_ajax() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['POPB_send_Subsform_data'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/ajax-requests-class.php:32` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:smfb_cta_click_conversion_record`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler smfb_cta_click_conversion_record() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/ajax-requests-class.php:58` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:smfb_popup_closed`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler smfb_popup_closed() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['MSFB_close_confirmation'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/ajax-requests-class.php:21` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:smfb_settings_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax smfb_settings_page_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/ajax-requests-class.php:24` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:smfb_subscribeForm_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax smfb_subscribeForm_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/ajax-requests-class.php:27` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:smfb_formBuilderEmail_ajax`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax smfb_formBuilderEmail_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/ajax-requests-class.php:30` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:smfb_subscribeForm_mailchimp_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax smfb_subscribeForm_mailchimp_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/ajax-requests-class.php:33` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:smfb_cta_click_conversion_record`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax smfb_cta_click_conversion_record() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/ajax-requests-class.php:50` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:smfb_empty_form_builder_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax smfb_empty_form_builder_data() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/ajax-requests-class.php:52` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:smfb_delete_form_builder_entry`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax smfb_delete_form_builder_entry() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/ajax-requests-class.php:54` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:smfb_delete_optin_analytics`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax smfb_delete_optin_analytics() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/ajax-requests-class.php:59` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:smfb_popup_closed`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax smfb_popup_closed() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/ajax-requests-class.php:63` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:smfb_aweber_connect`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax smfb_aweber_connect() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/ajax-requests-class.php:70` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:smfb_getConstantContactLists`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax smfb_getConstantContactLists() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/ajax-requests-class.php:72` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sm_popb_enable_safe_mode`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax sm_popb_enable_safe_mode() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `mun/inc/class-pluginops-form-loader.php:18` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:pluginops_sm_delete_form`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax deleteForm() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `integrations/drip/Drip.php:55` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/integrations/drip/Drip.php
+++ b/integrations/drip/Drip.php
@@ -55 +55 @@
+				// FIX: use an allowlist; validate_file($input) and restrict to a known base dir
 				$input = file_get_contents("php://input");
```

### ⚫ SSRF — `admin/classes/ajax-requests-class-older-php-version.php:2133` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/classes/ajax-requests-class-older-php-version.php
+++ b/admin/classes/ajax-requests-class-older-php-version.php
@@ -2133 +2133 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( 'https://'.$server.'.api.mailchimp.com/3.0/lists/'.$listid.'/interest-categories/', array(
```

### ⚫ SSRF — `admin/classes/ajax-requests-class-older-php-version.php:2158` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/classes/ajax-requests-class-older-php-version.php
+++ b/admin/classes/ajax-requests-class-older-php-version.php
@@ -2158 +2158 @@
+// FIX: wp_http_validate_url( $responseThree ) + host allowlist before the request
 $responseThree = wp_remote_get( 'https://'.$server.'.api.mailchimp.com/3.0/lists/'.$listid.'/interest-categories/'.$value->id.'/interests/',
```

### ⚫ SSRF — `admin/classes/ajax-requests-class.php:2646` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/classes/ajax-requests-class.php
+++ b/admin/classes/ajax-requests-class.php
@@ -2646 +2646 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( $url, array(
```

### ⚫ LFI — `admin/classes/ajax-requests-class-older-php-version.php:113` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/classes/ajax-requests-class-older-php-version.php
+++ b/admin/classes/ajax-requests-class-older-php-version.php
@@ -113 +113 @@
+				// FIX: use an allowlist; validate_file($data) and restrict to a known base dir
 				$data = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ SSRF — `admin/classes/ajax-requests-class-older-php-version.php:894` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_remote, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/classes/ajax-requests-class-older-php-version.php
+++ b/admin/classes/ajax-requests-class-older-php-version.php
@@ -894 +894 @@
+				        // FIX: wp_http_validate_url( $output ) + host allowlist before the request
 				        $output = wp_remote_post( 'https://www.google.com/recaptcha/api/siteverify?secret='.$gresecret.'&response='.$_POST['g-recaptcha-response'] );
```

### ⚫ SSRF — `admin/classes/ajax-requests-class-older-php-version.php:913` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `curl_exec`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/classes/ajax-requests-class-older-php-version.php
+++ b/admin/classes/ajax-requests-class-older-php-version.php
@@ -913 +913 @@
+						// FIX: wp_http_validate_url( $output ) + host allowlist before the request
 						$output = curl_exec($ch);
```

### ⚫ SSRF — `admin/classes/ajax-requests-class.php:966` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_remote, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/classes/ajax-requests-class.php
+++ b/admin/classes/ajax-requests-class.php
@@ -966 +966 @@
+				        // FIX: wp_http_validate_url( $output ) + host allowlist before the request
 				        $output = wp_remote_post( 'https://www.google.com/recaptcha/api/siteverify?secret='.$gresecret.'&response='.$_POST['g-recaptcha-response'] );
```

### ⚫ SSRF — `admin/classes/ajax-requests-class.php:985` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `curl_exec`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/classes/ajax-requests-class.php
+++ b/admin/classes/ajax-requests-class.php
@@ -985 +985 @@
+						// FIX: wp_http_validate_url( $output ) + host allowlist before the request
 						$output = curl_exec($ch);
```

### ⚫ SSRF — `admin/classes/ajax-requests-class.php:2562` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 3 engines agree input reaches wp_remote, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/classes/ajax-requests-class.php
+++ b/admin/classes/ajax-requests-class.php
@@ -2562 +2562 @@
+				// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 				$response = wp_remote_get( 'https://'.$server.'.api.mailchimp.com/3.0/lists/'.$listid.'/interest-categories/', array(
```

### ⚫ SSRF — `admin/classes/ajax-requests-class.php:2586` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 3 engines agree input reaches wp_remote, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/classes/ajax-requests-class.php
+++ b/admin/classes/ajax-requests-class.php
@@ -2586 +2586 @@
-			$responseThree = wp_remote_get( 'https://'.$server.'.api.mailchimp.com/3.0/lists/'.$listid.'/interest-categories/'.$value->id.'/interests/', 
+			// FIX: wp_http_validate_url( $responseThree ) + host allowlist before the request
+			$responseThree = wp_remote_get( 'https://'.$server.'.api.mailchimp.com/3.0/lists/'.$listid.'/interest-categories/'.$value->id.'/interests/',
```

### ⚫ SSRF — `admin/classes/ajax-requests-class.php:1667` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/classes/ajax-requests-class.php
+++ b/admin/classes/ajax-requests-class.php
@@ -1667 +1667 @@
+			    // FIX: wp_http_validate_url( $response ) + host allowlist before the request
 			    $response = wp_remote_post( 'https://'.$server.'.api.mailchimp.com/3.0/lists/'.$listid.'/members/' . $userid, array(
```

### ⚫ SSRF — `admin/classes/ajax-requests-class.php:1692` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `curl_setopt_url`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/classes/ajax-requests-class.php
+++ b/admin/classes/ajax-requests-class.php
@@ -1692 +1692 @@
+			    // FIX: wp_http_validate_url( $ch ) + host allowlist before the request
 			    curl_setopt($ch, CURLOPT_URL, 'https://'.$server.'.api.mailchimp.com/3.0/lists/'.$listid.'/members/' . $userid);
```

### ⚫ XSS — `admin/classes/ajax-requests-class-older-php-version.php:107` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/classes/ajax-requests-class-older-php-version.php
+++ b/admin/classes/ajax-requests-class-older-php-version.php
@@ -107 +107 @@
+		   		// FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
 		   		echo json_encode( $data );
```

---

```
======================================
Round Summary

Target:          mailchimp-subscribe-sm
Version:         4.3.4
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      40  FalsePositives(x-verified): 14
Root Cause:      echo $result;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
