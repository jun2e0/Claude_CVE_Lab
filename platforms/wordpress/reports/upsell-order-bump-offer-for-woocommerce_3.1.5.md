# Vulnerability Scan Report — `upsell-order-bump-offer-for-woocommerce` v3.1.5

- Generated: 2026-08-10 22:31:58Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `de824ccc6b3d49b6ea90b9000db4bc09591d5d8b8a1262071304900c6cfd89e6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 7 |
| 🟣 authz_review | 4 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 4 |
| ⚫ likely_false_positive | 42 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `includes/class-upsell-order-bump-talk-to-expert-form.php:212` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-upsell-order-bump-talk-to-expert-form.php
+++ b/includes/class-upsell-order-bump-talk-to-expert-form.php
@@ -212 +212 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( self::get_hubspot_endpoint(), self::get_hubspot_request_args( $sanitized_data ) );
```

### 🔵 OPTIONS_WRITE — `includes/class-upsell-order-bump-offer-for-woocommerce-global-functions.php:9901` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/class-upsell-order-bump-offer-for-woocommerce-global-functions.php
+++ b/includes/class-upsell-order-bump-offer-for-woocommerce-global-functions.php
@@ -9901 +9901 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( 'wc_dynamic_discount_amount', floatval( $_POST['discount_amount'] ?? 0 ) );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wpswings-onboarding-helper.php:127` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:send_onboarding_data`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler send_onboarding_data() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wps_onboarding_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wpswings-onboarding-helper.php:131` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:skip_onboarding_popup`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler skip_onboarding_popup() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wpswings-onboarding-helper.php:126` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:send_onboarding_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax send_onboarding_data() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wpswings-onboarding-helper.php:130` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:skip_onboarding_popup`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax skip_onboarding_popup() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `admin/partials/templates/wps-post-list-offer-section.php:157` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=wps_wocuf_funnels_list)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `admin/partials/templates/wps-pre-list-offer-section.php:266` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=wps_ubo_bump_list)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `admin/partials/templates/wps-ubo-lite-list.php:437` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=wps_ubo_bump_list)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `admin/class-upsell-order-bump-offer-for-woocommerce-admin.php:1488` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler return_funnel_offer_section_content is [ANY-LOGGED-IN? | HIGH] with guard=wps_wocuf_nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `admin/class-upsell-order-bump-offer-for-woocommerce-admin.php:2073` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler activate_respective_offer_template is [ANY-LOGGED-IN? | HIGH] with guard=wps_wocuf_nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `admin/partials/upsell-order-bump-offer-for-woocommerce-incompatible.php:25` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `SQL write (non-$wpdb handle)`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler @file:admin\partials\upsell-order-bump-offer-for-woocommerce-incompatible.php is [ANY-LOGGED-IN? | HIGH] with guard=wps-upsell-auth-nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `admin/partials/templates/wps-ubo-lite-list.php:30` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:MED+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler @file:admin\partials\templates\wps-ubo-lite-list.php is [ANY-LOGGED-IN? | MED+SENSITIVE] with guard=wps-upsell-auth-nonce and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `public/class-upsell-order-bump-offer-for-woocommerce-public.php:800` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/public/class-upsell-order-bump-offer-for-woocommerce-public.php
+++ b/public/class-upsell-order-bump-offer-for-woocommerce-public.php
@@ -800 +800 @@
+// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( $response );
```

### ⚫ XSS — `public/class-upsell-order-bump-offer-for-woocommerce-public.php:814` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/public/class-upsell-order-bump-offer-for-woocommerce-public.php
+++ b/public/class-upsell-order-bump-offer-for-woocommerce-public.php
@@ -814 +814 @@
+// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( $response );
```

### ⚫ XSS — `public/class-upsell-order-bump-offer-for-woocommerce-public.php:823` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/public/class-upsell-order-bump-offer-for-woocommerce-public.php
+++ b/public/class-upsell-order-bump-offer-for-woocommerce-public.php
@@ -823 +823 @@
+// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( $response );
```

### ⚫ XSS — `public/class-upsell-order-bump-offer-for-woocommerce-public.php:2138` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/public/class-upsell-order-bump-offer-for-woocommerce-public.php
+++ b/public/class-upsell-order-bump-offer-for-woocommerce-public.php
@@ -2138 +2138 @@
+// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( $response );
```

### ⚫ XSS — `public/class-upsell-order-bump-offer-for-woocommerce-public.php:2152` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/public/class-upsell-order-bump-offer-for-woocommerce-public.php
+++ b/public/class-upsell-order-bump-offer-for-woocommerce-public.php
@@ -2152 +2152 @@
+// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( $response );
```

### ⚫ XSS — `public/class-upsell-order-bump-offer-for-woocommerce-public.php:2161` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/public/class-upsell-order-bump-offer-for-woocommerce-public.php
+++ b/public/class-upsell-order-bump-offer-for-woocommerce-public.php
@@ -2161 +2161 @@
+// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( $response );
```

### ⚫ XSS — `admin/class-upsell-order-bump-offer-for-woocommerce-admin.php:2213` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-upsell-order-bump-offer-for-woocommerce-admin.php
+++ b/admin/class-upsell-order-bump-offer-for-woocommerce-admin.php
@@ -2213 +2213 @@
+					// FIX: esc_html( $_GET['wps_wocuf_pro_upsell_filter'] )   /* or esc_attr / wp_kses_post depending on context */
 					<option value="all" <?php echo 'all' === sanitize_key( wp_unslash( $_GET['wps_wocuf_pro_upsell_filter'] ) ) ? 'selected=selected' : ''; ?>><?php esc_html_e( 'All Orders', 'upsell-order-bump-offer-for-woocommerce' ); ?></option>
```

### ⚫ XSS — `admin/class-upsell-order-bump-offer-for-woocommerce-admin.php:2214` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-upsell-order-bump-offer-for-woocommerce-admin.php
+++ b/admin/class-upsell-order-bump-offer-for-woocommerce-admin.php
@@ -2214 +2214 @@
+					// FIX: esc_html( $_GET['wps_wocuf_pro_upsell_filter'] )   /* or esc_attr / wp_kses_post depending on context */
 					<option value="no_upsells" <?php echo 'no_upsells' === sanitize_key( wp_unslash( $_GET['wps_wocuf_pro_upsell_filter'] ) ) ? 'selected=selected' : ''; ?>><?php esc_html_e( 'No Upsell Orders', 'upsell-order-bump-offer-for-woocommerce' ); ?></option>
```

### ⚫ XSS — `admin/class-upsell-order-bump-offer-for-woocommerce-admin.php:2215` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-upsell-order-bump-offer-for-woocommerce-admin.php
+++ b/admin/class-upsell-order-bump-offer-for-woocommerce-admin.php
@@ -2215 +2215 @@
+					// FIX: esc_html( $_GET['wps_wocuf_pro_upsell_filter'] )   /* or esc_attr / wp_kses_post depending on context */
 					<option value="all_upsells" <?php echo 'all_upsells' === sanitize_key( wp_unslash( $_GET['wps_wocuf_pro_upsell_filter'] ) ) ? 'selected=selected' : ''; ?>><?php esc_html_e( 'Only Upsell Orders', 'upsell-order-bump-offer-for-woocommerce' ); ?></option>
```

### ⚫ XSS — `admin/partials/upsell-order-bump-offer-for-woocommerce-admin-display.php:107` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/upsell-order-bump-offer-for-woocommerce-admin-display.php
+++ b/admin/partials/upsell-order-bump-offer-for-woocommerce-admin-display.php
@@ -107 +107 @@
+					// FIX: esc_html( $_GET['sub_tab'] )   /* or esc_attr / wp_kses_post depending on context */
 					<a class="sub-tab <?php echo esc_html('pre-global-sect' === $_GET['sub_tab'] ? 'nav-tab-active' : ''); ?>" href="?page=upsell-order-bump-offer-for-woocommerce-setting&tab=global-setting&sub_tab=pre-global-sect"><?php esc_html_e('Order Bump', 'upsell-order-bump-offer-for-woocommerce'); ?></a>
```

### ⚫ XSS — `admin/partials/upsell-order-bump-offer-for-woocommerce-admin-display.php:109` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/upsell-order-bump-offer-for-woocommerce-admin-display.php
+++ b/admin/partials/upsell-order-bump-offer-for-woocommerce-admin-display.php
@@ -109 +109 @@
+						// FIX: esc_html( $_GET['sub_tab'] )   /* or esc_attr / wp_kses_post depending on context */
 						<a class="sub-tab <?php echo esc_html('post-global-sect' === $_GET['sub_tab'] ? 'nav-tab-active' : ''); ?>" href="?page=wps-wocuf-pro-setting"><?php esc_html_e('Upsell Funnel', 'upsell-order-bump-offer-for-woocommerce'); ?></a>
```

### ⚫ XSS — `admin/partials/upsell-order-bump-offer-for-woocommerce-admin-display.php:111` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/upsell-order-bump-offer-for-woocommerce-admin-display.php
+++ b/admin/partials/upsell-order-bump-offer-for-woocommerce-admin-display.php
@@ -111 +111 @@
+						// FIX: esc_html( $_GET['sub_tab'] )   /* or esc_attr / wp_kses_post depending on context */
 						<a class="sub-tab <?php echo esc_html('post-global-sect' === $_GET['sub_tab'] ? 'nav-tab-active' : ''); ?>" href="?page=upsell-order-bump-offer-for-woocommerce-setting&tab=global-setting&sub_tab=post-global-sect"><?php esc_html_e('Upsell Funnel', 'upsell-order-bump-offer-for-woocommerce'); ?></a>
```

### ⚫ XSS — `admin/partials/upsell-order-bump-offer-for-woocommerce-admin-display.php:114` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/upsell-order-bump-offer-for-woocommerce-admin-display.php
+++ b/admin/partials/upsell-order-bump-offer-for-woocommerce-admin-display.php
@@ -114 +114 @@
+						// FIX: esc_html( $_GET['sub_tab'] )   /* or esc_attr / wp_kses_post depending on context */
 						<a class="sub-tab <?php echo esc_html('post-global-sect' === $_GET['sub_tab'] ? 'nav-tab-active' : ''); ?>" href="?page=upsell-order-bump-offer-for-woocommerce-setting&tab=global-setting&sub_tab=post-global-sect"><?php esc_html_e('Upsell Funnel', 'upsell-order-bump-offer-for-woocommerce'); ?></a>
```

### ⚫ XSS — `admin/partials/upsell-order-bump-offer-for-woocommerce-admin-display.php:134` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/upsell-order-bump-offer-for-woocommerce-admin-display.php
+++ b/admin/partials/upsell-order-bump-offer-for-woocommerce-admin-display.php
@@ -134 +134 @@
+					// FIX: esc_html( $_GET['sub_tab'] )   /* or esc_attr / wp_kses_post depending on context */
 					<a class="sub-tab <?php echo esc_html('pre-list-offer-section' === $_GET['sub_tab'] ? 'nav-tab-active' : ''); ?>" href="?page=upsell-order-bump-offer-for-woocommerce-setting&tab=order-bump-section&sub_tab=pre-list-offer-section"><?php esc_html_e('Order Bump List', 'upsell-order-bump-offer-for-woocommerce'); ?></a>
```

### ⚫ XSS — `admin/partials/upsell-order-bump-offer-for-woocommerce-admin-display.php:136` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/upsell-order-bump-offer-for-woocommerce-admin-display.php
+++ b/admin/partials/upsell-order-bump-offer-for-woocommerce-admin-display.php
@@ -136 +136 @@
+						// FIX: esc_html( $_GET['sub_tab'] )   /* or esc_attr / wp_kses_post depending on context */
 						<a class="sub-tab wps-ubo-open-template-modal <?php echo esc_html('pre-save-offer-section' === $_GET['sub_tab'] ? 'nav-tab-active' : ''); ?>" href="#"><?php esc_html_e('Create', 'upsell-order-bump-offer-for-woocommerce'); ?></a>
```

### ⚫ XSS — `admin/partials/upsell-order-bump-offer-for-woocommerce-admin-display.php:138` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/upsell-order-bump-offer-for-woocommerce-admin-display.php
+++ b/admin/partials/upsell-order-bump-offer-for-woocommerce-admin-display.php
@@ -138 +138 @@
+						// FIX: esc_html( $_GET['sub_tab'] )   /* or esc_attr / wp_kses_post depending on context */
 						<a class="sub-tab  wps-ubo-open-template-modal<?php echo esc_html('pre-save-offer-section' === $_GET['sub_tab'] ? 'nav-tab-active' : ''); ?>" href="#"><?php esc_html_e('Create', 'upsell-order-bump-offer-for-woocommerce'); ?></a>
```

### ⚫ XSS — `admin/partials/upsell-order-bump-offer-for-woocommerce-admin-display.php:167` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/upsell-order-bump-offer-for-woocommerce-admin-display.php
+++ b/admin/partials/upsell-order-bump-offer-for-woocommerce-admin-display.php
@@ -167 +167 @@
+					// FIX: esc_html( $_GET['sub_tab'] )   /* or esc_attr / wp_kses_post depending on context */
 					<a class="sub-tab <?php echo esc_html('post-list-offer-section' === $_GET['sub_tab'] ? 'nav-tab-active' : ''); ?>" href="?page=upsell-order-bump-offer-for-woocommerce-setting&tab=one-click-section&sub_tab=post-list-offer-section"><?php esc_html_e('Upsell Funnel List', 'upsell-order-bump-offer-for-woocommerce'); ?></a>
```

### ⚫ XSS — `public/class-upsell-order-bump-offer-for-woocommerce-public.php:4534` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/class-upsell-order-bump-offer-for-woocommerce-public.php
+++ b/public/class-upsell-order-bump-offer-for-woocommerce-public.php
@@ -4534 +4534 @@
+						// FIX: esc_html( $_GET['ocuf_ofd'] )   /* or esc_attr / wp_kses_post depending on context */
 						var offer_id = <?php echo ! empty( $_GET['ocuf_ofd'] ) ? esc_html( sanitize_text_field( wp_unslash( $_GET['ocuf_ofd'] ) ) ) : 'null'; ?>;
```

### ⚫ XSS — `reporting/class-wps-upsell-order-bump-report-sales-by-category.php:280` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/reporting/class-wps-upsell-order-bump-report-sales-by-category.php
+++ b/reporting/class-wps-upsell-order-bump-report-sales-by-category.php
@@ -280 +280 @@
+				// FIX: esc_html( $_GET['range'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" name="range" value="<?php echo (! empty($_GET['range'])) ? esc_attr(sanitize_text_field(wp_unslash($_GET['range']))) : ''; ?>" />
```

### ⚫ XSS — `reporting/class-wps-upsell-order-bump-report-sales-by-category.php:281` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/reporting/class-wps-upsell-order-bump-report-sales-by-category.php
+++ b/reporting/class-wps-upsell-order-bump-report-sales-by-category.php
@@ -281 +281 @@
+				// FIX: esc_html( $_GET['start_date'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" name="start_date" value="<?php echo (! empty($_GET['start_date'])) ? esc_attr(sanitize_text_field(wp_unslash($_GET['start_date']))) : ''; ?>" />
```

### ⚫ XSS — `reporting/class-wps-upsell-order-bump-report-sales-by-category.php:282` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/reporting/class-wps-upsell-order-bump-report-sales-by-category.php
+++ b/reporting/class-wps-upsell-order-bump-report-sales-by-category.php
@@ -282 +282 @@
+				// FIX: esc_html( $_GET['end_date'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" name="end_date" value="<?php echo (! empty($_GET['end_date'])) ? esc_attr(sanitize_text_field(wp_unslash($_GET['end_date']))) : ''; ?>" />
```

### ⚫ XSS — `reporting/class-wps-upsell-order-bump-report-sales-by-category.php:283` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/reporting/class-wps-upsell-order-bump-report-sales-by-category.php
+++ b/reporting/class-wps-upsell-order-bump-report-sales-by-category.php
@@ -283 +283 @@
+				// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" name="page" value="<?php echo (! empty($_GET['page'])) ? esc_attr(sanitize_text_field(wp_unslash($_GET['page']))) : ''; ?>" />
```

### ⚫ XSS — `reporting/class-wps-upsell-order-bump-report-sales-by-category.php:284` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/reporting/class-wps-upsell-order-bump-report-sales-by-category.php
+++ b/reporting/class-wps-upsell-order-bump-report-sales-by-category.php
@@ -284 +284 @@
+				// FIX: esc_html( $_GET['tab'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" name="tab" value="<?php echo (! empty($_GET['tab'])) ? esc_attr(sanitize_text_field(wp_unslash($_GET['tab']))) : ''; ?>" />
```

### ⚫ XSS — `reporting/class-wps-upsell-order-bump-report-sales-by-category.php:285` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/reporting/class-wps-upsell-order-bump-report-sales-by-category.php
+++ b/reporting/class-wps-upsell-order-bump-report-sales-by-category.php
@@ -285 +285 @@
+				// FIX: esc_html( $_GET['report'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" name="report" value="<?php echo (! empty($_GET['report'])) ? esc_attr(sanitize_text_field(wp_unslash($_GET['report']))) : ''; ?>" />
```

### ⚫ XSS — `reporting/class-wps-upsell-order-bump-report-sales-by-product.php:263` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/reporting/class-wps-upsell-order-bump-report-sales-by-product.php
+++ b/reporting/class-wps-upsell-order-bump-report-sales-by-product.php
@@ -263 +263 @@
+					// FIX: esc_html( $_GET['range'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="hidden" name="range" value="<?php echo (! empty($_GET['range'])) ? esc_attr(sanitize_text_field(wp_unslash($_GET['range']))) : ''; ?>" />
```

### ⚫ XSS — `reporting/class-wps-upsell-order-bump-report-sales-by-product.php:264` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/reporting/class-wps-upsell-order-bump-report-sales-by-product.php
+++ b/reporting/class-wps-upsell-order-bump-report-sales-by-product.php
@@ -264 +264 @@
+					// FIX: esc_html( $_GET['start_date'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="hidden" name="start_date" value="<?php echo (! empty($_GET['start_date'])) ? esc_attr(sanitize_text_field(wp_unslash($_GET['start_date']))) : ''; ?>" />
```

### ⚫ XSS — `reporting/class-wps-upsell-order-bump-report-sales-by-product.php:265` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/reporting/class-wps-upsell-order-bump-report-sales-by-product.php
+++ b/reporting/class-wps-upsell-order-bump-report-sales-by-product.php
@@ -265 +265 @@
+					// FIX: esc_html( $_GET['end_date'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="hidden" name="end_date" value="<?php echo (! empty($_GET['end_date'])) ? esc_attr(sanitize_text_field(wp_unslash($_GET['end_date']))) : ''; ?>" />
```

### ⚫ XSS — `reporting/class-wps-upsell-order-bump-report-sales-by-product.php:266` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/reporting/class-wps-upsell-order-bump-report-sales-by-product.php
+++ b/reporting/class-wps-upsell-order-bump-report-sales-by-product.php
@@ -266 +266 @@
+					// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="hidden" name="page" value="<?php echo (! empty($_GET['page'])) ? esc_attr(sanitize_text_field(wp_unslash($_GET['page']))) : ''; ?>" />
```

### ⚫ XSS — `reporting/class-wps-upsell-order-bump-report-sales-by-product.php:267` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/reporting/class-wps-upsell-order-bump-report-sales-by-product.php
+++ b/reporting/class-wps-upsell-order-bump-report-sales-by-product.php
@@ -267 +267 @@
+					// FIX: esc_html( $_GET['tab'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="hidden" name="tab" value="<?php echo (! empty($_GET['tab'])) ? esc_attr(sanitize_text_field(wp_unslash($_GET['tab']))) : ''; ?>" />
```

### ⚫ XSS — `reporting/class-wps-upsell-order-bump-report-sales-by-product.php:268` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/reporting/class-wps-upsell-order-bump-report-sales-by-product.php
+++ b/reporting/class-wps-upsell-order-bump-report-sales-by-product.php
@@ -268 +268 @@
+					// FIX: esc_html( $_GET['report'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="hidden" name="report" value="<?php echo (! empty($_GET['report'])) ? esc_attr(sanitize_text_field(wp_unslash($_GET['report']))) : ''; ?>" />
```

### ⚫ XSS — `reporting/class-wps-upsell-report-sales-by-category.php:272` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/reporting/class-wps-upsell-report-sales-by-category.php
+++ b/reporting/class-wps-upsell-report-sales-by-category.php
@@ -272 +272 @@
+				// FIX: esc_html( $_GET['range'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" name="range" value="<?php echo ( ! empty( $_GET['range'] ) ) ? esc_attr( sanitize_text_field( wp_unslash( $_GET['range'] ) ) ) : ''; ?>" />
```

### ⚫ XSS — `reporting/class-wps-upsell-report-sales-by-category.php:273` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/reporting/class-wps-upsell-report-sales-by-category.php
+++ b/reporting/class-wps-upsell-report-sales-by-category.php
@@ -273 +273 @@
+				// FIX: esc_html( $_GET['start_date'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" name="start_date" value="<?php echo ( ! empty( $_GET['start_date'] ) ) ? esc_attr( sanitize_text_field( wp_unslash( $_GET['start_date'] ) ) ) : ''; ?>" />
```

### ⚫ XSS — `reporting/class-wps-upsell-report-sales-by-category.php:274` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/reporting/class-wps-upsell-report-sales-by-category.php
+++ b/reporting/class-wps-upsell-report-sales-by-category.php
@@ -274 +274 @@
+				// FIX: esc_html( $_GET['end_date'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" name="end_date" value="<?php echo ( ! empty( $_GET['end_date'] ) ) ? esc_attr( sanitize_text_field( wp_unslash( $_GET['end_date'] ) ) ) : ''; ?>" />
```

### ⚫ XSS — `reporting/class-wps-upsell-report-sales-by-category.php:275` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/reporting/class-wps-upsell-report-sales-by-category.php
+++ b/reporting/class-wps-upsell-report-sales-by-category.php
@@ -275 +275 @@
+				// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" name="page" value="<?php echo ( ! empty( $_GET['page'] ) ) ? esc_attr( sanitize_text_field( wp_unslash( $_GET['page'] ) ) ) : ''; ?>" />
```

### ⚫ XSS — `reporting/class-wps-upsell-report-sales-by-category.php:276` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/reporting/class-wps-upsell-report-sales-by-category.php
+++ b/reporting/class-wps-upsell-report-sales-by-category.php
@@ -276 +276 @@
+				// FIX: esc_html( $_GET['tab'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" name="tab" value="<?php echo ( ! empty( $_GET['tab'] ) ) ? esc_attr( sanitize_text_field( wp_unslash( $_GET['tab'] ) ) ) : ''; ?>" />
```

### ⚫ XSS — `reporting/class-wps-upsell-report-sales-by-category.php:277` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/reporting/class-wps-upsell-report-sales-by-category.php
+++ b/reporting/class-wps-upsell-report-sales-by-category.php
@@ -277 +277 @@
+				// FIX: esc_html( $_GET['report'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" name="report" value="<?php echo ( ! empty( $_GET['report'] ) ) ? esc_attr( sanitize_text_field( wp_unslash( $_GET['report'] ) ) ) : ''; ?>" />
```

### ⚫ XSS — `reporting/class-wps-upsell-report-sales-by-product.php:259` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/reporting/class-wps-upsell-report-sales-by-product.php
+++ b/reporting/class-wps-upsell-report-sales-by-product.php
@@ -259 +259 @@
+			// FIX: esc_html( $_GET['range'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="range" value="<?php echo ( ! empty( $_GET['range'] ) ) ? esc_attr( sanitize_text_field( wp_unslash( $_GET['range'] ) ) ) : ''; ?>" />
```

### ⚫ XSS — `reporting/class-wps-upsell-report-sales-by-product.php:260` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/reporting/class-wps-upsell-report-sales-by-product.php
+++ b/reporting/class-wps-upsell-report-sales-by-product.php
@@ -260 +260 @@
+			// FIX: esc_html( $_GET['start_date'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="start_date" value="<?php echo ( ! empty( $_GET['start_date'] ) ) ? esc_attr( sanitize_text_field( wp_unslash( $_GET['start_date'] ) ) ) : ''; ?>" />
```

### ⚫ XSS — `reporting/class-wps-upsell-report-sales-by-product.php:261` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/reporting/class-wps-upsell-report-sales-by-product.php
+++ b/reporting/class-wps-upsell-report-sales-by-product.php
@@ -261 +261 @@
+			// FIX: esc_html( $_GET['end_date'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="end_date" value="<?php echo ( ! empty( $_GET['end_date'] ) ) ? esc_attr( sanitize_text_field( wp_unslash( $_GET['end_date'] ) ) ) : ''; ?>" />
```

### ⚫ XSS — `reporting/class-wps-upsell-report-sales-by-product.php:262` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/reporting/class-wps-upsell-report-sales-by-product.php
+++ b/reporting/class-wps-upsell-report-sales-by-product.php
@@ -262 +262 @@
+			// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="page" value="<?php echo ( ! empty( $_GET['page'] ) ) ? esc_attr( sanitize_text_field( wp_unslash( $_GET['page'] ) ) ) : ''; ?>" />
```

### ⚫ XSS — `reporting/class-wps-upsell-report-sales-by-product.php:263` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/reporting/class-wps-upsell-report-sales-by-product.php
+++ b/reporting/class-wps-upsell-report-sales-by-product.php
@@ -263 +263 @@
+			// FIX: esc_html( $_GET['tab'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="tab" value="<?php echo ( ! empty( $_GET['tab'] ) ) ? esc_attr( sanitize_text_field( wp_unslash( $_GET['tab'] ) ) ) : ''; ?>" />
```

### ⚫ XSS — `reporting/class-wps-upsell-report-sales-by-product.php:264` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/reporting/class-wps-upsell-report-sales-by-product.php
+++ b/reporting/class-wps-upsell-report-sales-by-product.php
@@ -264 +264 @@
+			// FIX: esc_html( $_GET['report'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="report" value="<?php echo ( ! empty( $_GET['report'] ) ) ? esc_attr( sanitize_text_field( wp_unslash( $_GET['report'] ) ) ) : ''; ?>" />
```

---

```
======================================
Round Summary

Target:          upsell-order-bump-offer-for-woocommerce
Version:         3.1.5
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      13  FalsePositives(x-verified): 42
Root Cause:      $response = wp_remote_post( self::get_hubspot_endpoint(), self::get_hubspot_requ
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
