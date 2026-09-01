# Vulnerability Scan Report — `marketking-multivendor-marketplace-for-woocommerce` v2.1.60

- Generated: 2026-09-01 06:36:58Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `67dd7293dc05040fd2066541a0f51ad4b6a46e33bbe720518e099de58dcc183c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🔶 axis_review | 37 |
| 🟣 authz_review | 26 |
| 🧭 sweep_review | 2 |
| 🟣 authz_review | 26 |
| ⚫ likely_false_positive | 9 |

> Knowledge base has 76 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟡 SSRF — `includes/class-marketking-core.php:2900` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-marketking-core.php
+++ b/includes/class-marketking-core.php
@@ -2900 +2900 @@
+// FIX: wp_http_validate_url( $curl ) + host allowlist before the request
 curl_setopt_array($curl, [
```

### 🟡 LFI — `includes/class-marketking-core.php:5494` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-marketking-core.php
+++ b/includes/class-marketking-core.php
@@ -5494 +5494 @@
+// FIX: use an allowlist; validate_file($file_url) and restrict to a known base dir
 readfile("{$file_url}");
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-marketking-core.php:125` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:marketkingdeactivatelicense`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler marketkingdeactivatelicense() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['marketking_security_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-marketking-core.php:180` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:marketkingcreateshipment`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler marketkingcreateshipment() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['marketking_security_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-marketking-core.php:184` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:marketkingshipmentreceived`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler marketkingshipmentreceived() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['marketking_security_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-marketking-core.php:191` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:marketkingdisconnectstripe`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler marketkingdisconnectstripe() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['marketking_security_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-marketking-core.php:200` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:marketkingsavebookableresource`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler marketkingsavebookableresource() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['marketking_security_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-marketking-core.php:208` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:marketkingdeletebookableresource`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler marketkingdeletebookableresource() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['marketking_security_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-marketking-core.php:33` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-admin-post:marketking_become_vendor_loggedin`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-admin-post handler handle_form_become_vendor_loggedin() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-marketking-core.php:54` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:marketking_send_refund`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax marketking_send_refund() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-marketking-core.php:80` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:marketking_dismiss_activate_woocommerce_admin_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax marketking_dismiss_activate_woocommerce_admin_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-marketking-core.php:83` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:marketkingsaveproduct`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax marketkingsaveproduct() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-marketking-core.php:87` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:marketkingdeleteproduct`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax marketkingdeleteproduct() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-marketking-core.php:91` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:marketkingsaveinfo`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax marketkingsaveinfo() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-marketking-core.php:95` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:marketking_make_withdrawal`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax marketking_make_withdrawal() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-marketking-core.php:124` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:marketkingdeactivatelicense`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax marketkingdeactivatelicense() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-marketking-core.php:129` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:marketking_save_profile_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax marketking_save_profile_settings() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-marketking-core.php:134` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:marketking_save_profile_info`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax marketking_save_profile_info() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-marketking-core.php:151` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:marketkingsaveorder`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax marketkingsaveorder() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-marketking-core.php:159` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:marketkingsavecoupon`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax marketkingsavecoupon() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-marketking-core.php:171` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:marketking_save_team_member`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax marketking_save_team_member() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-marketking-core.php:179` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:marketkingcreateshipment`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax marketkingcreateshipment() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-marketking-core.php:183` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:marketkingshipmentreceived`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax marketkingshipmentreceived() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-marketking-core.php:187` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:marketking_duplicate_product`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax marketking_duplicate_product() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-marketking-core.php:190` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:marketkingdisconnectstripe`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax marketkingdisconnectstripe() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-marketking-core.php:199` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:marketkingsavebookableresource`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax marketkingsavebookableresource() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-marketking-core.php:207` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:marketkingdeletebookableresource`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax marketkingdeletebookableresource() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `public/dashboard/marketking-dashboard-login.php:1724` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:woo3dv_save_thumbnail_ajax`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax entry 'woo3dv_save_thumbnail_ajax' -> woo3dv_save_thumbnail_ajax() (handler unresolved; review authorization)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `admin/class-marketking-core-admin.php:2449` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,AJAX-NOPRIV, key=marketking_outstanding_earnings)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `admin/class-marketking-core-admin.php:2524` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,AJAX-NOPRIV, key=marketking_outstanding_earnings)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/class-marketking-core-helper.php:259` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=SHORTCODE, key=billing_company)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/class-marketking-core-helper.php:487` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=SHORTCODE, key=marketking_store_aboutus)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/class-marketking-core.php:5912` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=marketking_display_products_shortcode_elementor_content)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/class-marketking-core-public.php:756` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=billing_company)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/class-marketking-core-public.php:2881` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND,SHORTCODE, key=marketking_vendor_registration_setting)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/dashboard/dashboard-content.php:84` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=marketking_outstanding_earnings)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/dashboard/dashboard-content.php:341` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=marketking_vendordash_page_setting)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/dashboard/dashboard-content.php:361` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=marketking_vendordash_page_setting)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/dashboard/dashboard-content.php:392` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=marketking_vendordash_page_setting)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/dashboard/dashboard-content.php:402` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=marketking_vendordash_page_setting)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/dashboard/dashboard-content.php:452` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=marketking_vendordash_page_setting)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/dashboard/payouts.php:231` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=marketking_outstanding_earnings)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/dashboard/payouts.php:372` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=marketking_withdrawal_amount)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/dashboard/payouts.php:381` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=marketking_agent_selected_payout_method)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/dashboard/payouts.php:431` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=marketking_withdrawal_limit_setting)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/dashboard/profile.php:414` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=marketking_store_aboutus)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/templates/store-page.php:328` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=marketking_policy_message)

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `public/class-marketking-core-public.php:1130` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in marketking_save_custom_registration_fields (reach=AJAX-NOPRIV) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/class-marketking-core.php:5829` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler handle_form_become_vendor_loggedin is [NO-GUARD | HIGH] with guard=admin_post_marketking_become_vendor_loggedin,admin_post_nopriv_marketking_become_vendor_loggedin and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/class-marketking-core.php:1607` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler marketkingsavebookableresource is [PUBLIC | HIGH] with guard=marketking_security_nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/class-marketking-core.php:1801` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler marketking_duplicate_product is [PUBLIC | HIGH] with guard=marketking_security_nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/class-marketking-core.php:1854` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler marketkingdisconnectstripe is [PUBLIC | HIGH+SENSITIVE] with guard=marketking_security_nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/class-marketking-core.php:2567` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler marketking_save_profile_settings is [PUBLIC | HIGH] with guard=marketking_security_nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/class-marketking-core.php:3031` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler marketking_send_refund is [PUBLIC | HIGH] with guard=marketking_security_nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/class-marketking-core.php:3117` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler marketking_delete_team_member is [PUBLIC | HIGH] with guard=marketking_security_nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/class-marketking-core.php:3151` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler marketking_save_team_member is [PUBLIC | HIGH] with guard=marketking_security_nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/class-marketking-core.php:3205` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler marketkingsavecoupon is [PUBLIC | HIGH] with guard=marketking_security_nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/class-marketking-core.php:3315` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler marketkingsaveproduct is [PUBLIC | HIGH] with guard=marketking_security_nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/class-marketking-core.php:3934` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler marketking_admin_vendors_ajax is [PUBLIC | HIGH] with guard=marketking_security_nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/class-marketking-core.php:4139` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler marketking_orders_table_ajax is [PUBLIC | HIGH] with guard=marketking_security_nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/class-marketking-core.php:4466` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler marketking_save_profile_info is [PUBLIC | HIGH] with guard=marketking_security_nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/class-marketking-core.php:5503` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler marketking_make_withdrawal is [PUBLIC | HIGH] with guard=marketking_security_nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/class-marketking-core.php:5556` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler marketkingsaveinfo is [PUBLIC | HIGH] with guard=marketking_security_nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/class-marketking-core.php:6305` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler marketking_dismiss_activate_woocommerce_admin_notice is [ANY-LOGGED-IN? | HIGH] with guard=marketking_notice_security_nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/class-marketking-core.php:5294` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:MED+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler marketkingdeactivatelicense is [PUBLIC | MED+SENSITIVE] with guard=marketking_security_nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `?:0` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `wp_ajax_nopriv_marketkingdeactivatelicense -> marketkingdeactivatelicense`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** engine8 sweep: entry point wp_ajax_nopriv_marketkingdeactivatelicense reaches marketkingdeactivatelicense() with NO authorization guard, and that path touches credential option. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `?:0` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `wp_ajax_nopriv_marketkingdisconnectstripe -> marketkingdisconnectstripe`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** engine8 sweep: entry point wp_ajax_nopriv_marketkingdisconnectstripe reaches marketkingdisconnectstripe() with NO authorization guard, and that path touches credential meta. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `admin/class-marketking-core-admin.php:2795` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-marketking-core-admin.php
+++ b/admin/class-marketking-core-admin.php
@@ -2795 +2795 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['REQUEST_URI'], home_url() ) )
 			wp_redirect( remove_query_arg( array( '_wp_http_referer', '_wpnonce' ), wp_unslash( $_SERVER['REQUEST_URI'] ) ) );
```

### ⚫ OPEN_REDIRECT — `includes/class-marketking-core.php:1960` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-marketking-core.php
+++ b/includes/class-marketking-core.php
@@ -1960 +1960 @@
+				// FIX: wp_safe_redirect( wp_validate_redirect( $_REQUEST[ $_redirect ], home_url() ) )
 				wp_redirect( admin_url( 'edit-comments.php?p=' . absint( $_REQUEST[ $_redirect ] ) ) );
```

### ⚫ SQLI — `admin/class-marketking-core-admin.php:2696` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_col`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-marketking-core-admin.php
+++ b/admin/class-marketking-core-admin.php
@@ -2696 +2696 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $comment_ids )   /* never interpolate raw */
 				$comment_ids    = $wpdb->get_col( $wpdb->prepare( "SELECT comment_ID FROM $wpdb->comments WHERE comment_approved = %s AND %s > comment_date_gmt", $comment_status, $delete_time ) );
```

### ⚫ XSS — `admin/class-marketking-core-admin.php:2944` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-marketking-core-admin.php
+++ b/admin/class-marketking-core-admin.php
@@ -2944 +2944 @@
+			// FIX: esc_html( $comment_status )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="comment_status" value="<?php echo esc_attr( $comment_status ); ?>" />
```

### ⚫ XSS — `admin/class-marketking-core-admin.php:2957` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-marketking-core-admin.php
+++ b/admin/class-marketking-core-admin.php
@@ -2957 +2957 @@
+			// FIX: esc_html( $_REQUEST['paged'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="paged" value="<?php echo esc_attr( absint( $_REQUEST['paged'] ) ); ?>" />
```

### ⚫ XSS — `includes/class-marketking-core.php:2120` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-marketking-core.php
+++ b/includes/class-marketking-core.php
@@ -2120 +2120 @@
+		// FIX: esc_html( $_REQUEST['post_status'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="hidden" name="post_status" class="post_status_page" value="<?php echo ! empty( $_REQUEST['post_status'] ) ? esc_attr( $_REQUEST['post_status'] ) : 'all'; ?>" />
```

### ⚫ XSS — `includes/class-marketking-core.php:2124` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-marketking-core.php
+++ b/includes/class-marketking-core.php
@@ -2124 +2124 @@
+		// FIX: esc_html( $_REQUEST['author'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="hidden" name="author" value="<?php echo esc_attr( $_REQUEST['author'] ); ?>" />
```

### ⚫ XSS — `includes/class-marketking-core.php:6245` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-marketking-core.php
+++ b/includes/class-marketking-core.php
@@ -6245 +6245 @@
+								// FIX: esc_html( $_POST['username'] )   /* or esc_attr / wp_kses_post depending on context */
 								<input type="text" class="woocommerce-Input woocommerce-Input--text input-text" name="username" id="reg_username" autocomplete="username" value="<?php echo ( ! empty( $_POST['username'] ) ) ? esc_attr( wp_unslash( $_POST['username'] ) ) : ''; ?>" />
```

### ⚫ XSS — `includes/class-marketking-core.php:6252` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-marketking-core.php
+++ b/includes/class-marketking-core.php
@@ -6252 +6252 @@
+							// FIX: esc_html( $_POST['email'] )   /* or esc_attr / wp_kses_post depending on context */
 							<input type="email" class="woocommerce-Input woocommerce-Input--text input-text" name="email" id="reg_email" autocomplete="email" value="<?php echo ( ! empty( $_POST['email'] ) ) ? esc_attr( wp_unslash( $_POST['email'] ) ) : ''; ?>" />
```

---

```
======================================
Round Summary

Target:          marketking-multivendor-marketplace-for-woocommerce
Version:         2.1.60
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      67  FalsePositives(x-verified): 9
Root Cause:      curl_setopt_array($curl, [
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
