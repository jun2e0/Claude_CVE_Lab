# Vulnerability Scan Report — `wp-crowdfunding` v2.1.17

- Generated: 2026-07-25 03:03:15Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `8d4173009b6254d0757f7ab7f5c160413eb289e9f07d38030bdc9a0a5213fd66`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟣 authz_review | 9 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟠 LFI — `includes/blocks/Dashboard.php:150` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/blocks/Dashboard.php
+++ b/includes/blocks/Dashboard.php
@@ -150 +150 @@
+					// FIX: use an allowlist; validate_file($dashboard_menus[ $get_id ]) and restrict to a known base dir
 					include $dashboard_menus[ $get_id ]['load_form_file'];
```

### 🟠 OPEN_REDIRECT — `wp-crowdfunding.php:64` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/wp-crowdfunding.php
+++ b/wp-crowdfunding.php
@@ -64 +64 @@
+		// FIX: wp_safe_redirect( wp_validate_redirect( $referrer, home_url() ) )
 		wp_redirect( $referrer . '?login=failed' );
```

### ⚪ LFI — `includes/register_api_hook.php:216` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/register_api_hook.php
+++ b/includes/register_api_hook.php
@@ -216 +216 @@
+                        // FIX: use an allowlist; validate_file($dashboard_menus[$get_id]) and restrict to a known base dir
                         include $dashboard_menus[$get_id]['load_form_file'];
```

### ⚪ LFI — `shortcode/Dashboard.php:121` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/shortcode/Dashboard.php
+++ b/shortcode/Dashboard.php
@@ -121 +121 @@
+                            // FIX: use an allowlist; validate_file($dashboard_menus[$get_id]) and restrict to a known base dir
                             include $dashboard_menus[$get_id]['load_form_file'];
```

### 🟣 BROKEN_ACCESS_CONTROL — `wpcftemplate/woocommerce/basic/wpneo-functions.php:43` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpcf_bio_action`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler wpcf_bio_campaign_action() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['cf_ajax_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/woocommerce/Actions.php:32` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpneo_dashboard_form`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dashboard_form_save() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/woocommerce/Actions.php:33` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpneo_profile_form`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax profile_form_save() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/woocommerce/Actions.php:34` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpneo_contact_form`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax contact_form_save() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/woocommerce/Actions.php:35` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpneo_password_form`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax password_form_save() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/woocommerce/Base.php:43` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpcf_rated`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax admin_footer_text_rated() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/woocommerce/Common.php:28` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:remove_love_campaign_action`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax remove_love_campaign_action() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/woocommerce/Common.php:29` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:love_campaign_action`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax love_this_campaign_action() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/woocommerce/Submit_Form.php:9` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:addfrontenddata`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax frontend_data_save() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/blocks/Registration.php:110` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/blocks/Registration.php
+++ b/includes/blocks/Registration.php
@@ -110 +110 @@
+				// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 				<form action="<?php echo esc_url( $_SERVER['REQUEST_URI'] ); ?>" id="wpneo-registration" method="post">
```

### ⚫ XSS — `shortcode/Registration.php:24` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/shortcode/Registration.php
+++ b/shortcode/Registration.php
@@ -24 +24 @@
+				// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 				<form action="<?php echo esc_url( $_SERVER['REQUEST_URI'] ); ?>" id="wpneo-registration" method="post">
```

### ⚫ XSS — `wpcftemplate/woocommerce/basic/wpneo-functions.php:7` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wpcftemplate/woocommerce/basic/wpneo-functions.php
+++ b/wpcftemplate/woocommerce/basic/wpneo-functions.php
@@ -7 +7 @@
+		// FIX: esc_html( $_GET['author'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<h3>' . __( 'Campaigns by: ', 'wp-crowdfunding' ) . ' ' . wpcf_function()->author_name_by_login( sanitize_text_field( trim( $_GET['author'] ) ) ) . '</h3>';
```

---

```
======================================
Round Summary

Target:          wp-crowdfunding
Version:         2.1.17
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      13  FalsePositives(x-verified): 3
Root Cause:      include $dashboard_menus[ $get_id ]['load_form_file'];
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
