# Vulnerability Scan Report — `wt-smart-coupons-for-woocommerce` v2.3.1

- Generated: 2026-08-12 02:47:58Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d33d3d1e5ecf5785704458aa2b416a5016e9dc0f42740f39c01ef626e7cccb7d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 7 |
| 🟣 authz_review | 17 |
| 🔵 inconclusive_authgated | 2 |
| 🟣 authz_review | 17 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `includes/class-wt-smartcoupon-uninstall-feedback.php:292` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-wt-smartcoupon-uninstall-feedback.php
+++ b/includes/class-wt-smartcoupon-uninstall-feedback.php
@@ -292 +292 @@
+// FIX: wp_http_validate_url( $resp ) + host allowlist before the request
 $resp = wp_remote_post(
```

### 🔵 CONTENT_DELETE — `admin/modules/bogo-admin/class-wbte-smart-coupon-bogo-admin.php:762` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_delete_post`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches wp_delete_post, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/modules/bogo-admin/class-wbte-smart-coupon-bogo-admin.php
+++ b/admin/modules/bogo-admin/class-wbte-smart-coupon-bogo-admin.php
@@ -762 +762 @@
+			// FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
 			wp_trash_post( absint( wp_unslash( $_POST['coupon_id'] ) ) );
```

### 🔵 CONTENT_DELETE — `admin/modules/bogo-admin/class-wbte-smart-coupon-bogo-admin.php:1056` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_delete_post`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches wp_delete_post, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/modules/bogo-admin/class-wbte-smart-coupon-bogo-admin.php
+++ b/admin/modules/bogo-admin/class-wbte-smart-coupon-bogo-admin.php
@@ -1056 +1056 @@
+			// FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
 			$result = wp_delete_post( absint( wp_unslash( $_POST['coupon_id'] ) ), true );
```

### ⚪ XSS — `admin/modules/bogo-admin/views/---edit-general.php:24` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/modules/bogo-admin/views/---edit-general.php
+++ b/admin/modules/bogo-admin/views/---edit-general.php
@@ -24 +24 @@
+		// FIX: esc_html( $_GET['newly_created'] )   /* or esc_attr / wp_kses_post depending on context */
 		<div class="wbte_sc_bogo_tab_btn_radio wbte_sc_bogo_edit_gnrl_sts_radio <?php echo isset( $_GET['newly_created'] ) ? ' hide' : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended ?>">
```

### ⚪ XSS — `admin/modules/bogo-admin/views/--bogo-listing.php:180` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/modules/bogo-admin/views/--bogo-listing.php
+++ b/admin/modules/bogo-admin/views/--bogo-listing.php
@@ -180 +180 @@
+		// FIX: esc_html( $is_trash_segment )   /* or esc_attr / wp_kses_post depending on context */
 		echo $is_trash_segment ? 'active' : '';
```

### 🟣 BROKEN_ACCESS_CONTROL — `public/modules/giveaway-product-public/class-wt-smart-coupon-giveaway-product-public.php:124` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wt_choose_free_product`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler add_to_cart() reads/renders post content or meta (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wt_smart_coupons_public'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/modules/bogo-admin/class-wbte-smart-coupon-bogo-admin.php:251` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wbte_sc_switch_to_new_bogo`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax switch_to_new_bogo() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/modules/bogo-admin/class-wbte-smart-coupon-bogo-admin.php:253` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wbte_sc_bogo_general_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax general_settings_submit() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/modules/bogo-admin/class-wbte-smart-coupon-bogo-admin.php:255` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wbte_sc_bogo_add_new`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax add_new_bogo() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/modules/bogo-admin/class-wbte-smart-coupon-bogo-admin.php:257` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wbte_sc_bogo_coupon_save`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax bogo_coupon_save() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/modules/bogo-admin/class-wbte-smart-coupon-bogo-admin.php:259` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wbte_sc_bogo_delete_on_listing`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax bogo_coupon_delete_on_listing() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/modules/bogo-admin/class-wbte-smart-coupon-bogo-admin.php:261` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wbte_sc_bogo_single_duplicate`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax bogo_coupon_single_duplicate() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/modules/bogo-admin/class-wbte-smart-coupon-bogo-admin.php:263` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wbte_sc_bogo_listing_update_status_on_toggle`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax update_status_on_toggle() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/modules/bogo-admin/class-wbte-smart-coupon-bogo-admin.php:265` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wbte_sc_bogo_multiple_enable`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax bogo_coupon_multiple_enable() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/modules/bogo-admin/class-wbte-smart-coupon-bogo-admin.php:267` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wbte_sc_bogo_multiple_disable`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax bogo_coupon_multiple_disable() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/modules/bogo-admin/class-wbte-smart-coupon-bogo-admin.php:269` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wbte_sc_bogo_delete_multiple`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax bogo_coupon_dlt_multiple() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/modules/bogo-admin/class-wbte-smart-coupon-bogo-admin.php:271` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wbte_sc_bogo_restore_on_listing`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax bogo_coupon_single_restore() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/modules/bogo-admin/class-wbte-smart-coupon-bogo-admin.php:275` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wbte_sc_bogo_perm_dlt_on_listing`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax bogo_coupon_single_perm_dlt() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/modules/bogo-admin/class-wbte-smart-coupon-bogo-admin.php:277` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wbte_sc_bogo_restore_multiple`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax bogo_coupon_multiple_restore() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/modules/bogo-admin/class-wbte-smart-coupon-bogo-admin.php:279` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wbte_sc_bogo_perm_dlt_multiple`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax bogo_coupon_multiple_dlt_permenantly() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/modules/giftcard-banner/class-wbte-smart-coupon-giftcard-banner.php:61` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wbte_sc_gc_dismiss_banner`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax handle_dismiss_banner() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/modules/restriction-admin/class-wt-smart-coupon-restriction-admin.php:68` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wbte_sc_hide_usage_restriction_pro_cta`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax hide_usage_restriction_pro_cta() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `admin/modules/bogo-admin/views/---edit-general.php:24` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=ADMIN,FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `admin/modules/bogo-admin/views/--bogo-listing.php:180` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=ADMIN,FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `admin/modules/bogo-admin/class-wbte-smart-coupon-bogo-admin.php:597` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `secret compared with != not hash_equals`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: secret compared with != not hash_equals (HIGH) from UNSLASHED-REQUEST in add_css_for_smart_coupon_menu_highlight - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `admin/modules/restriction-admin/class-wt-smart-coupon-restriction-admin.php:462` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler hide_usage_restriction_pro_cta is [PUBLIC | CRITICAL] with guard=wt_smart_coupons_admin_nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `admin/modules/banner/class-wt-bfcm-twenty-twenty-five.php:185` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `arbitrary option NAME`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler update_banner_state is [ANY-LOGGED-IN? | CRITICAL] with guard=wt_bfcm_twenty_twenty_five_banner_nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `admin/modules/banner/class-wt-gdpr-promotion-banner.php:226` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `arbitrary option NAME`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler update_banner_state is [ANY-LOGGED-IN? | CRITICAL] with guard=wt_gdpr_promotion_banner and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `admin/modules/bogo-admin/class-wbte-smart-coupon-bogo-admin.php:290` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler add_css_for_smart_coupon_menu_highlight is [ANY-LOGGED-IN? | CRITICAL] with guard=wbte_sc_bogo_admin_nonce and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `public/modules/bogo-public/class-wbte-smart-coupon-bogo-public.php:1933` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/public/modules/bogo-public/class-wbte-smart-coupon-bogo-public.php
+++ b/public/modules/bogo-public/class-wbte-smart-coupon-bogo-public.php
@@ -1933 +1933 @@
+// FIX: esc_html( $out )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( $out );
```

### ⚫ XSS — `public/modules/giveaway-product-public/class-wt-smart-coupon-giveaway-product-public.php:410` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/public/modules/giveaway-product-public/class-wt-smart-coupon-giveaway-product-public.php
+++ b/public/modules/giveaway-product-public/class-wt-smart-coupon-giveaway-product-public.php
@@ -410 +410 @@
+// FIX: esc_html( $out )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( $out );
```

### ⚫ XSS — `admin/modules/bogo-admin/views/--bogo-listing.php:148` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/modules/bogo-admin/views/--bogo-listing.php
+++ b/admin/modules/bogo-admin/views/--bogo-listing.php
@@ -148 +148 @@
+			// FIX: esc_html( $_GET['search'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="text" name="wbte_bogo_search" id="wbte_bogo_search" placeholder="<?php esc_attr_e( 'Search', 'wt-smart-coupons-for-woocommerce' ); ?>" value="<?php echo isset( $_GET['search'] ) ? esc_attr( sanitize_text_field( wp_unslash( $_GET['search'] ) ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended ?>">
```

### ⚫ XSS — `admin/modules/bogo-admin/views/--bogo-listing.php:170` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/modules/bogo-admin/views/--bogo-listing.php
+++ b/admin/modules/bogo-admin/views/--bogo-listing.php
@@ -170 +170 @@
-		<a data-target-id="wbte_sc_bogo_listing_status_all" class="wbte_sc_segment <?php echo $is_trash_segment ? '' : 'active'; ?>" href="<?php echo esc_url( admin_url( 'admin.php?page=' . self::$bogo_page_name ) ); ?>"> 
+		// FIX: esc_html( $is_trash_segment )   /* or esc_attr / wp_kses_post depending on context */
+		<a data-target-id="wbte_sc_bogo_listing_status_all" class="wbte_sc_segment <?php echo $is_trash_segment ? '' : 'active'; ?>" href="<?php echo esc_url( admin_url( 'admin.php?page=' . self::$bogo_page_name ) ); ?>">
```

---

```
======================================
Round Summary

Target:          wt-smart-coupons-for-woocommerce
Version:         2.3.1
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      29  FalsePositives(x-verified): 4
Root Cause:      $resp = wp_remote_post(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
