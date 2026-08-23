# Vulnerability Scan Report — `car-rental-manager` v1.4.0

- Generated: 2026-08-23 22:35:53Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `314c93ea52e9b769315963d127d0053545166f7d53066f2a7a9f4cf2bc7b7c68`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 1 |
| 🟣 authz_review | 6 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 2 |
| 🟣 authz_review | 6 |
| ⚫ likely_false_positive | 9 |

## Findings (candidates / confirmed)

### 🟡 XSS — `frontend/MPCRBM_Shortcodes.php:481` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/frontend/MPCRBM_Shortcodes.php
+++ b/frontend/MPCRBM_Shortcodes.php
@@ -481 +481 @@
+// FIX: esc_html( $car )   /* or esc_attr / wp_kses_post depending on context */
 echo self::render_car_item_card( $car ); // phpcs:ignore WordPress.Security.EscapeOutput
```

### 🟢 PRIVILEGE_ESCALATION — `admin/MPCRBM_User_Branch_Manager.php:971` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `set_role`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PRIVILEGE_ESCALATION candidate via dataflow [multi-hop]: taint reaches set_role

**Suggested fix (diff):**

```diff
--- a/admin/MPCRBM_User_Branch_Manager.php
+++ b/admin/MPCRBM_User_Branch_Manager.php
@@ -971 +971 @@
+// FIX: never take the role/capability from the request: allowlist it (and reject 'administrator'), then current_user_can('promote_users')
 $target->set_role( self::ROLE_SLUG );
```

### 🔵 XSS — `admin/settings/MPCRBM_Security_Deposit_Setting.php:100` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/settings/MPCRBM_Security_Deposit_Setting.php
+++ b/admin/settings/MPCRBM_Security_Deposit_Setting.php
@@ -100 +100 @@
+                            // FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
                             <span id="mpcrbm_deposit_hint_fixed" style="display:<?php echo $type === 'fixed' ? 'inline' : 'none'; ?>">
```

### 🔵 XSS — `admin/settings/MPCRBM_Security_Deposit_Setting.php:103` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/settings/MPCRBM_Security_Deposit_Setting.php
+++ b/admin/settings/MPCRBM_Security_Deposit_Setting.php
@@ -103 +103 @@
+                            // FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
                             <span id="mpcrbm_deposit_hint_percentage" style="display:<?php echo $type === 'percentage' ? 'inline' : 'none'; ?>">
```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/MPCRBM_Admin_Shell.php:27` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mpcrbm_set_menu_layout_style`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_set_menu_layout_style() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `frontend/MPCRBM_Frontend.php:18` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:mpcrbm_get_total_count_price_selected_car`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler mpcrbm_get_total_count_price_selected_car() reads/renders post content or meta (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['mpcrbm_transportation_type_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `frontend/MPCRBM_Frontend.php:21` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:mpcrbm_get_car_qty_by_date`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler mpcrbm_get_car_qty_by_date() reads/renders post content or meta (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['mpcrbm_transportation_type_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `frontend/MPCRBM_Shortcodes.php:16` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:mpcrbm_car_list_page`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler mpcrbm_car_list_ajax_page() reads/renders post content or meta (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['mpcrbm_car_list'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `frontend/MPCRBM_Transport_Search.php:31` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:mpcrbm_get_dropoff_locations`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler mpcrbm_get_dropoff_locations() reads/renders post content or meta (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `frontend/MPCRBM_Woocommerce.php:46` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:mpcrbm_add_to_cart`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler mpcrbm_add_to_cart() reads/renders post content or meta (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['mpcrbm_transportation_type_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `admin/MPCRBM_Admin_Shell.php:325` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ajax_set_menu_layout_style is [ANY-LOGGED-IN? | HIGH] with guard=mpcrbm_shell_nonce and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `admin/MPCRBM_User_Branch_Manager.php:955` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/admin/MPCRBM_User_Branch_Manager.php
+++ b/admin/MPCRBM_User_Branch_Manager.php
@@ -955 +955 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $uid, home_url() ) )
 wp_redirect( add_query_arg( 'error', rawurlencode( $uid->get_error_message() ), $err_url ) );
```

### ⚫ XSS — `admin/MPCRBM_User_Branch_Manager.php:655` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/MPCRBM_User_Branch_Manager.php
+++ b/admin/MPCRBM_User_Branch_Manager.php
@@ -655 +655 @@
+									// FIX: esc_html( $error )   /* or esc_attr / wp_kses_post depending on context */
 									<span><?php echo esc_html( $error ); ?></span>
```

### ⚫ XSS — `admin/settings/MPCRBM_Gallery_Imges_Settings.php:31` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/settings/MPCRBM_Gallery_Imges_Settings.php
+++ b/admin/settings/MPCRBM_Gallery_Imges_Settings.php
@@ -31 +31 @@
+                // FIX: esc_html( $enable_gallery )   /* or esc_attr / wp_kses_post depending on context */
                 <div class="mpcrbm-gallery-images-wrapper" id="mpcrbm_gallery_images_wrapper" style="display: <?php echo esc_attr( $enable_gallery === 'on' ? 'block' : 'none' ); ?>">
```

### ⚫ XSS — `admin/settings/MPCRBM_Price_Settings.php:260` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/settings/MPCRBM_Price_Settings.php
+++ b/admin/settings/MPCRBM_Price_Settings.php
@@ -260 +260 @@
+                                // FIX: esc_html( $fixed_discount )   /* or esc_attr / wp_kses_post depending on context */
                                 <input type="number" step="0.01" name="mpcrbm_tiered_discounts[fixed_discount][]" value="<?php echo esc_attr($fixed_discount); ?>" class="mpcrbm-season-value" placeholder="<?php esc_attr_e('e.g. 20', 'car-rental-manager'); ?>">
```

### ⚫ XSS — `admin/settings/MPCRBM_Price_Settings.php:264` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/settings/MPCRBM_Price_Settings.php
+++ b/admin/settings/MPCRBM_Price_Settings.php
@@ -264 +264 @@
+                                // FIX: esc_html( $fixed_price )   /* or esc_attr / wp_kses_post depending on context */
                                 <input type="number" step="0.01" name="mpcrbm_tiered_discounts[fixed_price][]" value="<?php echo esc_attr($fixed_price); ?>" class="mpcrbm-season-value" placeholder="<?php esc_attr_e('e.g. 100', 'car-rental-manager'); ?>">
```

### ⚫ XSS — `admin/settings/MPCRBM_Price_Settings.php:268` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/settings/MPCRBM_Price_Settings.php
+++ b/admin/settings/MPCRBM_Price_Settings.php
@@ -268 +268 @@
+                                // FIX: esc_html( $day_price )   /* or esc_attr / wp_kses_post depending on context */
                                 <input type="number" step="0.01" name="mpcrbm_tiered_discounts[day_price][]" value="<?php echo esc_attr($day_price); ?>" class="mpcrbm-season-value" placeholder="<?php esc_attr_e('e.g. 10', 'car-rental-manager'); ?>">
```

### ⚫ XSS — `admin/settings/MPCRBM_Security_Deposit_Setting.php:87` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/settings/MPCRBM_Security_Deposit_Setting.php
+++ b/admin/settings/MPCRBM_Security_Deposit_Setting.php
@@ -87 +87 @@
+                            // FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
                             <span id="mpcrbm_deposit_desc_fixed" style="display:<?php echo $type === 'fixed' ? 'inline' : 'none'; ?>"><?php esc_html_e( 'Deposit Amount', 'car-rental-manager' ); ?></span>
```

### ⚫ XSS — `admin/settings/MPCRBM_Security_Deposit_Setting.php:88` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/settings/MPCRBM_Security_Deposit_Setting.php
+++ b/admin/settings/MPCRBM_Security_Deposit_Setting.php
@@ -88 +88 @@
+                            // FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
                             <span id="mpcrbm_deposit_desc_percentage" style="display:<?php echo $type === 'percentage' ? 'inline' : 'none'; ?>"><?php esc_html_e( 'Deposit Percentage', 'car-rental-manager' ); ?></span>
```

### ⚫ XSS — `admin/settings/MPCRBM_Security_Deposit_Setting.php:97` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/settings/MPCRBM_Security_Deposit_Setting.php
+++ b/admin/settings/MPCRBM_Security_Deposit_Setting.php
@@ -97 +97 @@
+                                   // FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
                                    placeholder="<?php echo $type === 'percentage' ? esc_attr__( 'e.g. 10', 'car-rental-manager' ) : esc_attr__( 'e.g. 200', 'car-rental-manager' ); ?>" />
```

---

```
======================================
Round Summary

Target:          car-rental-manager
Version:         1.4.0
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      11  FalsePositives(x-verified): 9
Root Cause:      echo self::render_car_item_card( $car ); // phpcs:ignore WordPress.Security.Esca
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
