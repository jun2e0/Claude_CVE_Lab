# Vulnerability Scan Report — `yaycurrency` v3.3.4

- Generated: 2026-08-11 00:23:29Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5a0fff378d129cfc9d3fc5094566ce163bafe72b2d00f31f2c93c2d50fb1cd1f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 23 |
| 🟣 authz_review | 3 |
| 🟢 likely_true_positive_dataflow | 4 |
| 🟣 authz_review | 3 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 CONTENT_DELETE — `includes/Engine/Register/RestAPI.php:291` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_delete_post`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. CONTENT_DELETE candidate via dataflow [multi-hop]: taint reaches wp_delete_post

**Suggested fix (diff):**

```diff
--- a/includes/Engine/Register/RestAPI.php
+++ b/includes/Engine/Register/RestAPI.php
@@ -291 +291 @@
+// FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
 $is_deleted  = $currency_id ? wp_delete_post( $currency_id ) : false;
```

### 🟢 OPTIONS_WRITE — `includes/Engine/Register/RestAPI.php:311` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/Engine/Register/RestAPI.php
+++ b/includes/Engine/Register/RestAPI.php
@@ -311 +311 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'woocommerce_currency', $currency_code );
```

### 🟢 OPTIONS_WRITE — `includes/Helpers/Helper.php:789` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $currency_id); second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/Helpers/Helper.php
+++ b/includes/Helpers/Helper.php
@@ -789 +789 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'woocommerce_currency_pos', get_post_meta( $currency_id, 'currency_position', true ) );
```

### 🟢 OPTIONS_WRITE — `includes/Helpers/Helper.php:795` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $currency_id); second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/Helpers/Helper.php
+++ b/includes/Helpers/Helper.php
@@ -795 +795 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'woocommerce_price_decimal_sep', get_post_meta( $currency_id, 'decimal_separator', true ) );
```

### ⚪ OPTIONS_WRITE — `includes/Engine/Register/RestAPI.php:166` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/Engine/Register/RestAPI.php
+++ b/includes/Engine/Register/RestAPI.php
@@ -166 +166 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option( 'isShowRecommendations', $params['isShowRecommendations'] );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Engine/Ajax.php:21` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:yayCurrency_sync_orders_revert_to_base`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_handle_sync_orders_revert_to_base() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Engine/Compatibles/Dokan.php:82` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:yay_dokan_custom_reports_statement`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler custom_yay_dokan_reports_statement() reads/renders post content or meta (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['yay-currency-dokan-nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Engine/Compatibles/Dokan.php:84` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:yay_dokan_custom_approved_withdraw_request`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler custom_approved_withdraw_request() reads/renders post content or meta (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['yay-currency-dokan-nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/templates/appearance/menuItemCustomFields.php:12` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=yay_currency_show_flag_in_menu_item)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/templates/appearance/menuItemCustomFields.php:16` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=yay_currency_show_currency_name_in_menu_item)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/templates/appearance/menuItemCustomFields.php:20` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=yay_currency_show_currency_symbol_in_menu_item)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/templates/appearance/menuItemCustomFields.php:24` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=yay_currency_show_currency_code_in_menu_item)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/templates/appearance/menuItemCustomFields.php:31` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=yay_currency_menu_item_size)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/templates/appearance/menuItemCustomFields.php:35` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=yay_currency_menu_item_size)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/templates/appearance/widgetForm.php:12` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=yay_currency_show_flag_in_widget)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/templates/appearance/widgetForm.php:16` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=yay_currency_show_currency_name_in_widget)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/templates/appearance/widgetForm.php:20` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=yay_currency_show_currency_symbol_in_widget)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/templates/appearance/widgetForm.php:24` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=yay_currency_show_currency_code_in_widget)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/templates/appearance/widgetForm.php:31` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=yay_currency_widget_size)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/templates/appearance/widgetForm.php:35` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=yay_currency_widget_size)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/Engine/Appearance/MenuDropdown.php:46` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=yay_currency_show_flag_in_menu_item, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/Engine/Appearance/MenuDropdown.php:47` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=yay_currency_show_currency_name_in_menu_item, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/Engine/Appearance/MenuDropdown.php:48` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=yay_currency_show_currency_symbol_in_menu_item, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/Engine/Appearance/MenuDropdown.php:49` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=yay_currency_show_currency_code_in_menu_item, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/Engine/Appearance/MenuDropdown.php:50` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=yay_currency_menu_item_size, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/Engine/Appearance/Widget.php:88` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=yay_currency_show_flag_in_widget, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/Engine/Appearance/Widget.php:89` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=yay_currency_show_currency_name_in_widget, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/Engine/Appearance/Widget.php:90` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=yay_currency_show_currency_symbol_in_widget, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/Engine/Appearance/Widget.php:91` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=yay_currency_show_currency_code_in_widget, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/Engine/Appearance/Widget.php:92` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=yay_currency_widget_size, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/YayCommerceMenu/OtherPluginsMenu.php:348` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `read-only`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:READ-ONLY+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler yay_recommended_get_plugin_data is [PUBLIC | READ-ONLY+SENSITIVE] with guard=yay_recommended_nonce and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `includes/Helpers/RateHelper.php:196` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $from_currency/$to_currency)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/Helpers/RateHelper.php
+++ b/includes/Helpers/RateHelper.php
@@ -196 +196 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( $url, array( 'timeout' => 10 ) );
```

---

```
======================================
Round Summary

Target:          yaycurrency
Version:         3.3.4
Finding:         content_delete via wp_delete_post
Status:          likely_true_positive_dataflow
Candidates:      31  FalsePositives(x-verified): 1
Root Cause:      $is_deleted  = $currency_id ? wp_delete_post( $currency_id ) : false;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
