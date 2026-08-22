# Vulnerability Scan Report — `sell-downloads` v1.2.2

- Generated: 2026-08-22 09:16:57Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `faf5c59bdb30b6bae06643ef75c4dce7dd039db56953a1791a3060c9330b636c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 12 |
| 🔶 axis_review | 1 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 36 |
| ⚫ likely_false_positive | 11 |

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `sd-addons/affiliateroyale.addon.php:83` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/sd-addons/affiliateroyale.addon.php
+++ b/sd-addons/affiliateroyale.addon.php
@@ -83 +83 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option('sd_affiliate_royale_active', (isset($_REQUEST[ 'sd_affiliate_royale_active' ])) ? true : false);
```

### 🟡 SSRF — `feedback/cp-feedback.php:86` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/feedback/cp-feedback.php
+++ b/feedback/cp-feedback.php
@@ -86 +86 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

### 🟡 XSS — `sd-core/sd-functions.php:633` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/sd-core/sd-functions.php
+++ b/sd-core/sd-functions.php
@@ -633 +633 @@
+// FIX: esc_html( $h )   /* or esc_attr / wp_kses_post depending on context */
 echo fread($h, 1024*8);
```

### 🟡 SSRF — `sd-core/sd-ipn.php:68` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/sd-core/sd-ipn.php
+++ b/sd-core/sd-ipn.php
@@ -68 +68 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post($paypal_url, array(
```

### 🟡 LFI — `sell-downloads.php:204` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/sell-downloads.php
+++ b/sell-downloads.php
@@ -204 +204 @@
+// FIX: use an allowlist; validate_file($f_content) and restrict to a known base dir
 $f_content = @file_get_contents($f_url);
```

### 🟡 XSS — `sell-downloads.php:209` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/sell-downloads.php
+++ b/sell-downloads.php
@@ -209 +209 @@
+// FIX: esc_html( $f_content )   /* or esc_attr / wp_kses_post depending on context */
 print $f_content;
```

### 🟡 XSS — `sell-downloads.php:2539` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/sell-downloads.php
+++ b/sell-downloads.php
@@ -2539 +2539 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo '
```

### 🟡 XSS — `sell-downloads.php:2556` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/sell-downloads.php
+++ b/sell-downloads.php
@@ -2556 +2556 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo '
```

### 🟡 XSS — `sell-downloads.php:2564` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/sell-downloads.php
+++ b/sell-downloads.php
@@ -2564 +2564 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo '
```

### 🟡 XSS — `sell-downloads.php:2577` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/sell-downloads.php
+++ b/sell-downloads.php
@@ -2577 +2577 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo '
```

### 🟡 XSS — `sell-downloads.php:2584` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/sell-downloads.php
+++ b/sell-downloads.php
@@ -2584 +2584 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo '
```

### 🟡 XSS — `sell-downloads.php:2592` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/sell-downloads.php
+++ b/sell-downloads.php
@@ -2592 +2592 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo '
```

### 🟡 XSS — `sell-downloads.php:2624` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/sell-downloads.php
+++ b/sell-downloads.php
@@ -2624 +2624 @@
+// FIX: esc_html( $currency )   /* or esc_attr / wp_kses_post depending on context */
 print "<TR><TD><b>{$currency}</b></TD><TD>{$amount}</TD></TR>";
```

### 🟢 XSS — `sd-addons/affiliateroyale.addon.php:75` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches print

**Suggested fix (diff):**

```diff
--- a/sd-addons/affiliateroyale.addon.php
+++ b/sd-addons/affiliateroyale.addon.php
@@ -75 +75 @@
+// FIX: esc_html( $sd_affiliate_royale_active )   /* or esc_attr / wp_kses_post depending on context */
 <input type="checkbox" name="sd_affiliate_royale_active" <?php print( ($sd_affiliate_royale_active) ? 'CHECKED' : '' ); ?> />
```

### 🟢 HEADER_INJECTION — `sell-downloads.php:3130` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/sell-downloads.php
+++ b/sell-downloads.php
@@ -3130 +3130 @@
+// FIX: strip CR/LF and sanitize before header( $GLOBALS['SD_SESSION_ID'] )
 if(!headers_sent()) @setcookie( SD_SESSION_NAME, $GLOBALS['SD_SESSION_ID'], 0, '/' );
```

### 🔵 OPTIONS_WRITE — `sd-core/sd-templates.php:26` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/sd-core/sd-templates.php
+++ b/sd-core/sd-templates.php
@@ -26 +26 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option('sd_custom_templates_active', (isset($_POST['sd_custom_templates_active'])) ? 1 : 0);
```

### 🔵 OPTIONS_WRITE — `sd-core/sd-templates.php:28` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/sd-core/sd-templates.php
+++ b/sd-core/sd-templates.php
@@ -28 +28 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		if(!empty($_POST['product_single_tpl'])) update_option('product_single.tpl.html', $_POST['product_single_tpl']);
```

### 🔵 OPTIONS_WRITE — `sd-core/sd-templates.php:29` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/sd-core/sd-templates.php
+++ b/sd-core/sd-templates.php
@@ -29 +29 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		if(!empty($_POST['product_multiple_tpl'])) update_option('product_multiple.tpl.html', $_POST['product_multiple_tpl']);
```

### 🔵 OPTIONS_WRITE — `sd-core/sd-templates.php:30` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/sd-core/sd-templates.php
+++ b/sd-core/sd-templates.php
@@ -30 +30 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		if(!empty($_POST['product_tpl'])) update_option('product.tpl.html', $_POST['product_tpl']);
```

### 🔵 OPTIONS_WRITE — `sell-downloads.php:1102` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/sell-downloads.php
+++ b/sell-downloads.php
@@ -1102 +1102 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option('sd_main_page', esc_url_raw(sanitize_text_field(stripcslashes($_POST['sd_main_page']))));
```

### 🔵 OPTIONS_WRITE — `sell-downloads.php:1103` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/sell-downloads.php
+++ b/sell-downloads.php
@@ -1103 +1103 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option('sd_online_demo', ((isset($_POST['sd_online_demo'])) ? 1 : 0));
```

### 🔵 OPTIONS_WRITE — `sell-downloads.php:1104` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/sell-downloads.php
+++ b/sell-downloads.php
@@ -1104 +1104 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option('sd_prevent_cache', (isset($_POST['sd_prevent_cache']) ? 1 : 0));
```

### 🔵 OPTIONS_WRITE — `sell-downloads.php:1105` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/sell-downloads.php
+++ b/sell-downloads.php
@@ -1105 +1105 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option('sd_filter_by_type', ((isset($_POST['sd_filter_by_type'])) ? 1 : 0));
```

### 🔵 OPTIONS_WRITE — `sell-downloads.php:1106` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/sell-downloads.php
+++ b/sell-downloads.php
@@ -1106 +1106 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option('sd_filter_by_category', ((isset($_POST['sd_filter_by_category'])) ? 1 : 0));
```

### 🔵 OPTIONS_WRITE — `sell-downloads.php:1107` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/sell-downloads.php
+++ b/sell-downloads.php
@@ -1107 +1107 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option('sd_search_taxonomy', ((isset($_POST['sd_search_taxonomy'])) ? true : false));
```

### 🔵 OPTIONS_WRITE — `sell-downloads.php:1108` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/sell-downloads.php
+++ b/sell-downloads.php
@@ -1108 +1108 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option('sd_items_page_selector', ((isset($_POST['sd_items_page_selector'])) ? 1 : 0));
```

### 🔵 OPTIONS_WRITE — `sell-downloads.php:1109` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/sell-downloads.php
+++ b/sell-downloads.php
@@ -1109 +1109 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option('sd_items_page', @intval(stripcslashes($_POST['sd_items_page'])));
```

### 🔵 OPTIONS_WRITE — `sell-downloads.php:1110` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/sell-downloads.php
+++ b/sell-downloads.php
@@ -1110 +1110 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option('sd_friendly_url', ((isset($_POST['sd_friendly_url'])) ? 1 : 0));
```

### 🔵 OPTIONS_WRITE — `sell-downloads.php:1111` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/sell-downloads.php
+++ b/sell-downloads.php
@@ -1111 +1111 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option('sd_pp_accept_zip', ((isset($_POST['sd_pp_accept_zip'])) ? 1 : 0));
```

### 🔵 OPTIONS_WRITE — `sell-downloads.php:1126` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/sell-downloads.php
+++ b/sell-downloads.php
@@ -1126 +1126 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				) update_option('sd_pp_cover_size', $_POST['sd_pp_cover_size']);
```

### 🔵 OPTIONS_WRITE — `sell-downloads.php:1138` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/sell-downloads.php
+++ b/sell-downloads.php
@@ -1138 +1138 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option('sd_paypal_email', sanitize_email(stripcslashes($_POST['sd_paypal_email'])));
```

### 🔵 OPTIONS_WRITE — `sell-downloads.php:1140` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/sell-downloads.php
+++ b/sell-downloads.php
@@ -1140 +1140 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option('sd_paypal_enabled', ((isset($_POST['sd_paypal_enabled'])) ? 1 : 0));
```

### 🔵 OPTIONS_WRITE — `sell-downloads.php:1141` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/sell-downloads.php
+++ b/sell-downloads.php
@@ -1141 +1141 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option('sd_paypal_sandbox', ((isset($_POST['sd_paypal_sandbox'])) ? true : false));
```

### 🔵 OPTIONS_WRITE — `sell-downloads.php:1142` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/sell-downloads.php
+++ b/sell-downloads.php
@@ -1142 +1142 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option('sd_notification_from_email', sanitize_email(stripcslashes($_POST['sd_notification_from_email'])));
```

### 🔵 OPTIONS_WRITE — `sell-downloads.php:1143` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/sell-downloads.php
+++ b/sell-downloads.php
@@ -1143 +1143 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option('sd_notification_to_email', sanitize_email(stripcslashes($_POST['sd_notification_to_email'])));
```

### 🔵 OPTIONS_WRITE — `sell-downloads.php:1144` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/sell-downloads.php
+++ b/sell-downloads.php
@@ -1144 +1144 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option('sd_notification_to_payer_subject', wp_kses_data(stripcslashes($_POST['sd_notification_to_payer_subject'])));
```

### 🔵 OPTIONS_WRITE — `sell-downloads.php:1145` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/sell-downloads.php
+++ b/sell-downloads.php
@@ -1145 +1145 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option('sd_notification_to_payer_message', wp_kses_data(stripcslashes($_POST['sd_notification_to_payer_message'])));
```

### 🔵 OPTIONS_WRITE — `sell-downloads.php:1146` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/sell-downloads.php
+++ b/sell-downloads.php
@@ -1146 +1146 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option('sd_notification_to_seller_subject', wp_kses_data(stripcslashes($_POST['sd_notification_to_seller_subject'])));
```

### 🔵 OPTIONS_WRITE — `sell-downloads.php:1147` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/sell-downloads.php
+++ b/sell-downloads.php
@@ -1147 +1147 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option('sd_notification_to_seller_message', wp_kses_data(stripcslashes($_POST['sd_notification_to_seller_message'])));
```

### 🔵 OPTIONS_WRITE — `sell-downloads.php:1148` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/sell-downloads.php
+++ b/sell-downloads.php
@@ -1148 +1148 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option('sd_tax', (!empty($_POST['sd_tax']) && ($sd_tax = trim($_POST['sd_tax'])) !== '') ? @floatval($sd_tax) : '');
```

### 🔵 OPTIONS_WRITE — `sell-downloads.php:1149` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/sell-downloads.php
+++ b/sell-downloads.php
@@ -1149 +1149 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option('sd_old_download_link', @floatval(stripcslashes($_POST['sd_old_download_link'])));
```

### 🔵 OPTIONS_WRITE — `sell-downloads.php:1150` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/sell-downloads.php
+++ b/sell-downloads.php
@@ -1150 +1150 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option('sd_downloads_number', @intval(stripcslashes($_POST['sd_downloads_number'])));
```

### 🔵 OPTIONS_WRITE — `sell-downloads.php:1151` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/sell-downloads.php
+++ b/sell-downloads.php
@@ -1151 +1151 @@
+                // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                 update_option('sd_social_buttons', ((isset($_POST['sd_social_buttons'])) ? true : false));
```

### 🔵 OPTIONS_WRITE — `sell-downloads.php:1152` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/sell-downloads.php
+++ b/sell-downloads.php
@@ -1152 +1152 @@
+                // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                 update_option('sd_popularity', ((isset($_POST['sd_popularity'])) ? 1 : 0));
```

### 🔵 OPTIONS_WRITE — `sell-downloads.php:1154` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/sell-downloads.php
+++ b/sell-downloads.php
@@ -1154 +1154 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option('sd_paypal_currency', strip_tags(html_entity_decode(stripcslashes($_POST['sd_paypal_currency']))));
```

### 🔵 OPTIONS_WRITE — `sell-downloads.php:1155` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/sell-downloads.php
+++ b/sell-downloads.php
@@ -1155 +1155 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option('sd_paypal_currency_symbol', strip_tags(html_entity_decode(stripcslashes($_POST['sd_paypal_currency_symbol']))));
```

### 🔵 OPTIONS_WRITE — `sell-downloads.php:1156` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/sell-downloads.php
+++ b/sell-downloads.php
@@ -1156 +1156 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option('sd_paypal_language', strip_tags(html_entity_decode(stripcslashes($_POST['sd_paypal_language']))));
```

### 🔵 OPTIONS_WRITE — `sell-downloads.php:1157` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/sell-downloads.php
+++ b/sell-downloads.php
@@ -1157 +1157 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option('sd_safe_download', ((isset($_POST['sd_safe_download'])) ? true : false));
```

### 🔵 OPTIONS_WRITE — `sell-downloads.php:1158` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/sell-downloads.php
+++ b/sell-downloads.php
@@ -1158 +1158 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option('sd_debug_payment', (isset($_POST['sd_debug_payment'])) ? 1 : 0 );
```

### 🔵 OPTIONS_WRITE — `sell-downloads.php:1159` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/sell-downloads.php
+++ b/sell-downloads.php
@@ -1159 +1159 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option('sd_download_link_for_registered_only', (isset($_POST['sd_download_link_for_registered_only'])) ? 1 : 0 );
```

### 🔵 OPTIONS_WRITE — `sell-downloads.php:1161` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/sell-downloads.php
+++ b/sell-downloads.php
@@ -1161 +1161 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option('sd_troubleshoot_no_ob', (isset($_POST['sd_troubleshoot_no_ob'])) ? 1 : 0 );
```

### 🔶 SSRF — `sd-core/sd-ipn.php:68` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `wp_remote_* (no validation)`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** sev:HIGH, body:returned
- **Axis:** `axes/ssrf`
- **Rationale (cross-verification):** axis ssrf: STORED(2nd-order) reaches an unvalidated wp_remote_* (no validation) from STORED(2nd-order) in @file:sd-core\sd-ipn.php, and the fetched body is returned to the caller (read-SSRF - the only shape Patchstack has accepted, see §H-7b)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `banner.php:35` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/banner.php
+++ b/banner.php
@@ -35 +35 @@
+					// FIX: esc_html( $codepeople_promote_banner_plugins[$_POST['codepeople_promote_banner_plugin'] )   /* or esc_attr / wp_kses_post depending on context */
 					print '<script>document.location.href="'.str_replace('&amp;', '&', esc_js($codepeople_promote_banner_plugins[$_POST['codepeople_promote_banner_plugin']]['plugin_url'])).'";</script>';
```

### ⚫ SQLI — `sd-core/sd-functions.php:346` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/sd-core/sd-functions.php
+++ b/sd-core/sd-functions.php
@@ -346 +346 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $data )   /* never interpolate raw */
 			$data = $wpdb->get_row( $wpdb->prepare( 'SELECT CASE WHEN checking_date IS NULL THEN TIMESTAMPDIFF(MINUTE, NOW(), date) ELSE TIMESTAMPDIFF(MINUTE, NOW(), checking_date) END AS days, downloads, id FROM '.$wpdb->prefix.SDDB_PURCHASE.' WHERE purchase_id=%s AND email=%s ORDER BY checking_date DESC, date DESC', array( sanitize_key($_REQUEST[ 'purchase_id' ]), sanitize_email($GLOBALS[SD_SESSION_NAME][ 'sd_user_email' ]) ) ) );
```

### ⚫ SQLI — `sd-core/sd-functions.php:348` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/sd-core/sd-functions.php
+++ b/sd-core/sd-functions.php
@@ -348 +348 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $data )   /* never interpolate raw */
 			$data = $wpdb->get_row( $wpdb->prepare( 'SELECT CASE WHEN checking_date IS NULL THEN TIMESTAMPDIFF(MINUTE, NOW(), date) ELSE TIMESTAMPDIFF(MINUTE, NOW(), checking_date) END AS days, downloads, id FROM '.$wpdb->prefix.SDDB_PURCHASE.' WHERE purchase_id=%s ORDER BY checking_date DESC, date DESC', array( sanitize_key($_REQUEST[ 'purchase_id' ]) ) ) );
```

### ⚫ SQLI — `sd-core/sd-functions.php:506` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/sd-core/sd-functions.php
+++ b/sd-core/sd-functions.php
@@ -506 +506 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $purchase_rows )   /* never interpolate raw */
 				$purchase_rows = $wpdb->get_results($wpdb->prepare("SELECT * FROM ".$wpdb->prefix.SDDB_PURCHASE." WHERE purchase_id=%s", sanitize_key($_GET['purchase_id'])));
```

### ⚫ SQLI — `sd-core/sd-submit.php:24` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/sd-core/sd-submit.php
+++ b/sd-core/sd-submit.php
@@ -24 +24 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $product )   /* never interpolate raw */
             $product = $wpdb->get_row($wpdb->prepare("SELECT posts_data.id as id, posts_data.price as price, posts.post_title as title FROM ".$wpdb->prefix.SDDB_POST_DATA." as posts_data INNER JOIN ".$wpdb->prefix."posts as posts ON posts.ID = posts_data.id WHERE posts_data.id=%d AND posts.post_status='publish' AND posts.post_type='sd_product'", @intval($_POST['sd_product_id'])));
```

### ⚫ XSS — `sd-core/sd-submit.php:56` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/sd-core/sd-submit.php
+++ b/sd-core/sd-submit.php
@@ -56 +56 @@
+// FIX: esc_html( $cancel_url )   /* or esc_attr / wp_kses_post depending on context */
 <input type="hidden" name="cancel_return" value="<?php print esc_url($cancel_url); ?>" />
```

### ⚫ HEADER_INJECTION — `sd-core/sd-submit.php:76` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/sd-core/sd-submit.php
+++ b/sd-core/sd-submit.php
@@ -76 +76 @@
+	// FIX: strip CR/LF and sanitize before header( $cancel_url )
 	header('location: '.esc_url_raw($cancel_url));
```

### ⚫ OPTIONS_WRITE — `sell-downloads.php:1139` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/sell-downloads.php
+++ b/sell-downloads.php
@@ -1139 +1139 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option('sd_paypal_button', ( !empty( $_POST['sd_paypal_button'] ) && in_array( $_POST['sd_paypal_button'], array( 'button_a.gif', 'button_b.gif', 'button_c.gif', 'button_d.gif' ) )) ? $_POST['sd_paypal_button'] : 'button_d.gif' );
```

### ⚫ OPTIONS_WRITE — `sell-downloads.php:1153` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/sell-downloads.php
+++ b/sell-downloads.php
@@ -1153 +1153 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option('sd_facebook_app_id', ((!empty($_POST['sd_facebook_app_id'])) ? sanitize_key(stripcslashes($_POST['sd_facebook_app_id'])) : ''));
```

### ⚫ SQLI — `sell-downloads.php:2134` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/sell-downloads.php
+++ b/sell-downloads.php
@@ -2134 +2134 @@
+												// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 												$wpdb->query($wpdb->prepare("UPDATE ".$wpdb->prefix.SDDB_POST_DATA." SET purchases=purchases+1 WHERE id=%d", @intval($_POST['new_entry_product'])));
```

### ⚫ XSS — `sell-downloads.php:2428` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/sell-downloads.php
+++ b/sell-downloads.php
@@ -2428 +2428 @@
+								// FIX: esc_html( $buyer )   /* or esc_attr / wp_kses_post depending on context */
 								<label><?php _e('Buyer: ', SD_TEXT_DOMAIN); ?></label><input type="text" name="buyer" id="buyer" value="<?php print esc_attr($buyer); ?>" />
```

---

```
======================================
Round Summary

Target:          sell-downloads
Version:         1.2.2
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      52  FalsePositives(x-verified): 11
Root Cause:      update_option('sd_affiliate_royale_active', (isset($_REQUEST[ 'sd_affiliate_roya
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
