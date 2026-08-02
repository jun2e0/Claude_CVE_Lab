# Vulnerability Scan Report — `woo-thank-you-page-nextmove-lite` v2.24.0

- Generated: 2026-08-02 07:57:26Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ed2a2ad626158e8a4701544f906da7773b19c28fbf676177dd2515a8c1238660`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 4 |
| 🟡 likely_true_positive_semgrep | 2 |
| 🟢 likely_true_positive_dataflow | 5 |
| 🔵 inconclusive_authgated | 2 |
| ⚪ needs_review | 4 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `admin/xlwcty-admin.php:1661` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/xlwcty-admin.php
+++ b/admin/xlwcty-admin.php
@@ -1661 +1661 @@
+							// FIX: esc_html( $thank_you_page_title )   /* or esc_attr / wp_kses_post depending on context */
 							echo $thank_you_page_title ? '<div class="xlwcty_pagename"><strong>Now Editing:</strong> ' . $thank_you_page_title . '</div>' : '';
```

### 🟠 XSS — `admin/xlwcty-admin.php:1671` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/xlwcty-admin.php
+++ b/admin/xlwcty-admin.php
@@ -1671 +1671 @@
+                                // FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
                                 <form target="_blank" id="choose_template_form" action="<?php echo get_the_permalink( $_GET['id'] ); ?>">
```

### 🟠 XSS — `admin/xlwcty-admin.php:1696` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/xlwcty-admin.php
+++ b/admin/xlwcty-admin.php
@@ -1696 +1696 @@
+                            // FIX: esc_html( $preview_action )   /* or esc_attr / wp_kses_post depending on context */
                             <form target="_blank" id="order_preview_form" action="<?php echo $preview_action; ?>">
```

### 🟠 XSS — `admin/xlwcty-admin.php:1707` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/xlwcty-admin.php
+++ b/admin/xlwcty-admin.php
@@ -1707 +1707 @@
+										// FIX: esc_html( $post_language_information['language_code'] )   /* or esc_attr / wp_kses_post depending on context */
 										echo '<input type="hidden" name="lang" value="' . $post_language_information['language_code'] . '"/>';
```

### 🟡 XSS — `admin/xlwcty-admin.php:1722` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/xlwcty-admin.php
+++ b/admin/xlwcty-admin.php
@@ -1722 +1722 @@
+// FIX: esc_html( $string )   /* or esc_attr / wp_kses_post depending on context */
 echo '<option ' . $string . " value='" . $val['key'] . '||' . $val['value'] . "'>" . $val ['label'] . '</option>';
```

### 🟡 XSS — `includes/xlwcty-common.php:253` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/xlwcty-common.php
+++ b/includes/xlwcty-common.php
@@ -253 +253 @@
+// FIX: esc_html( $operator_args['name'] )   /* or esc_attr / wp_kses_post depending on context */
 echo '<input type="hidden" name="' . $operator_args['name'] . '" value="==" />';
```

### 🟢 XSS — `admin/xlwcty-admin.php:505` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/xlwcty-admin.php
+++ b/admin/xlwcty-admin.php
@@ -505 +505 @@
+// FIX: esc_html( $option )   /* or esc_attr / wp_kses_post depending on context */
 echo( $option );
```

### 🟢 OPTIONS_WRITE — `admin/xlwcty-admin.php:1340` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/admin/xlwcty-admin.php
+++ b/admin/xlwcty-admin.php
@@ -1340 +1340 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'xlwcty_custom_thank_you_pages', $custom_pages );
```

### 🟢 OPEN_REDIRECT — `compatibilities/xlwcty_klarna_compatibility.php:29` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/compatibilities/xlwcty_klarna_compatibility.php
+++ b/compatibilities/xlwcty_klarna_compatibility.php
@@ -29 +29 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $link_url, home_url() ) )
 wp_redirect( $link_url );
```

### 🟢 RCE — `rules/class-xlwcty-compatibility.php:212` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $order)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/rules/class-xlwcty-compatibility.php
+++ b/rules/class-xlwcty-compatibility.php
@@ -212 +212 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $order ) + allowlist
 return call_user_func( array( $order, 'get_' . $key ) );
```

### 🟢 OPTIONS_WRITE — `xl/includes/class-xl-opt-in-manager.php:86` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $referer)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/xl/includes/class-xl-opt-in-manager.php
+++ b/xl/includes/class-xl-opt-in-manager.php
@@ -86 +86 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'xl_optin_ref', $referer, false );
```

### 🔵 PLUGIN_INSTALL — `includes/xlwcty-xl-support.php:726` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `activate_plugin`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches activate_plugin, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/xlwcty-xl-support.php
+++ b/includes/xlwcty-xl-support.php
@@ -726 +726 @@
+			// FIX: require current_user_can('install_plugins'|'activate_plugins') and a nonce; never take the plugin/theme slug from an unauthenticated request
 			$activation_result = activate_plugin( $plugin_file );
```

### 🔵 PLUGIN_INSTALL — `includes/xlwcty-xl-support.php:761` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `activate_plugin`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches activate_plugin, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/xlwcty-xl-support.php
+++ b/includes/xlwcty-xl-support.php
@@ -761 +761 @@
+		// FIX: require current_user_can('install_plugins'|'activate_plugins') and a nonce; never take the plugin/theme slug from an unauthenticated request
 		$activation_result = activate_plugin( $plugin_file );
```

### ⚪ OPTIONS_WRITE — `admin/includes/upsell/class-xlwcty-upsell.php:402` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/includes/upsell/class-xlwcty-upsell.php
+++ b/admin/includes/upsell/class-xlwcty-upsell.php
@@ -402 +402 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( $plugin_short_name . '_upsell_displayed', $notice_displayed_count, false );
```

### ⚪ XSS — `admin/includes/xlwcty-admin-wcthankyou-options.php:405` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/includes/xlwcty-admin-wcthankyou-options.php
+++ b/admin/includes/xlwcty-admin-wcthankyou-options.php
@@ -405 +405 @@
+                        // FIX: esc_html( $layout['preview'] )   /* or esc_attr / wp_kses_post depending on context */
                         <img src="<?php echo $layout['preview']; ?>"/>
```

### ⚪ XSS — `xl/includes/class-xl-dashboard-loader.php:38` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/xl/includes/class-xl-dashboard-loader.php
+++ b/xl/includes/class-xl-dashboard-loader.php
@@ -38 +38 @@
+            // FIX: esc_html( $selected )   /* or esc_attr / wp_kses_post depending on context */
             <div class="xl_dashboard_tab_content" id="<?php echo self::$selected; ?>">
```

### ⚪ LFI — `xl/includes/class-xl-dashboard-loader.php:39` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/xl/includes/class-xl-dashboard-loader.php
+++ b/xl/includes/class-xl-dashboard-loader.php
@@ -39 +39 @@
+				// FIX: use an allowlist; validate_file($loader_url) and restrict to a known base dir
 				<?php include_once self::$loader_url . 'views/xl-tabs-' . self::$selected . '.phtml'; ?>
```

## Cross-verified false positives

### ⚫ XSS — `admin/xlwcty-admin.php:1711` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/admin/xlwcty-admin.php
+++ b/admin/xlwcty-admin.php
@@ -1711 +1711 @@
+                                // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
                                 <select class="preview_order_id" data-pre-data='<?php echo wp_json_encode( $this->get_last_order( $_GET['id'], true ) ); ?>'
```

---

```
======================================
Round Summary

Target:          woo-thank-you-page-nextmove-lite
Version:         2.24.0
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      17  FalsePositives(x-verified): 1
Root Cause:      echo $thank_you_page_title ? '<div class="xlwcty_pagename"><strong>Now Editing:<
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
