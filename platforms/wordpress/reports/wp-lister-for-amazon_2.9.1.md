# Vulnerability Scan Report — `wp-lister-for-amazon` v2.9.1

- Generated: 2026-08-23 12:42:53Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1d088615373f244a9a3a045271b951f522c3e2a15a06b4a401f42f47faad4af3`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟡 likely_true_positive_semgrep | 9 |
| 🔶 axis_review | 102 |
| 🟣 authz_review | 1 |
| 🔵 inconclusive_authgated | 30 |
| 🟣 authz_review | 1 |
| ⚪ needs_review | 30 |
| ⚫ likely_false_positive | 76 |

## Findings (candidates / confirmed)

### 🟠 DESERIALIZE — `classes/page/ProfilesPage.php:196` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches maybe_unserialize with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/classes/page/ProfilesPage.php
+++ b/classes/page/ProfilesPage.php
@@ -196 +196 @@
+			// FIX: json_decode($profile) OR unserialize($profile, ['allowed_classes' => false])
 			'profile_details'           => maybe_unserialize( $profile->details ),
```

### 🟠 XSS — `views/json_patch_feed_details.php:520` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/views/json_patch_feed_details.php
+++ b/views/json_patch_feed_details.php
@@ -520 +520 @@
+            // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
             <form method="post" action="<?php echo $_SERVER['REQUEST_URI']; ?>" >
```

### 🟡 XSS — `classes/core/WPLA_AjaxHandler.php:911` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/core/WPLA_AjaxHandler.php
+++ b/classes/core/WPLA_AjaxHandler.php
@@ -911 +911 @@
+// FIX: esc_html( $node_id )   /* or esc_attr / wp_kses_post depending on context */
 echo '<li class="directory collapsed"><a href="#" id="wpla_node_id_'.$node_id.'" rel="'
```

### 🟡 XSS — `classes/core/WPLA_AjaxHandler.php:930` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/core/WPLA_AjaxHandler.php
+++ b/classes/core/WPLA_AjaxHandler.php
@@ -930 +930 @@
+// FIX: esc_html( $node_id )   /* or esc_attr / wp_kses_post depending on context */
 echo '<li class="file ext_txt"><a href="#" id="wpla_node_id_'.$node_id.'" rel="'
```

### 🟡 XSS — `classes/core/WPLA_AjaxHandler.php:1143` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/core/WPLA_AjaxHandler.php
+++ b/classes/core/WPLA_AjaxHandler.php
@@ -1143 +1143 @@
+// FIX: esc_html( $error_msg )   /* or esc_attr / wp_kses_post depending on context */
 echo "Error loading PRODUCT schema for Inventory Loader: " . $error_msg;
```

### 🟡 XSS — `classes/core/WPLA_AjaxHandler.php:1188` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/core/WPLA_AjaxHandler.php
+++ b/classes/core/WPLA_AjaxHandler.php
@@ -1188 +1188 @@
+// FIX: esc_html( $error_msg )   /* or esc_attr / wp_kses_post depending on context */
 echo "Error loading PRODUCT schema for Offer Only: " . $error_msg;
```

### 🟡 XSS — `classes/core/WPLA_AjaxHandler.php:1226` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/core/WPLA_AjaxHandler.php
+++ b/classes/core/WPLA_AjaxHandler.php
@@ -1226 +1226 @@
+// FIX: esc_html( $error_msg )   /* or esc_attr / wp_kses_post depending on context */
 echo "Error loading product type: " . $error_msg;
```

### 🟡 XSS — `classes/integration/Woo_ProductMetaBox.php:1088` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/integration/Woo_ProductMetaBox.php
+++ b/classes/integration/Woo_ProductMetaBox.php
@@ -1088 +1088 @@
+// FIX: esc_html( $variation_id )   /* or esc_attr / wp_kses_post depending on context */
 echo "Failed to match variation #$variation_id - please report this to support: $error_msg";
```

### 🟡 DESERIALIZE — `classes/model/AmazonFeed.php:2628` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/model/AmazonFeed.php
+++ b/classes/model/AmazonFeed.php
@@ -2628 +2628 @@
+// FIX: json_decode($params) OR unserialize($params, ['allowed_classes' => false])
 $params = maybe_unserialize( $row->feedOptions );
```

### 🟡 DESERIALIZE — `classes/page/AccountsPage.php:179` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/page/AccountsPage.php
+++ b/classes/page/AccountsPage.php
@@ -179 +179 @@
+// FIX: json_decode($account) OR unserialize($account, ['allowed_classes' => false])
 $account->allowed_markets = maybe_unserialize( $account->allowed_markets );
```

### 🟡 XSS — `classes/table/RepricingTable.php:625` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/table/RepricingTable.php
+++ b/classes/table/RepricingTable.php
@@ -625 +625 @@
+// FIX: esc_html( $btn_url )   /* or esc_attr / wp_kses_post depending on context */
 <a href="<?php echo $btn_url ?>" class="button" style="display: inline-block; margin: 2px 12px 0 0;"><?php echo __( 'Apply lowest price to all items', 'wp-lister-for-amazon' ) ?></a>
```

### 🔵 OPTIONS_WRITE — `classes/core/WPLA_AjaxHandler.php:180` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classes/core/WPLA_AjaxHandler.php
+++ b/classes/core/WPLA_AjaxHandler.php
@@ -180 +180 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option( "wpla_dismissed_$listing_id", true );
```

### 🔵 HEADER_INJECTION — `classes/core/WPLA_AjaxHandler.php:246` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classes/core/WPLA_AjaxHandler.php
+++ b/classes/core/WPLA_AjaxHandler.php
@@ -246 +246 @@
+        // FIX: strip CR/LF and sanitize before header( $domain )
         header("Content-disposition: attachment; filename=\"wpla-" . $domain ."-" . basename($log) . "\"");
```

### 🔵 XSS — `classes/core/WPLA_AjaxHandler.php:320` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classes/core/WPLA_AjaxHandler.php
+++ b/classes/core/WPLA_AjaxHandler.php
@@ -320 +320 @@
+				// FIX: esc_html( $select_mode )   /* or esc_attr / wp_kses_post depending on context */
 				die('invalid select mode: '.$select_mode);
```

### 🔵 OPTIONS_WRITE — `classes/core/WPLA_AjaxHandler.php:382` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classes/core/WPLA_AjaxHandler.php
+++ b/classes/core/WPLA_AjaxHandler.php
@@ -382 +382 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'wpla_default_lowest_price_selection', $price_type_select );
```

### 🔵 DESERIALIZE — `classes/core/WPLA_AjaxHandler.php:423` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches maybe_unserialize, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/core/WPLA_AjaxHandler.php
+++ b/classes/core/WPLA_AjaxHandler.php
@@ -423 +423 @@
+			// FIX: json_decode($pricing_info) OR unserialize($pricing_info, ['allowed_classes' => false])
 			$pricing_info = maybe_unserialize( $listing['pricing_info'] );
```

### 🔵 DESERIALIZE — `classes/core/WPLA_AjaxHandler.php:823` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches maybe_unserialize, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/core/WPLA_AjaxHandler.php
+++ b/classes/core/WPLA_AjaxHandler.php
@@ -823 +823 @@
+				// FIX: json_decode($data['profile_field_data']) OR unserialize($data['profile_field_data'], ['allowed_classes' => false])
 				$data['profile_field_data'] = $profile ? maybe_unserialize( $profile->fields ) : array();
```

### 🔵 DESERIALIZE — `classes/core/WPLA_AjaxHandler.php:1159` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** capability
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches maybe_unserialize, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/core/WPLA_AjaxHandler.php
+++ b/classes/core/WPLA_AjaxHandler.php
@@ -1159 +1159 @@
+					// FIX: json_decode($profile) OR unserialize($profile, ['allowed_classes' => false])
 					'profile_field_data'    => maybe_unserialize( $profile->fields ),
```

### 🔵 DESERIALIZE — `classes/core/WPLA_AjaxHandler.php:1204` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** capability
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches maybe_unserialize, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/core/WPLA_AjaxHandler.php
+++ b/classes/core/WPLA_AjaxHandler.php
@@ -1204 +1204 @@
+					// FIX: json_decode($profile) OR unserialize($profile, ['allowed_classes' => false])
 					'profile_field_data'    => maybe_unserialize( $profile->fields ),
```

### 🔵 DESERIALIZE — `classes/core/WPLA_AjaxHandler.php:1240` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** capability
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches maybe_unserialize, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/core/WPLA_AjaxHandler.php
+++ b/classes/core/WPLA_AjaxHandler.php
@@ -1240 +1240 @@
+					// FIX: json_decode($profile) OR unserialize($profile, ['allowed_classes' => false])
 					'profile_field_data'    => maybe_unserialize( $profile->fields ),
```

### 🔵 XSS — `classes/core/WPLA_AjaxHandler.php:1416` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classes/core/WPLA_AjaxHandler.php
+++ b/classes/core/WPLA_AjaxHandler.php
@@ -1416 +1416 @@
+		// FIX: esc_html( $task )   /* or esc_attr / wp_kses_post depending on context */
 		WPLA()->logger->info('running task: '.print_r($task,1));
```

### 🔵 XSS — `classes/core/WPLA_AjaxHandler.php:2052` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classes/core/WPLA_AjaxHandler.php
+++ b/classes/core/WPLA_AjaxHandler.php
@@ -2052 +2052 @@
+		// FIX: esc_html( $path )   /* or esc_attr / wp_kses_post depending on context */
 		if ( !file_exists( $path ) ) die( 'Invalid file' );
```

### 🔵 LFI — `classes/core/WPLA_AjaxHandler.php:2063` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `readfile`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classes/core/WPLA_AjaxHandler.php
+++ b/classes/core/WPLA_AjaxHandler.php
@@ -2063 +2063 @@
+		// FIX: use an allowlist; validate_file($path) and restrict to a known base dir
 		readfile($path);
```

### 🔵 OPTIONS_WRITE — `classes/page/AccountsPage.php:83` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classes/page/AccountsPage.php
+++ b/classes/page/AccountsPage.php
@@ -83 +83 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'wpla_default_account_id', wpla_clean($_REQUEST['amazon_account']) );
```

### 🔵 XSS — `classes/page/ListingsPage.php:83` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classes/page/ListingsPage.php
+++ b/classes/page/ListingsPage.php
@@ -83 +83 @@
+			// FIX: esc_html( $products )   /* or esc_attr / wp_kses_post depending on context */
 			WPLA()->logger->info('remove_from_amazon / products: '.print_r($products,1));
```

### 🔵 OPEN_REDIRECT — `classes/page/ProfilesPage.php:75` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classes/page/ProfilesPage.php
+++ b/classes/page/ProfilesPage.php
@@ -75 +75 @@
+				// FIX: wp_safe_redirect( wp_validate_redirect( $return_url, home_url() ) )
 				wp_redirect( $return_url );
```

### 🔵 DESERIALIZE — `classes/page/ProfilesPage.php:220` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classes/page/ProfilesPage.php
+++ b/classes/page/ProfilesPage.php
@@ -220 +220 @@
+			// FIX: json_decode($old_profile_details) OR unserialize($old_profile_details, ['allowed_classes' => false])
 			$old_profile_details = maybe_unserialize( $profile->details );
```

### 🔵 RCE — `includes/screen-options/screen-options.php:189` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches call_user_func, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/screen-options/screen-options.php
+++ b/includes/screen-options/screen-options.php
@@ -189 +189 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $panel['save_callback'] ) + allowlist
 			call_user_func($panel['save_callback'], wpla_clean($_POST));
```

### 🔵 XSS — `views/account_edit_sidebar.php:44` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/views/account_edit_sidebar.php
+++ b/views/account_edit_sidebar.php
@@ -44 +44 @@
+                    // FIX: esc_html( $return_to )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="hidden" name="return_to" value="<?php echo wpla_clean_attr( $return_to ); ?>" />
```

### 🔵 XSS — `views/import/import_page.php:53` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/views/import/import_page.php
+++ b/views/import/import_page.php
@@ -53 +53 @@
+							// FIX: esc_html( $_REQUEST['wpla_asin_list'] )   /* or esc_attr / wp_kses_post depending on context */
 							<textarea name="wpla_asin_list" style="width:100%;height:230px;"><?php echo isset($_REQUEST['wpla_asin_list']) ? sanitize_textarea_field($_REQUEST['wpla_asin_list']) : '' ?></textarea>
```

### 🔵 XSS — `views/log_details.php:89` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/views/log_details.php
+++ b/views/log_details.php
@@ -89 +89 @@
+			// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 			<!-- <a href="<?php echo $_SERVER['REQUEST_URI']; ?>&send_to_support=yes" target="_blank">send to support</a> &middot; -->
```

### 🔵 XSS — `views/profile/edit_sidebar.php:97` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/views/profile/edit_sidebar.php
+++ b/views/profile/edit_sidebar.php
@@ -97 +97 @@
+										// FIX: esc_html( $_GET['return_to'] )   /* or esc_attr / wp_kses_post depending on context */
 										<input type="hidden" name="return_to"      value="<?php echo isset($_GET['return_to'])      ? wpla_clean_attr($_GET['return_to']) : '' ?>" />
```

### 🔵 XSS — `views/profile/edit_sidebar.php:98` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/views/profile/edit_sidebar.php
+++ b/views/profile/edit_sidebar.php
@@ -98 +98 @@
+										// FIX: esc_html( $_GET['listing_status'] )   /* or esc_attr / wp_kses_post depending on context */
 										<input type="hidden" name="listing_status" value="<?php echo isset($_GET['listing_status']) ? wpla_clean_attr($_GET['listing_status']) : '' ?>" />
```

### 🔵 XSS — `views/profile/edit_sidebar.php:99` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/views/profile/edit_sidebar.php
+++ b/views/profile/edit_sidebar.php
@@ -99 +99 @@
+										// FIX: esc_html( $_GET['profile_id'] )   /* or esc_attr / wp_kses_post depending on context */
 										<input type="hidden" name="profile_id"     value="<?php echo isset($_GET['profile_id'])     ? wpla_clean_attr($_GET['profile_id']) : '' ?>" />
```

### 🔵 XSS — `views/profile/edit_sidebar.php:100` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/views/profile/edit_sidebar.php
+++ b/views/profile/edit_sidebar.php
@@ -100 +100 @@
+										// FIX: esc_html( $_GET['account_id'] )   /* or esc_attr / wp_kses_post depending on context */
 										<input type="hidden" name="account_id"     value="<?php echo isset($_GET['account_id'])     ? wpla_clean_attr($_GET['account_id']) : '' ?>" />
```

### 🔵 XSS — `views/profile/edit_sidebar.php:101` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/views/profile/edit_sidebar.php
+++ b/views/profile/edit_sidebar.php
@@ -101 +101 @@
+										// FIX: esc_html( $_GET['s'] )   /* or esc_attr / wp_kses_post depending on context */
 										<input type="hidden" name="s" value="<?php echo isset($_GET['s']) ? wpla_clean_attr( $_GET['s'] ) : '' ?>" />
```

### 🔵 XSS — `views/tools_repricing.php:252` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/views/tools_repricing.php
+++ b/views/tools_repricing.php
@@ -252 +252 @@
+						// FIX: esc_html( $_REQUEST['repricing_status'] )   /* or esc_attr / wp_kses_post depending on context */
 						ajaxurl_extra_params += '&repricing_status=' + "<?php echo isset($_REQUEST['repricing_status']) ? wpla_clean($_REQUEST['repricing_status']) : ''; ?>";
```

### 🔵 XSS — `views/tools_repricing.php:253` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/views/tools_repricing.php
+++ b/views/tools_repricing.php
@@ -253 +253 @@
+						// FIX: esc_html( $_REQUEST['buybox_status'] )   /* or esc_attr / wp_kses_post depending on context */
 						ajaxurl_extra_params += '&buybox_status='    + "<?php echo isset($_REQUEST['buybox_status'])    ? wpla_clean($_REQUEST['buybox_status'])    : ''; ?>";
```

### 🔵 XSS — `views/tools_repricing.php:254` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/views/tools_repricing.php
+++ b/views/tools_repricing.php
@@ -254 +254 @@
+						// FIX: esc_html( $_REQUEST['stock_status'] )   /* or esc_attr / wp_kses_post depending on context */
 						ajaxurl_extra_params += '&stock_status='     + "<?php echo isset($_REQUEST['stock_status'])     ? wpla_clean($_REQUEST['stock_status'])     : ''; ?>";
```

### 🔵 XSS — `views/tools_repricing.php:255` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/views/tools_repricing.php
+++ b/views/tools_repricing.php
@@ -255 +255 @@
+						// FIX: esc_html( $_REQUEST['fba_status'] )   /* or esc_attr / wp_kses_post depending on context */
 						ajaxurl_extra_params += '&fba_status='       + "<?php echo isset($_REQUEST['fba_status'])       ? wpla_clean($_REQUEST['fba_status'])       : ''; ?>";
```

### 🔵 XSS — `views/tools_repricing.php:256` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/views/tools_repricing.php
+++ b/views/tools_repricing.php
@@ -256 +256 @@
+						// FIX: esc_html( $_REQUEST['fba_age'] )   /* or esc_attr / wp_kses_post depending on context */
 						ajaxurl_extra_params += '&fba_age='          + "<?php echo isset($_REQUEST['fba_age'])          ? wpla_clean($_REQUEST['fba_age'])          : ''; ?>";
```

### ⚪ XSS — `classes/integration/Woo_Backend.php:2389` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/integration/Woo_Backend.php
+++ b/classes/integration/Woo_Backend.php
@@ -2389 +2389 @@
+					// FIX: esc_html( $account_id )   /* or esc_attr / wp_kses_post depending on context */
 					<?php if ( $account_id == $account->id ) echo 'selected'; ?>
```

### ⚪ XSS — `classes/page/FeedsPage.php:343` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/page/FeedsPage.php
+++ b/classes/page/FeedsPage.php
@@ -343 +343 @@
+			// FIX: esc_html( $feed )   /* or esc_attr / wp_kses_post depending on context */
 			if ( ! $feed ) die('unknown feed');
```

### ⚪ XSS — `classes/page/FeedsPage.php:346` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/page/FeedsPage.php
+++ b/classes/page/FeedsPage.php
@@ -346 +346 @@
+			// FIX: esc_html( $_REQUEST['sig'] )   /* or esc_attr / wp_kses_post depending on context */
 			if ( wpla_clean($_REQUEST['sig']) != $signature ) die('invalid signature');
```

### ⚪ XSS — `classes/page/FeedsPage.php:457` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/page/FeedsPage.php
+++ b/classes/page/FeedsPage.php
@@ -457 +457 @@
+			// FIX: esc_html( $feed )   /* or esc_attr / wp_kses_post depending on context */
 			echo $feed->data;
```

### ⚪ XSS — `classes/page/FeedsPage.php:467` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/page/FeedsPage.php
+++ b/classes/page/FeedsPage.php
@@ -467 +467 @@
+		// FIX: esc_html( $feed )   /* or esc_attr / wp_kses_post depending on context */
 		if ( ! $feed ) die('Invalid feed');
```

### ⚪ HEADER_INJECTION — `classes/page/FeedsPage.php:479` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/page/FeedsPage.php
+++ b/classes/page/FeedsPage.php
@@ -479 +479 @@
+		// FIX: strip CR/LF and sanitize before header( $feed )
 		if ( @filesize($feed->data) ) header('Content-Length: ' . filesize($feed->data) );
```

### ⚪ SQLI — `classes/page/ListingsPage.php:727` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/page/ListingsPage.php
+++ b/classes/page/ListingsPage.php
@@ -727 +727 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $items )   /* never interpolate raw */
         $items = $wpdb->get_var("
```

### ⚪ SQLI — `classes/page/ListingsPage.php:748` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/page/ListingsPage.php
+++ b/classes/page/ListingsPage.php
@@ -748 +748 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $items )   /* never interpolate raw */
         $items = $wpdb->get_var("
```

### ⚪ SQLI — `classes/page/ListingsPage.php:765` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/page/ListingsPage.php
+++ b/classes/page/ListingsPage.php
@@ -765 +765 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $items )   /* never interpolate raw */
         $items = $wpdb->get_var("
```

### ⚪ OPEN_REDIRECT — `classes/page/ProfilesPage.php:317` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/page/ProfilesPage.php
+++ b/classes/page/ProfilesPage.php
@@ -317 +317 @@
+		// FIX: wp_safe_redirect( wp_validate_redirect( $new_profile_id, home_url() ) )
 		wp_redirect( get_admin_url().'admin.php?page=wpla-profiles&action=edit&profile='.$new_profile_id );
```

### ⚪ FILE_UPLOAD — `classes/page/ProfilesPage.php:393` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/page/ProfilesPage.php
+++ b/classes/page/ProfilesPage.php
@@ -393 +393 @@
+            // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
             if ( move_uploaded_file( $_FILES['wpla_file_upload_profile']['tmp_name'], $target_path ) ) {
```

### ⚪ DESERIALIZE — `classes/page/ProfilesPage.php:449` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/page/ProfilesPage.php
+++ b/classes/page/ProfilesPage.php
@@ -449 +449 @@
+			// FIX: json_decode($fields) OR unserialize($fields, ['allowed_classes' => false])
 			$fields = maybe_unserialize( $profile->fields );
```

### ⚪ XSS — `classes/page/ReportsPage.php:111` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/page/ReportsPage.php
+++ b/classes/page/ReportsPage.php
@@ -111 +111 @@
+			// FIX: esc_html( $report )   /* or esc_attr / wp_kses_post depending on context */
 			if ( ! $report ) die('unknown report');
```

### ⚪ XSS — `classes/page/ReportsPage.php:114` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/page/ReportsPage.php
+++ b/classes/page/ReportsPage.php
@@ -114 +114 @@
+			// FIX: esc_html( $_REQUEST['sig'] )   /* or esc_attr / wp_kses_post depending on context */
 			if ( $_REQUEST['sig'] != $signature ) die('invalid signature');
```

### ⚪ XSS — `classes/page/ReportsPage.php:310` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/page/ReportsPage.php
+++ b/classes/page/ReportsPage.php
@@ -310 +310 @@
+		// FIX: esc_html( $report )   /* or esc_attr / wp_kses_post depending on context */
 		if ( ! $report ) die('Invalid report');
```

### ⚪ HEADER_INJECTION — `classes/page/ReportsPage.php:317` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/page/ReportsPage.php
+++ b/classes/page/ReportsPage.php
@@ -317 +317 @@
+		// FIX: strip CR/LF and sanitize before header( $feed )
 		if ( @filesize($feed->data) ) header('Content-Length: ' . filesize($report->data) );
```

### ⚪ XSS — `classes/page/ReportsPage.php:325` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/page/ReportsPage.php
+++ b/classes/page/ReportsPage.php
@@ -325 +325 @@
+		// FIX: esc_html( $report )   /* or esc_attr / wp_kses_post depending on context */
 		echo $report->data;
```

### ⚪ OPTIONS_WRITE — `classes/page/SkuGenPage.php:111` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/page/SkuGenPage.php
+++ b/classes/page/SkuGenPage.php
@@ -111 +111 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( 'wpla_skugen_mode_simple', 	 wpla_clean($_REQUEST['wpla_skugen_mode_simple']) );
```

### ⚪ OPTIONS_WRITE — `classes/page/SkuGenPage.php:112` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/page/SkuGenPage.php
+++ b/classes/page/SkuGenPage.php
@@ -112 +112 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( 'wpla_skugen_mode_variation', wpla_clean($_REQUEST['wpla_skugen_mode_variation']) );
```

### ⚪ OPTIONS_WRITE — `classes/page/SkuGenPage.php:113` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/page/SkuGenPage.php
+++ b/classes/page/SkuGenPage.php
@@ -113 +113 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( 'wpla_skugen_mode_case', 	 wpla_clean($_REQUEST['wpla_skugen_mode_case']) );
```

### ⚪ OPTIONS_WRITE — `classes/page/SkuGenPage.php:114` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/page/SkuGenPage.php
+++ b/classes/page/SkuGenPage.php
@@ -114 +114 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( 'wpla_skugen_duplicate_mode', wpla_clean($_REQUEST['wpla_skugen_duplicate_mode']) );
```

### ⚪ XSS — `classes/table/FeedsTable.php:650` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/table/FeedsTable.php
+++ b/classes/table/FeedsTable.php
@@ -650 +650 @@
+                        // FIX: esc_html( $account_id )   /* or esc_attr / wp_kses_post depending on context */
                         <?php if ( $account_id == $account->id ) echo 'selected'; ?>
```

### ⚪ XSS — `classes/table/ListingsTable.php:1377` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/table/ListingsTable.php
+++ b/classes/table/ListingsTable.php
@@ -1377 +1377 @@
+                // FIX: esc_html( $profile_id )   /* or esc_attr / wp_kses_post depending on context */
                 <option value="_NONE_" <?php if ( $profile_id == '_NONE_' ) echo 'selected'; ?> ><?php _e( 'No profile', 'wp-lister-for-amazon' ) ?></option>
```

### ⚪ XSS — `classes/table/ListingsTable.php:1380` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/table/ListingsTable.php
+++ b/classes/table/ListingsTable.php
@@ -1380 +1380 @@
+                        // FIX: esc_html( $profile_id )   /* or esc_attr / wp_kses_post depending on context */
                         <?php if ( $profile_id == $profile->profile_id ) echo 'selected'; ?>
```

### ⚪ XSS — `classes/table/ListingsTable.php:1389` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/table/ListingsTable.php
+++ b/classes/table/ListingsTable.php
@@ -1389 +1389 @@
+                        // FIX: esc_html( $account_id )   /* or esc_attr / wp_kses_post depending on context */
                         <?php if ( $account_id == $account->id ) echo 'selected'; ?>
```

### ⚪ XSS — `classes/table/LogTable.php:509` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/table/LogTable.php
+++ b/classes/table/LogTable.php
@@ -509 +509 @@
+                        // FIX: esc_html( $callname )   /* or esc_attr / wp_kses_post depending on context */
                         <?php if ( $callname == $call ) echo 'selected'; ?>
```

### ⚪ XSS — `classes/table/LogTable.php:518` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/table/LogTable.php
+++ b/classes/table/LogTable.php
@@ -518 +518 @@
+                        // FIX: esc_html( $usertype )   /* or esc_attr / wp_kses_post depending on context */
                         <?php if ( $usertype == $type ) echo 'selected'; ?>
```

### ⚪ XSS — `classes/table/OrdersTable.php:485` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/table/OrdersTable.php
+++ b/classes/table/OrdersTable.php
@@ -485 +485 @@
+                        // FIX: esc_html( $account_id )   /* or esc_attr / wp_kses_post depending on context */
                         <?php if ( $account_id == $account->id ) echo 'selected'; ?>
```

### ⚪ XSS — `classes/table/ReportsTable.php:485` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/table/ReportsTable.php
+++ b/classes/table/ReportsTable.php
@@ -485 +485 @@
+                        // FIX: esc_html( $account_id )   /* or esc_attr / wp_kses_post depending on context */
                         <?php if ( $account_id == $account->id ) echo 'selected'; ?>
```

### ⚪ XSS — `classes/table/StockLogTable.php:223` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/table/StockLogTable.php
+++ b/classes/table/StockLogTable.php
@@ -223 +223 @@
+                        // FIX: esc_html( $usertype )   /* or esc_attr / wp_kses_post depending on context */
                         <?php if ( $usertype == $type ) echo 'selected'; ?>
```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/core/WPLA_AjaxHandler.php:67` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpla_oauth_callback`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_process_oauth_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `classes/core/WPLA_CronActions.php:1031` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $rows reaches an unprepared query from STORED(2nd-order) in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `classes/core/WPLA_CronActions.php:1038` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $rows reaches an unprepared query from STORED(2nd-order) in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `classes/core/WPLA_CronActions.php:1053` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $rows reaches an unprepared query from STORED(2nd-order) in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `classes/core/WPLA_CronActions.php:1056` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $rows reaches an unprepared query from STORED(2nd-order) in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `classes/core/WPLA_CronActions.php:1063` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $rows reaches an unprepared query from STORED(2nd-order) in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `classes/core/WPLA_CronActions.php:1070` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $rows reaches an unprepared query from STORED(2nd-order) in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `classes/core/WPLA_CronActions.php:1077` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $rows reaches an unprepared query from STORED(2nd-order) in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/ajax/pnq_log.php:104` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=wpla_instance)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/apply_lowest_price.php:86` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=wpla_default_lowest_price_selection)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/apply_lowest_price.php:87` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=wpla_default_lowest_price_selection)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/common_header.php:34` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=wpla_ajax_error_handling)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/import/import_page.php:63` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=wpla_default_account_id)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/order_details.php:196` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=date_format)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/order_details.php:197` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=date_format)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/order_details.php:242` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=date_format)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/settings_dev.php:68` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=wpla_db_version)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/account_edit_sidebar.php:44` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/import/import_page.php:53` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/json_patch_feed_details.php:520` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/log_details.php:89` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/profile/edit_sidebar.php:97` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/profile/edit_sidebar.php:98` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/profile/edit_sidebar.php:99` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/profile/edit_sidebar.php:100` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/profile/edit_sidebar.php:101` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/tools_repricing.php:252` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/tools_repricing.php:253` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/tools_repricing.php:254` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/tools_repricing.php:255` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/tools_repricing.php:256` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `classes/abstract/WPLA_BasePlugin.php:11` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in __construct (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `classes/page/ProfilesPage.php:382` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in process_upload (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `includes/amazon/vendor-prefixed/guzzlehttp/psr7/src/Utils.php:306` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in streamFor (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/core/WPLA_Amazon_SP_API.php:1621` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=wpla_get_orders_next_token_, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/helper/WPLA_InventoryCheck.php:263` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=wpla_bg_inventory_check_step, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/helper/WPLA_MinMaxPriceWizard.php:125` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_amazon_minimum_price, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/helper/WPLA_MinMaxPriceWizard.php:126` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_amazon_maximum_price, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/helper/WPLA_UpgradeHelper.php:1356` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=wpla_db_version, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/integration/Woo_Backend.php:319` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=_amazon_price, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/integration/Woo_Product_Feed_MetaBox.php:406` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=_wpla_custom_feed_tpl_id, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/integration/Woo_Product_Feed_MetaBox.php:420` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=_wpla_custom_product_type, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/integration/Woo_Product_Feed_MetaBox.php:421` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=_wpla_custom_marketplace_id, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/integration/Woo_ProductBuilder.php:1340` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=attribute_, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/integration/Woo_ProductBuilder.php:1392` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_price, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/integration/Woo_ProductBuilder.php:1393` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_min_variation_price, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/integration/Woo_ProductBuilder.php:1394` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_max_variation_price, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/integration/Woo_ProductBuilder.php:1395` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_min_variation_regular_price, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/integration/Woo_ProductBuilder.php:1396` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_max_variation_regular_price, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/integration/Woo_ProductBuilder.php:1397` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_min_variation_sale_price, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/integration/Woo_ProductBuilder.php:1398` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_max_variation_sale_price, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/integration/Woo_ProductMetaBox.php:462` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=_amazon_title, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/integration/Woo_ProductMetaBox.php:463` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=_amazon_price, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/integration/Woo_ProductMetaBox.php:467` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=_amazon_b2b_price, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/integration/Woo_ProductMetaBox.php:475` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=_amazon_minimum_price, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/integration/Woo_ProductMetaBox.php:476` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=_amazon_maximum_price, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/integration/Woo_ProductMetaBox.php:477` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=_amazon_product_id, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/integration/Woo_ProductMetaBox.php:478` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=_amazon_id_type, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/integration/Woo_ProductMetaBox.php:479` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=_amazon_condition_type, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/integration/Woo_ProductMetaBox.php:480` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=_amazon_condition_note, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/integration/Woo_ProductMetaBox.php:481` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=_amazon_external_repricer, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/integration/Woo_ProductMetaBox.php:482` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=_amazon_fba_overwrite, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/integration/Woo_ProductMetaBox.php:483` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=_amazon_restock_date, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/integration/Woo_ProductMetaBox.php:484` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=_amazon_bullet_point1, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/integration/Woo_ProductMetaBox.php:485` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=_amazon_bullet_point2, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/integration/Woo_ProductMetaBox.php:486` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=_amazon_bullet_point3, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/integration/Woo_ProductMetaBox.php:487` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=_amazon_bullet_point4, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/integration/Woo_ProductMetaBox.php:488` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=_amazon_bullet_point5, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/integration/Woo_ProductMetaBox.php:491` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=_amazon_search_term, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/integration/Woo_ProductMetaBox.php:493` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=_amazon_generic_keywords1, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/integration/Woo_ProductMetaBox.php:494` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=_amazon_generic_keywords2, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/integration/Woo_ProductMetaBox.php:495` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=_amazon_generic_keywords3, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/integration/Woo_ProductMetaBox.php:496` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=_amazon_generic_keywords4, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/integration/Woo_ProductMetaBox.php:497` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=_amazon_generic_keywords5, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/integration/Woo_ProductMetaBox.php:500` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=_amazon_product_description, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/integration/Woo_ProductMetaBox.php:502` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=_wpla_asin, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/integration/Woo_ProductMetaBox.php:677` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/integration/Woo_ProductMetaBox.php:986` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=_amazon_product_id, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/integration/Woo_ProductMetaBox.php:987` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=_amazon_id_type, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/integration/Woo_ProductMetaBox.php:988` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=_wpla_asin, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/integration/Woo_ProductMetaBox.php:989` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=_amazon_price, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/integration/Woo_ProductMetaBox.php:993` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=_amazon_b2b_price, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/integration/Woo_ProductMetaBox.php:1001` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=_amazon_minimum_price, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/integration/Woo_ProductMetaBox.php:1002` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=_amazon_maximum_price, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/integration/Woo_ProductMetaBox.php:1003` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=_amazon_condition_type, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/integration/Woo_ProductMetaBox.php:1004` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=_amazon_condition_note, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/integration/Woo_ProductMetaBox.php:1005` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=_amazon_fba_overwrite, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/integration/Woo_ProductMetaBox.php:1006` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=_amazon_handling_time, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/integration/Woo_ProductMetaBox.php:1007` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=_amazon_restock_date, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/integration/Woo_ProductMetaBox.php:1008` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=_amazon_is_disabled, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/integration/Woo_ProductMetaBox.php:1011` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=_amazon_product_id, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/integration/WPLA_MSRP_Addon.php:81` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=_msrp, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/integration/WPLA_MSRP_Addon.php:99` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=_msrp_price, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/model/AmazonFeed.php:591` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=wpla_feeds_in_progress, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/page/SkuGenPage.php:76` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REST-PARAM reaches a maybe_unserialize store (key=_sku, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/page/SkuGenPage.php:111` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REST-PARAM reaches a maybe_unserialize store (key=wpla_skugen_mode_simple, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/page/SkuGenPage.php:112` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REST-PARAM reaches a maybe_unserialize store (key=wpla_skugen_mode_variation, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/page/SkuGenPage.php:113` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REST-PARAM reaches a maybe_unserialize store (key=wpla_skugen_mode_case, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/page/SkuGenPage.php:114` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REST-PARAM reaches a maybe_unserialize store (key=wpla_skugen_duplicate_mode, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/page/ToolsPage.php:423` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_amazon_product_id, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/page/ToolsPage.php:438` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_amazon_product_id, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `classes/core/WPLA_CronActions.php:59` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler cron_update_schedule is [NO-GUARD | HIGH] with guard=wp_ajax_nopriv_wpla_run_scheduled_tasks,wp_ajax_nopriv_wplister_run_scheduled_tasks,wp_ajax_wpla_run_scheduled_tasks,wp_ajax_wplister_run_scheduled_tasks and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `classes/core/WPLA_CronActions.php:960` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `SQL write (non-$wpdb handle)`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler request_daily_inventory_report is [NO-GUARD | HIGH] with guard=wp_ajax_nopriv_wpla_request_inventory_report,wp_ajax_wpla_request_inventory_report and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `classes/helper/WPLA_AmazonWebHelper.php:356` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/helper/WPLA_AmazonWebHelper.php
+++ b/classes/helper/WPLA_AmazonWebHelper.php
@@ -356 +356 @@
+		// FIX: use an allowlist; validate_file($pairs) and restrict to a known base dir
 		$pairs = explode("&", strtolower($source) == 'post' ? file_get_contents("php://input") : $_SERVER['QUERY_STRING']);
```

### ⚫ LFI — `classes/helper/WPLA_FeedTemplateHelper.php:1232` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/helper/WPLA_FeedTemplateHelper.php
+++ b/classes/helper/WPLA_FeedTemplateHelper.php
@@ -1232 +1232 @@
+        // FIX: use an allowlist; validate_file($pairs) and restrict to a known base dir
         $pairs = explode("&", strtolower($source) == 'post' ? file_get_contents("php://input") : $_SERVER['QUERY_STRING']);
```

### ⚫ XSS — `classes/integration/Woo_Backend.php:1212` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/integration/Woo_Backend.php
+++ b/classes/integration/Woo_Backend.php
@@ -1212 +1212 @@
+	    // FIX: esc_html( $_REQUEST['is_on_amazon'] )   /* or esc_attr / wp_kses_post depending on context */
 	    echo '<input type="hidden" name="is_on_amazon" value="' . esc_attr( wpla_clean($_REQUEST['is_on_amazon']) ) . '" />';
```

### ⚫ XSS — `classes/integration/Woo_Backend.php:1484` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/integration/Woo_Backend.php
+++ b/classes/integration/Woo_Backend.php
@@ -1484 +1484 @@
+						// FIX: esc_html( $disabled )   /* or esc_attr / wp_kses_post depending on context */
 						<option <?php disabled( true, $disabled ); ?> value="<?php echo esc_attr( $profile->profile_id ); ?>"><?php echo esc_html( $profile->profile_name ); ?></option>
```

### ⚫ XSS — `classes/integration/Woo_Backend.php:1528` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/integration/Woo_Backend.php
+++ b/classes/integration/Woo_Backend.php
@@ -1528 +1528 @@
+					// FIX: esc_html( $profile )   /* or esc_attr / wp_kses_post depending on context */
 					<option value="<?php echo esc_attr( $profile->profile_id ); ?>" <?php selected( $selected, $profile->profile_id ); ?>>
```

### ⚫ XSS — `classes/integration/Woo_Backend.php:1530` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/integration/Woo_Backend.php
+++ b/classes/integration/Woo_Backend.php
@@ -1530 +1530 @@
+						// FIX: esc_html( $profile )   /* or esc_attr / wp_kses_post depending on context */
 						echo esc_html( $profile->profile_name );
```

### ⚫ XSS — `classes/integration/Woo_Backend.php:1573` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/integration/Woo_Backend.php
+++ b/classes/integration/Woo_Backend.php
@@ -1573 +1573 @@
+                                // FIX: esc_html( $profile )   /* or esc_attr / wp_kses_post depending on context */
                                 <option value="<?php echo esc_attr( $profile->profile_id ); ?>" <?php selected( $item->profile_id, $profile->profile_id ); ?>>
```

### ⚫ XSS — `classes/integration/Woo_Backend.php:1574` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/integration/Woo_Backend.php
+++ b/classes/integration/Woo_Backend.php
@@ -1574 +1574 @@
+                                    // FIX: esc_html( $profile )   /* or esc_attr / wp_kses_post depending on context */
                                     <?php echo esc_html( $profile->profile_name ); ?>
```

### ⚫ XSS — `classes/integration/Woo_Backend.php:2394` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/integration/Woo_Backend.php
+++ b/classes/integration/Woo_Backend.php
@@ -2394 +2394 @@
+        // FIX: esc_html( $_REQUEST['is_from_amazon'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="is_from_amazon" value="<?php echo isset($_REQUEST['is_from_amazon']) ? esc_attr( wpla_clean($_REQUEST['is_from_amazon']) ) : '' ?>">
```

### ⚫ XSS — `classes/integration/Woo_ProductMetaBox.php:818` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/integration/Woo_ProductMetaBox.php
+++ b/classes/integration/Woo_ProductMetaBox.php
@@ -818 +818 @@
+                    // FIX: esc_html( $loop )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="text" name="variable_amazon_price[<?php echo $loop; ?>]" class="wc_input_price" value="<?php echo esc_attr( $_amazon_price ); ?>" />
```

### ⚫ XSS — `classes/integration/Woo_ProductMetaBox.php:839` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/integration/Woo_ProductMetaBox.php
+++ b/classes/integration/Woo_ProductMetaBox.php
@@ -839 +839 @@
+                    // FIX: esc_html( $loop )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="text" name="variable_amazon_minimum_price[<?php echo $loop; ?>]" class="wc_input_price" value="<?php echo esc_attr( $_amazon_minimum_price ); ?>" />
```

### ⚫ XSS — `classes/integration/Woo_ProductMetaBox.php:846` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/integration/Woo_ProductMetaBox.php
+++ b/classes/integration/Woo_ProductMetaBox.php
@@ -846 +846 @@
+                    // FIX: esc_html( $loop )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="text" name="variable_amazon_maximum_price[<?php echo $loop; ?>]" class="wc_input_price" value="<?php echo esc_attr( $_amazon_maximum_price ); ?>" />
```

### ⚫ XSS — `classes/page/FeedsPage.php:454` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/page/FeedsPage.php
+++ b/classes/page/FeedsPage.php
@@ -454 +454 @@
+			// FIX: esc_html( $feed )   /* or esc_attr / wp_kses_post depending on context */
 			echo json_encode( json_decode($feed->data), JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE );
```

### ⚫ XSS — `classes/page/FeedsPage.php:487` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/page/FeedsPage.php
+++ b/classes/page/FeedsPage.php
@@ -487 +487 @@
+		// FIX: esc_html( $use_results )   /* or esc_attr / wp_kses_post depending on context */
 		echo $use_results ? $feed->results : json_encode( json_decode($feed->data), JSON_PRETTY_PRINT );
```

### ⚫ XSS — `views/apply_lowest_price.php:79` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/apply_lowest_price.php
+++ b/views/apply_lowest_price.php
@@ -79 +79 @@
+            // FIX: esc_html( $_REQUEST['id'] )   /* or esc_attr / wp_kses_post depending on context */
             <input type="hidden" name="listing_id" value="<?php echo absint( $_REQUEST['id'] ) ?>" />
```

### ⚫ XSS — `views/feed_details.php:298` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/feed_details.php
+++ b/views/feed_details.php
@@ -298 +298 @@
+            // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
             <form method="post" action="<?php echo esc_url( $_SERVER['REQUEST_URI'] ); ?>" >
```

### ⚫ XSS — `views/feeds_page.php:56` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/feeds_page.php
+++ b/views/feeds_page.php
@@ -56 +56 @@
+        // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="page" value="<?php echo esc_attr( $_REQUEST['page'] ) ?>" />
```

### ⚫ XSS — `views/feeds_page.php:58` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/feeds_page.php
+++ b/views/feeds_page.php
@@ -58 +58 @@
+        // FIX: esc_html( $_REQUEST['paged'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="paged" value="<?php echo isset( $_REQUEST['paged'] ) ? esc_attr($_REQUEST['paged']) : '-1' ?>" />
```

### ⚫ XSS — `views/feeds_page.php:59` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/feeds_page.php
+++ b/views/feeds_page.php
@@ -59 +59 @@
+        // FIX: esc_html( $_REQUEST['feed_status'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="feed_status" value="<?php echo isset( $_REQUEST['feed_status'] ) ? esc_attr($_REQUEST['feed_status']) : '' ?>" />
```

### ⚫ XSS — `views/feeds_page.php:60` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/feeds_page.php
+++ b/views/feeds_page.php
@@ -60 +60 @@
+        // FIX: esc_html( $_REQUEST['account_id'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="account_id" value="<?php echo isset( $_REQUEST['account_id'] ) ? esc_attr($_REQUEST['account_id']) : '' ?>" />
```

### ⚫ XSS — `views/feeds_page.php:66` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/feeds_page.php
+++ b/views/feeds_page.php
@@ -66 +66 @@
+        // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="page" value="<?php echo esc_attr( $_REQUEST['page'] ) ?>" />
```

### ⚫ XSS — `views/json_feed_details.php:388` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/json_feed_details.php
+++ b/views/json_feed_details.php
@@ -388 +388 @@
+            // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
             <form method="post" action="<?php echo esc_url( $_SERVER['REQUEST_URI'] ); ?>" >
```

### ⚫ XSS — `views/listings_page.php:105` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/listings_page.php
+++ b/views/listings_page.php
@@ -105 +105 @@
+        // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="page" value="<?php echo esc_attr( $_REQUEST['page'] ) ?>" />
```

### ⚫ XSS — `views/listings_page.php:106` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/listings_page.php
+++ b/views/listings_page.php
@@ -106 +106 @@
+        // FIX: esc_html( $_REQUEST['listing_status'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="listing_status" value="<?php echo isset($_REQUEST['listing_status']) ? esc_attr($_REQUEST['listing_status']) : ''; ?>" />
```

### ⚫ XSS — `views/log_details.php:65` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/log_details.php
+++ b/views/log_details.php
@@ -65 +65 @@
+			// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 			<form method="post" action="<?php echo esc_url( $_SERVER['REQUEST_URI'] ); ?>" target="_blank" >
```

### ⚫ XSS — `views/log_details.php:91` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/log_details.php
+++ b/views/log_details.php
@@ -91 +91 @@
+			// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 			<a href="<?php echo esc_url( $_SERVER['REQUEST_URI'] . '&new_tab=yes' ); ?>" target="_blank" class="button-secondary">Open in new tab</a>
```

### ⚫ XSS — `views/log_page.php:43` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/log_page.php
+++ b/views/log_page.php
@@ -43 +43 @@
+        // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="page" value="<?php echo esc_attr( $_REQUEST['page'] ) ?>" />
```

### ⚫ XSS — `views/log_page.php:44` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/log_page.php
+++ b/views/log_page.php
@@ -44 +44 @@
+        // FIX: esc_html( $_REQUEST['paged'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="paged" value="<?php echo isset( $_REQUEST['paged'] ) ? esc_attr($_REQUEST['paged']) : '-1' ?>" />
```

### ⚫ XSS — `views/log_page.php:45` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/log_page.php
+++ b/views/log_page.php
@@ -45 +45 @@
+        // FIX: esc_html( $_REQUEST['log_status'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="log_status" value="<?php echo isset( $_REQUEST['log_status'] ) ? esc_attr($_REQUEST['log_status']) : '' ?>" />
```

### ⚫ XSS — `views/log_page.php:52` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/log_page.php
+++ b/views/log_page.php
@@ -52 +52 @@
+        // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="page" value="<?php echo esc_attr( $_REQUEST['page'] ) ?>" />
```

### ⚫ XSS — `views/match_product.php:81` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/match_product.php
+++ b/views/match_product.php
@@ -81 +81 @@
+            // FIX: esc_html( $_REQUEST['action'] )   /* or esc_attr / wp_kses_post depending on context */
             <input type="hidden" name="action"   value="<?php echo esc_attr( $_REQUEST['action'] ) ?>" />
```

### ⚫ XSS — `views/match_product.php:83` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/match_product.php
+++ b/views/match_product.php
@@ -83 +83 @@
+            // FIX: esc_html( $_REQUEST['id'] )   /* or esc_attr / wp_kses_post depending on context */
             <input type="hidden" name="id"       value="<?php echo esc_attr( $_REQUEST['id'] ) ?>" />
```

### ⚫ XSS — `views/orders_page.php:68` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/orders_page.php
+++ b/views/orders_page.php
@@ -68 +68 @@
+        // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="page" value="<?php echo esc_attr( $_REQUEST['page'] ) ?>" />
```

### ⚫ XSS — `views/orders_page.php:69` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/orders_page.php
+++ b/views/orders_page.php
@@ -69 +69 @@
+        // FIX: esc_html( $_REQUEST['order_status'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="order_status" value="<?php echo isset($_REQUEST['order_status']) ? esc_attr($_REQUEST['order_status']) : ''; ?>" />
```

### ⚫ XSS — `views/orders_page.php:70` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/orders_page.php
+++ b/views/orders_page.php
@@ -70 +70 @@
+        // FIX: esc_html( $_REQUEST['has_wc_order'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="has_wc_order" value="<?php echo isset($_REQUEST['has_wc_order']) ? esc_attr($_REQUEST['has_wc_order']) : ''; ?>" />
```

### ⚫ XSS — `views/profiles_page.php:36` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/profiles_page.php
+++ b/views/profiles_page.php
@@ -36 +36 @@
+        // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="page" value="<?php echo esc_attr( $_REQUEST['page'] ) ?>" />
```

### ⚫ XSS — `views/profiles_page.php:46` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/profiles_page.php
+++ b/views/profiles_page.php
@@ -46 +46 @@
+        // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="page" value="<?php echo esc_attr( $_REQUEST['page'] ) ?>" />
```

### ⚫ XSS — `views/reports_page.php:24` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/reports_page.php
+++ b/views/reports_page.php
@@ -24 +24 @@
+        // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="page" value="<?php echo esc_attr( $_REQUEST['page'] ) ?>" />
```

### ⚫ XSS — `views/reports_page.php:26` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/reports_page.php
+++ b/views/reports_page.php
@@ -26 +26 @@
+        // FIX: esc_html( $_REQUEST['paged'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="paged" value="<?php echo isset( $_REQUEST['paged'] ) ? esc_attr($_REQUEST['paged']) : '-1' ?>" />
```

### ⚫ XSS — `views/reports_page.php:27` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/reports_page.php
+++ b/views/reports_page.php
@@ -27 +27 @@
+        // FIX: esc_html( $_REQUEST['report_status'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="report_status" value="<?php echo isset( $_REQUEST['report_status'] ) ? esc_attr($_REQUEST['report_status']) : '' ?>" />
```

### ⚫ XSS — `views/reports_page.php:28` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/reports_page.php
+++ b/views/reports_page.php
@@ -28 +28 @@
+        // FIX: esc_html( $_REQUEST['account_id'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="account_id" value="<?php echo isset( $_REQUEST['account_id'] ) ? esc_attr($_REQUEST['account_id']) : '' ?>" />
```

### ⚫ XSS — `views/reports_page.php:34` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/reports_page.php
+++ b/views/reports_page.php
@@ -34 +34 @@
+        // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="page" value="<?php echo esc_attr( $_REQUEST['page'] ) ?>" />
```

### ⚫ XSS — `views/settings_accounts.php:145` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/settings_accounts.php
+++ b/views/settings_accounts.php
@@ -145 +145 @@
+				        // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
 				        <input type="hidden" name="page" value="<?php echo esc_attr( $_REQUEST['page'] ) ?>" />
```

### ⚫ XSS — `views/settings_add_account.php:77` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/settings_add_account.php
+++ b/views/settings_add_account.php
@@ -77 +77 @@
+                                    // FIX: esc_html( $_REQUEST['selling_partner_id'] )   /* or esc_attr / wp_kses_post depending on context */
                                     <input type="text" name="wpla_merchant_id" id="wpla_merchant_id" value="<?php echo esc_attr($_REQUEST['selling_partner_id']); ?>" class="text_input" placeholder="Your Seller ID should look like 'A123456BCDEFGH'" />
```

### ⚫ XSS — `views/settings_tpl_product_types.php:99` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/settings_tpl_product_types.php
+++ b/views/settings_tpl_product_types.php
@@ -99 +99 @@
+                                // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
                                 <input type="hidden" name="page" value="<?php echo esc_attr( $_REQUEST['page'] ) ?? '' ?>" />
```

### ⚫ XSS — `views/settings_tpl_product_types.php:100` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/settings_tpl_product_types.php
+++ b/views/settings_tpl_product_types.php
@@ -100 +100 @@
+                                // FIX: esc_html( $_REQUEST['tab'] )   /* or esc_attr / wp_kses_post depending on context */
                                 <input type="hidden" name="tab"  value="<?php echo esc_attr( $_REQUEST['tab'] ?? '' ) ?>" />
```

### ⚫ XSS — `views/tools/price_wizard.php:55` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/tools/price_wizard.php
+++ b/views/tools/price_wizard.php
@@ -55 +55 @@
+        // FIX: esc_html( $_REQUEST['s'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="s"                value="<?php echo isset($_REQUEST['s'])                ? esc_attr($_REQUEST['s'])                : ''; ?>" />
```

### ⚫ XSS — `views/tools/price_wizard.php:56` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/tools/price_wizard.php
+++ b/views/tools/price_wizard.php
@@ -56 +56 @@
+        // FIX: esc_html( $_REQUEST['repricing_status'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="repricing_status" value="<?php echo isset($_REQUEST['repricing_status']) ? esc_attr($_REQUEST['repricing_status']) : ''; ?>" />
```

### ⚫ XSS — `views/tools/price_wizard.php:57` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/tools/price_wizard.php
+++ b/views/tools/price_wizard.php
@@ -57 +57 @@
+        // FIX: esc_html( $_REQUEST['buybox_status'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="buybox_status"    value="<?php echo isset($_REQUEST['buybox_status'])    ? esc_attr($_REQUEST['buybox_status'])    : ''; ?>" />
```

### ⚫ XSS — `views/tools/price_wizard.php:58` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/tools/price_wizard.php
+++ b/views/tools/price_wizard.php
@@ -58 +58 @@
+        // FIX: esc_html( $_REQUEST['stock_status'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="stock_status"     value="<?php echo isset($_REQUEST['stock_status'])     ? esc_attr($_REQUEST['stock_status'])     : ''; ?>" />
```

### ⚫ XSS — `views/tools/price_wizard.php:59` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/tools/price_wizard.php
+++ b/views/tools/price_wizard.php
@@ -59 +59 @@
+        // FIX: esc_html( $_REQUEST['fba_status'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="fba_status"       value="<?php echo isset($_REQUEST['fba_status'])       ? esc_attr($_REQUEST['fba_status'])       : ''; ?>" />
```

### ⚫ XSS — `views/tools/price_wizard.php:60` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/tools/price_wizard.php
+++ b/views/tools/price_wizard.php
@@ -60 +60 @@
+        // FIX: esc_html( $_REQUEST['fba_age'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="fba_age"          value="<?php echo isset($_REQUEST['fba_age'])          ? esc_attr($_REQUEST['fba_age'])          : ''; ?>" />
```

### ⚫ XSS — `views/tools_repricing.php:101` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/tools_repricing.php
+++ b/views/tools_repricing.php
@@ -101 +101 @@
+        // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="page"             value="<?php echo esc_attr( $_REQUEST['page'] ) ?>" />
```

### ⚫ XSS — `views/tools_repricing.php:102` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/tools_repricing.php
+++ b/views/tools_repricing.php
@@ -102 +102 @@
+        // FIX: esc_html( $_REQUEST['repricing_status'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="repricing_status" value="<?php echo isset($_REQUEST['repricing_status']) ? esc_attr($_REQUEST['repricing_status']) : ''; ?>" />
```

### ⚫ XSS — `views/tools_repricing.php:103` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/tools_repricing.php
+++ b/views/tools_repricing.php
@@ -103 +103 @@
+        // FIX: esc_html( $_REQUEST['buybox_status'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="buybox_status"    value="<?php echo isset($_REQUEST['buybox_status'])    ? esc_attr($_REQUEST['buybox_status'])    : ''; ?>" />
```

### ⚫ XSS — `views/tools_repricing.php:104` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/tools_repricing.php
+++ b/views/tools_repricing.php
@@ -104 +104 @@
+        // FIX: esc_html( $_REQUEST['stock_status'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="stock_status" 	 value="<?php echo isset($_REQUEST['stock_status'])     ? esc_attr($_REQUEST['stock_status'])     : ''; ?>" />
```

### ⚫ XSS — `views/tools_repricing.php:105` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/tools_repricing.php
+++ b/views/tools_repricing.php
@@ -105 +105 @@
+        // FIX: esc_html( $_REQUEST['fba_status'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="fba_status" 		 value="<?php echo isset($_REQUEST['fba_status'])       ? esc_attr($_REQUEST['fba_status'])       : ''; ?>" />
```

### ⚫ XSS — `views/tools_repricing.php:106` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/tools_repricing.php
+++ b/views/tools_repricing.php
@@ -106 +106 @@
+        // FIX: esc_html( $_REQUEST['fba_age'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="fba_age" 		 value="<?php echo isset($_REQUEST['fba_age'])          ? esc_attr($_REQUEST['fba_age'])          : ''; ?>" />
```

### ⚫ XSS — `views/tools_repricing.php:125` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/tools_repricing.php
+++ b/views/tools_repricing.php
@@ -125 +125 @@
+	        // FIX: esc_html( $_REQUEST['s'] )   /* or esc_attr / wp_kses_post depending on context */
 	        <input type="hidden" name="s"                value="<?php echo isset($_REQUEST['s'])                ? esc_attr($_REQUEST['s'])                : ''; ?>" />
```

### ⚫ XSS — `views/tools_repricing.php:126` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/tools_repricing.php
+++ b/views/tools_repricing.php
@@ -126 +126 @@
+	        // FIX: esc_html( $_REQUEST['repricing_status'] )   /* or esc_attr / wp_kses_post depending on context */
 	        <input type="hidden" name="repricing_status" value="<?php echo isset($_REQUEST['repricing_status']) ? esc_attr($_REQUEST['repricing_status']) : ''; ?>" />
```

### ⚫ XSS — `views/tools_repricing.php:127` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/tools_repricing.php
+++ b/views/tools_repricing.php
@@ -127 +127 @@
+    	    // FIX: esc_html( $_REQUEST['buybox_status'] )   /* or esc_attr / wp_kses_post depending on context */
     	    <input type="hidden" name="buybox_status"    value="<?php echo isset($_REQUEST['buybox_status'])    ? esc_attr($_REQUEST['buybox_status'])    : ''; ?>" />
```

### ⚫ XSS — `views/tools_repricing.php:128` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/tools_repricing.php
+++ b/views/tools_repricing.php
@@ -128 +128 @@
+	        // FIX: esc_html( $_REQUEST['stock_status'] )   /* or esc_attr / wp_kses_post depending on context */
 	        <input type="hidden" name="stock_status" 	 value="<?php echo isset($_REQUEST['stock_status'])     ? esc_attr($_REQUEST['stock_status'])     : ''; ?>" />
```

### ⚫ XSS — `views/tools_repricing.php:129` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/tools_repricing.php
+++ b/views/tools_repricing.php
@@ -129 +129 @@
+	        // FIX: esc_html( $_REQUEST['fba_status'] )   /* or esc_attr / wp_kses_post depending on context */
 	        <input type="hidden" name="fba_status" 		 value="<?php echo isset($_REQUEST['fba_status'])       ? esc_attr($_REQUEST['fba_status'])       : ''; ?>" />
```

### ⚫ XSS — `views/tools_repricing.php:130` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/tools_repricing.php
+++ b/views/tools_repricing.php
@@ -130 +130 @@
+	        // FIX: esc_html( $_REQUEST['fba_age'] )   /* or esc_attr / wp_kses_post depending on context */
 	        <input type="hidden" name="fba_age" 		 value="<?php echo isset($_REQUEST['fba_age'])          ? esc_attr($_REQUEST['fba_age'])          : ''; ?>" />
```

### ⚫ XSS — `views/tools_repricing.php:147` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/tools_repricing.php
+++ b/views/tools_repricing.php
@@ -147 +147 @@
+	        // FIX: esc_html( $_REQUEST['s'] )   /* or esc_attr / wp_kses_post depending on context */
 	        <input type="hidden" name="s"                value="<?php echo isset($_REQUEST['s'])                ? esc_attr($_REQUEST['s'])                : ''; ?>" />
```

### ⚫ XSS — `views/tools_repricing.php:148` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/tools_repricing.php
+++ b/views/tools_repricing.php
@@ -148 +148 @@
+	        // FIX: esc_html( $_REQUEST['repricing_status'] )   /* or esc_attr / wp_kses_post depending on context */
 	        <input type="hidden" name="repricing_status" value="<?php echo isset($_REQUEST['repricing_status']) ? esc_attr($_REQUEST['repricing_status']) : ''; ?>" />
```

### ⚫ XSS — `views/tools_repricing.php:149` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/tools_repricing.php
+++ b/views/tools_repricing.php
@@ -149 +149 @@
+	        // FIX: esc_html( $_REQUEST['buybox_status'] )   /* or esc_attr / wp_kses_post depending on context */
 	        <input type="hidden" name="buybox_status"    value="<?php echo isset($_REQUEST['buybox_status'])    ? esc_attr($_REQUEST['buybox_status'])    : ''; ?>" />
```

### ⚫ XSS — `views/tools_repricing.php:150` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/tools_repricing.php
+++ b/views/tools_repricing.php
@@ -150 +150 @@
+	        // FIX: esc_html( $_REQUEST['stock_status'] )   /* or esc_attr / wp_kses_post depending on context */
 	        <input type="hidden" name="stock_status" 	 value="<?php echo isset($_REQUEST['stock_status'])     ? esc_attr($_REQUEST['stock_status'])     : ''; ?>" />
```

### ⚫ XSS — `views/tools_repricing.php:151` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/tools_repricing.php
+++ b/views/tools_repricing.php
@@ -151 +151 @@
+	        // FIX: esc_html( $_REQUEST['fba_status'] )   /* or esc_attr / wp_kses_post depending on context */
 	        <input type="hidden" name="fba_status" 		 value="<?php echo isset($_REQUEST['fba_status'])       ? esc_attr($_REQUEST['fba_status'])       : ''; ?>" />
```

### ⚫ XSS — `views/tools_repricing.php:152` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/tools_repricing.php
+++ b/views/tools_repricing.php
@@ -152 +152 @@
+	        // FIX: esc_html( $_REQUEST['fba_age'] )   /* or esc_attr / wp_kses_post depending on context */
 	        <input type="hidden" name="fba_age" 		 value="<?php echo isset($_REQUEST['fba_age'])          ? esc_attr($_REQUEST['fba_age'])          : ''; ?>" />
```

### ⚫ XSS — `views/tools_repricing.php:251` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/tools_repricing.php
+++ b/views/tools_repricing.php
@@ -251 +251 @@
+						// FIX: esc_html( $_REQUEST['s'] )   /* or esc_attr / wp_kses_post depending on context */
 						ajaxurl_extra_params += '&s='                + "<?php echo isset($_REQUEST['s'])                ? urlencode( wpla_clean($_REQUEST['s']) )   : ''; ?>";
```

### ⚫ XSS — `views/tools_skugen.php:51` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/tools_skugen.php
+++ b/views/tools_skugen.php
@@ -51 +51 @@
+        // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="page" value="<?php echo esc_attr( $_REQUEST['page'] ) ?>" />
```

### ⚫ XSS — `views/tools_skugen.php:52` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/tools_skugen.php
+++ b/views/tools_skugen.php
@@ -52 +52 @@
+        // FIX: esc_html( $_REQUEST['sku_status'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="sku_status" value="<?php echo isset($_REQUEST['sku_status']) ? esc_attr($_REQUEST['sku_status']) : ''; ?>" />
```

### ⚫ XSS — `views/tools_skugen.php:62` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/tools_skugen.php
+++ b/views/tools_skugen.php
@@ -62 +62 @@
+        // FIX: esc_html( $_REQUEST['sku_status'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="sku_status" value="<?php echo isset($_REQUEST['sku_status']) ? esc_attr($_REQUEST['sku_status']) : ''; ?>" />
```

### ⚫ XSS — `views/tools_stocklog.php:35` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/tools_stocklog.php
+++ b/views/tools_stocklog.php
@@ -35 +35 @@
+        // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="page" value="<?php echo esc_attr( $_REQUEST['page'] ) ?>" />
```

### ⚫ XSS — `views/tools_stocklog.php:36` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/tools_stocklog.php
+++ b/views/tools_stocklog.php
@@ -36 +36 @@
+        // FIX: esc_html( $_REQUEST['tab'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="tab"  value="<?php echo esc_attr( $_REQUEST['tab'] ) ?>" />
```

---

```
======================================
Round Summary

Target:          wp-lister-for-amazon
Version:         2.9.1
Finding:         deserialize via maybe_unserialize
Status:          likely_true_positive
Candidates:      174  FalsePositives(x-verified): 76
Root Cause:      'profile_details'           => maybe_unserialize( $profile->details ),
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
