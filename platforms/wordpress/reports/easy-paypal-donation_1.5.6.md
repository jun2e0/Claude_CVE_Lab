# Vulnerability Scan Report — `easy-paypal-donation` v1.5.6

- Generated: 2026-07-24 03:21:00Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1232d7b8c9598172df6e057858f6885b07d9f6ec4a85eeaf1f075c32d7f2fea1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 2 |
| 🟣 authz_review | 10 |
| ⚪ needs_review | 7 |
| ⚫ likely_false_positive | 32 |

## Findings (candidates / confirmed)

### 🔵 OPEN_REDIRECT — `core/Base/PpcpController.php:198` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/core/Base/PpcpController.php
+++ b/core/Base/PpcpController.php
@@ -198 +198 @@
+		// FIX: wp_safe_redirect( wp_validate_redirect( $data['action_url'], home_url() ) )
 		header( "Location: {$data['action_url']}" );
```

### 🔵 HEADER_INJECTION — `core/Base/PpcpController.php:198` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/core/Base/PpcpController.php
+++ b/core/Base/PpcpController.php
@@ -198 +198 @@
+		// FIX: strip CR/LF and sanitize before header( $data['action_url'] )
 		header( "Location: {$data['action_url']}" );
```

### ⚪ XSS — `templates/page/admin_button_new.php:203` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/templates/page/admin_button_new.php
+++ b/templates/page/admin_button_new.php
@@ -203 +203 @@
+					// FIX: esc_html( $_POST['wpedon_button_enable_name'] )   /* or esc_attr / wp_kses_post depending on context */
 					<td><input type="checkbox" name="wpedon_button_enable_name" value="1" <?php if (isset($_POST['wpedon_button_enable_name'])) {echo "CHECKED";} ?>></td>
```

### ⚪ XSS — `templates/page/admin_button_new.php:210` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/templates/page/admin_button_new.php
+++ b/templates/page/admin_button_new.php
@@ -210 +210 @@
+					// FIX: esc_html( $_POST['wpedon_button_enable_price'] )   /* or esc_attr / wp_kses_post depending on context */
 					<td><input type="checkbox" name="wpedon_button_enable_price" value="1" <?php if (isset($_POST['wpedon_button_enable_price'])) { echo "CHECKED"; } ?>></td>
```

### ⚪ XSS — `templates/page/admin_button_new.php:215` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/templates/page/admin_button_new.php
+++ b/templates/page/admin_button_new.php
@@ -215 +215 @@
+					// FIX: esc_html( $_POST['wpedon_button_enable_currency'] )   /* or esc_attr / wp_kses_post depending on context */
 					<td><input type="checkbox" name="wpedon_button_enable_currency" value="1" <?php if (isset($_POST['wpedon_button_enable_currency'])) { echo "CHECKED"; } ?>></td>
```

### ⚪ XSS — `templates/page/admin_button_new.php:222` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/templates/page/admin_button_new.php
+++ b/templates/page/admin_button_new.php
@@ -222 +222 @@
+							// FIX: esc_html( $_POST['wpedon_button_align'] )   /* or esc_attr / wp_kses_post depending on context */
 							<option value="" <?php echo !isset($_POST['wpedon_button_align']) || empty($_POST['wpedon_button_align']) ? 'selected' : ''; ?>><?php _e('Default (Left)', 'easy-paypal-donation'); ?></option>
```

### ⚪ XSS — `templates/page/admin_button_new.php:223` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/templates/page/admin_button_new.php
+++ b/templates/page/admin_button_new.php
@@ -223 +223 @@
+							// FIX: esc_html( $_POST['wpedon_button_align'] )   /* or esc_attr / wp_kses_post depending on context */
 							<option value="left" <?php echo isset($_POST['wpedon_button_align']) && $_POST['wpedon_button_align'] == 'left' ? 'selected' : ''; ?>><?php _e('Left', 'easy-paypal-donation'); ?></option>
```

### ⚪ XSS — `templates/page/admin_button_new.php:224` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/templates/page/admin_button_new.php
+++ b/templates/page/admin_button_new.php
@@ -224 +224 @@
+							// FIX: esc_html( $_POST['wpedon_button_align'] )   /* or esc_attr / wp_kses_post depending on context */
 							<option value="center" <?php echo isset($_POST['wpedon_button_align']) && $_POST['wpedon_button_align'] == 'center' ? 'selected' : ''; ?>><?php _e('Center', 'easy-paypal-donation'); ?></option>
```

### ⚪ XSS — `templates/page/admin_button_new.php:225` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/templates/page/admin_button_new.php
+++ b/templates/page/admin_button_new.php
@@ -225 +225 @@
+							// FIX: esc_html( $_POST['wpedon_button_align'] )   /* or esc_attr / wp_kses_post depending on context */
 							<option value="right" <?php echo isset($_POST['wpedon_button_align']) && $_POST['wpedon_button_align'] == 'right' ? 'selected' : ''; ?>><?php _e('Right', 'easy-paypal-donation'); ?></option>
```

### 🟣 BROKEN_ACCESS_CONTROL — `core/Base/Ipn.php:13` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-admin-post:add_wpedon_button_ipn`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-admin-post handler ipn() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `core/Base/PpcpController.php:21` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpedon-ppcp-order-create`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler order_create_ajax() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wpedon-frontend-request'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `core/Base/PpcpController.php:24` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpedon-ppcp-order-finalize`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler order_finalize_ajax() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wpedon-frontend-request'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `core/Base/PpcpController.php:16` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpedon-ppcp-onboarding-start`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax onboarding_start_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `core/Base/PpcpController.php:17` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpedon-ppcp-disconnect`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ppcp_disconnect_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `core/Base/PpcpController.php:18` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpedon-ppcp-payment-capture`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax payment_capture_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `core/Base/PpcpController.php:20` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpedon-ppcp-order-create`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax order_create_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `core/Base/PpcpController.php:23` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpedon-ppcp-order-finalize`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax order_finalize_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `core/Base/Stripe.php:20` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpedon_stripe_checkout_session`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler checkout_session() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wpedon-frontend-request'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `core/Base/Stripe.php:19` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpedon_stripe_checkout_session`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax checkout_session() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `core/Base/Ipn.php:24` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/core/Base/Ipn.php
+++ b/core/Base/Ipn.php
@@ -24 +24 @@
+		// FIX: use an allowlist; validate_file($raw_post_data) and restrict to a known base dir
 		$raw_post_data = file_get_contents('php://input');
```

### ⚫ SQLI — `core/Base/PpcpController.php:837` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/Base/PpcpController.php
+++ b/core/Base/PpcpController.php
@@ -837 +837 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $order_id )   /* never interpolate raw */
 		$order_id = (int) $wpdb->get_var( $wpdb->prepare( "SELECT post_id FROM {$wpdb->postmeta} WHERE meta_key='wpedon_button_txn_id' AND meta_value=%s", $data['order_id'] ) );
```

### ⚫ XSS — `templates/page/admin_button_new.php:36` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/page/admin_button_new.php
+++ b/templates/page/admin_button_new.php
@@ -36 +36 @@
+						// FIX: esc_html( $_POST['wpedon_button_name'] )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="text" required name="wpedon_button_name" value="<?php if (isset($_POST['wpedon_button_name'])) {echo esc_attr($_POST['wpedon_button_name']);}?>">
```

### ⚫ XSS — `templates/page/admin_button_new.php:60` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/page/admin_button_new.php
+++ b/templates/page/admin_button_new.php
@@ -60 +60 @@
+						// FIX: esc_html( $_POST['wpedon_button_price'] )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="number" required name="wpedon_button_price" value="<?php if (isset($_POST['wpedon_button_price'])) {echo esc_attr($_POST['wpedon_button_price']);}?>">
```

### ⚫ XSS — `templates/page/admin_button_new.php:71` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/page/admin_button_new.php
+++ b/templates/page/admin_button_new.php
@@ -71 +71 @@
+						// FIX: esc_html( $_POST['wpedon_button_id'] )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="text" name="wpedon_button_id" value="<?php if (isset($_POST['wpedon_button_id'])) {echo esc_attr($_POST['wpedon_button_id']);} ?>">
```

### ⚫ XSS — `templates/page/admin_button_new.php:195` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/page/admin_button_new.php
+++ b/templates/page/admin_button_new.php
@@ -195 +195 @@
+						// FIX: esc_html( $_POST['wpedon_button_return'] )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="text" name="wpedon_button_return" value="<?php if (isset($_POST['wpedon_button_return'])) { echo esc_attr($_POST['wpedon_button_return']);} ?>">
```

### ⚫ XSS — `templates/page/admin_button_new.php:235` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/page/admin_button_new.php
+++ b/templates/page/admin_button_new.php
@@ -235 +235 @@
+                               // FIX: esc_html( $_POST['wpedon_button_donation_text'] )   /* or esc_attr / wp_kses_post depending on context */
                                value="<?php if (isset($_POST['wpedon_button_donation_text'])) { echo esc_attr($_POST['wpedon_button_donation_text']);} ?>">
```

### ⚫ XSS — `templates/page/admin_button_new.php:265` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/page/admin_button_new.php
+++ b/templates/page/admin_button_new.php
@@ -265 +265 @@
+						           // FIX: esc_html( $_POST['wpedon_button_scpriceprice'] )   /* or esc_attr / wp_kses_post depending on context */
 						           value="<?php if (isset($_POST['wpedon_button_scpriceprice'])) { echo esc_attr($_POST['wpedon_button_scpriceprice']); } ?>">
```

### ⚫ XSS — `templates/page/admin_button_new.php:274` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/page/admin_button_new.php
+++ b/templates/page/admin_button_new.php
@@ -274 +274 @@
+										       // FIX: esc_html( $_POST['wpedon_button_scpriceaname'] )   /* or esc_attr / wp_kses_post depending on context */
 										       echo esc_attr($_POST['wpedon_button_scpriceaname']);
```

### ⚫ XSS — `templates/page/admin_button_new.php:281` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/page/admin_button_new.php
+++ b/templates/page/admin_button_new.php
@@ -281 +281 @@
+														// FIX: esc_html( $_POST['wpedon_button_scpricea'] )   /* or esc_attr / wp_kses_post depending on context */
 														echo esc_attr($_POST['wpedon_button_scpricea']);
```

### ⚫ XSS — `templates/page/admin_button_new.php:294` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/page/admin_button_new.php
+++ b/templates/page/admin_button_new.php
@@ -294 +294 @@
+										       // FIX: esc_html( $_POST['wpedon_button_scpricebname'] )   /* or esc_attr / wp_kses_post depending on context */
 										       echo esc_attr($_POST['wpedon_button_scpricebname']);
```

### ⚫ XSS — `templates/page/admin_button_new.php:300` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/page/admin_button_new.php
+++ b/templates/page/admin_button_new.php
@@ -300 +300 @@
+										// FIX: esc_html( $_POST['wpedon_button_scpriceb'] )   /* or esc_attr / wp_kses_post depending on context */
 										echo esc_attr($_POST['wpedon_button_scpriceb']);
```

### ⚫ XSS — `templates/page/admin_button_new.php:312` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/page/admin_button_new.php
+++ b/templates/page/admin_button_new.php
@@ -312 +312 @@
+										       // FIX: esc_html( $_POST['wpedon_button_scpricecname'] )   /* or esc_attr / wp_kses_post depending on context */
 										       echo esc_attr($_POST['wpedon_button_scpricecname']);
```

### ⚫ XSS — `templates/page/admin_button_new.php:318` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/page/admin_button_new.php
+++ b/templates/page/admin_button_new.php
@@ -318 +318 @@
+										// FIX: esc_html( $_POST['wpedon_button_scpricec'] )   /* or esc_attr / wp_kses_post depending on context */
 										echo esc_attr($_POST['wpedon_button_scpricec']);
```

### ⚫ XSS — `templates/page/admin_button_new.php:328` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/page/admin_button_new.php
+++ b/templates/page/admin_button_new.php
@@ -328 +328 @@
+									           // FIX: esc_html( $_POST['wpedon_button_scpricedname'] )   /* or esc_attr / wp_kses_post depending on context */
 									           echo esc_attr($_POST['wpedon_button_scpricedname']);
```

### ⚫ XSS — `templates/page/admin_button_new.php:334` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/page/admin_button_new.php
+++ b/templates/page/admin_button_new.php
@@ -334 +334 @@
+										// FIX: esc_html( $_POST['wpedon_button_scpriced'] )   /* or esc_attr / wp_kses_post depending on context */
 										echo esc_attr($_POST['wpedon_button_scpriced']);
```

### ⚫ XSS — `templates/page/admin_button_new.php:344` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/page/admin_button_new.php
+++ b/templates/page/admin_button_new.php
@@ -344 +344 @@
+									           // FIX: esc_html( $_POST['wpedon_button_scpriceename'] )   /* or esc_attr / wp_kses_post depending on context */
 									           echo esc_attr($_POST['wpedon_button_scpriceename']);
```

### ⚫ XSS — `templates/page/admin_button_new.php:350` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/page/admin_button_new.php
+++ b/templates/page/admin_button_new.php
@@ -350 +350 @@
+										// FIX: esc_html( $_POST['wpedon_button_scpricee'] )   /* or esc_attr / wp_kses_post depending on context */
 										echo esc_attr($_POST['wpedon_button_scpricee']);
```

### ⚫ XSS — `templates/page/admin_button_new.php:360` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/page/admin_button_new.php
+++ b/templates/page/admin_button_new.php
@@ -360 +360 @@
+										       // FIX: esc_html( $_POST['wpedon_button_scpricefname'] )   /* or esc_attr / wp_kses_post depending on context */
 										       echo esc_attr($_POST['wpedon_button_scpricefname']);
```

### ⚫ XSS — `templates/page/admin_button_new.php:366` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/page/admin_button_new.php
+++ b/templates/page/admin_button_new.php
@@ -366 +366 @@
+										// FIX: esc_html( $_POST['wpedon_button_scpricef'] )   /* or esc_attr / wp_kses_post depending on context */
 										echo esc_attr($_POST['wpedon_button_scpricef']);
```

### ⚫ XSS — `templates/page/admin_button_new.php:376` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/page/admin_button_new.php
+++ b/templates/page/admin_button_new.php
@@ -376 +376 @@
+										       // FIX: esc_html( $_POST['wpedon_button_scpricegname'] )   /* or esc_attr / wp_kses_post depending on context */
 										       echo esc_attr($_POST['wpedon_button_scpricegname']);
```

### ⚫ XSS — `templates/page/admin_button_new.php:382` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/page/admin_button_new.php
+++ b/templates/page/admin_button_new.php
@@ -382 +382 @@
+										// FIX: esc_html( $_POST['wpedon_button_scpriceg'] )   /* or esc_attr / wp_kses_post depending on context */
 										echo esc_attr($_POST['wpedon_button_scpriceg']);
```

### ⚫ XSS — `templates/page/admin_button_new.php:394` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/page/admin_button_new.php
+++ b/templates/page/admin_button_new.php
@@ -394 +394 @@
+									           // FIX: esc_html( $_POST['wpedon_button_scpricehname'] )   /* or esc_attr / wp_kses_post depending on context */
 									           echo esc_attr($_POST['wpedon_button_scpricehname']);
```

### ⚫ XSS — `templates/page/admin_button_new.php:400` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/page/admin_button_new.php
+++ b/templates/page/admin_button_new.php
@@ -400 +400 @@
+										// FIX: esc_html( $_POST['wpedon_button_scpriceh'] )   /* or esc_attr / wp_kses_post depending on context */
 										echo esc_attr($_POST['wpedon_button_scpriceh']);
```

### ⚫ XSS — `templates/page/admin_button_new.php:411` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/page/admin_button_new.php
+++ b/templates/page/admin_button_new.php
@@ -411 +411 @@
+										       // FIX: esc_html( $_POST['wpedon_button_scpriceiname'] )   /* or esc_attr / wp_kses_post depending on context */
 										       echo esc_attr($_POST['wpedon_button_scpriceiname']);
```

### ⚫ XSS — `templates/page/admin_button_new.php:417` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/page/admin_button_new.php
+++ b/templates/page/admin_button_new.php
@@ -417 +417 @@
+										// FIX: esc_html( $_POST['wpedon_button_scpricei'] )   /* or esc_attr / wp_kses_post depending on context */
 										echo esc_attr($_POST['wpedon_button_scpricei']);
```

### ⚫ XSS — `templates/page/admin_button_new.php:428` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/page/admin_button_new.php
+++ b/templates/page/admin_button_new.php
@@ -428 +428 @@
+										       // FIX: esc_html( $_POST['wpedon_button_scpricejname'] )   /* or esc_attr / wp_kses_post depending on context */
 										       echo esc_attr($_POST['wpedon_button_scpricejname']);
```

### ⚫ XSS — `templates/page/admin_button_new.php:434` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/page/admin_button_new.php
+++ b/templates/page/admin_button_new.php
@@ -434 +434 @@
+										// FIX: esc_html( $_POST['wpedon_button_scpricej'] )   /* or esc_attr / wp_kses_post depending on context */
 										echo esc_attr($_POST['wpedon_button_scpricej']);
```

### ⚫ XSS — `templates/page/admin_buttons.php:53` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/page/admin_buttons.php
+++ b/templates/page/admin_buttons.php
@@ -53 +53 @@
+		// FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="hidden" name="page" value="<?php echo esc_attr($_REQUEST['page']); ?>" />
```

### ⚫ XSS — `templates/page/admin_orders.php:53` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/page/admin_orders.php
+++ b/templates/page/admin_orders.php
@@ -53 +53 @@
+		// FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="hidden" name="page" value="<?php echo esc_attr($_REQUEST['page']); ?>" />
```

### ⚫ XSS — `templates/page/admin_settings.php:2` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/page/admin_settings.php
+++ b/templates/page/admin_settings.php
@@ -2 +2 @@
+    // FIX: esc_html( $_SERVER["REQUEST_URI"] )   /* or esc_attr / wp_kses_post depending on context */
     <form method='post' action='<?php echo esc_url($_SERVER["REQUEST_URI"]); ?>'>
```

### ⚫ XSS — `templates/page/admin_view_order.php:2` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/page/admin_view_order.php
+++ b/templates/page/admin_view_order.php
@@ -2 +2 @@
+	// FIX: esc_html( $_SERVER["REQUEST_URI"] )   /* or esc_attr / wp_kses_post depending on context */
 	<form method='post' action='<?php echo esc_url($_SERVER["REQUEST_URI"]); ?>'>
```

---

```
======================================
Round Summary

Target:          easy-paypal-donation
Version:         1.5.6
Finding:         open_redirect via header_location
Status:          inconclusive_authgated
Candidates:      19  FalsePositives(x-verified): 32
Root Cause:      header( "Location: {$data['action_url']}" );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
