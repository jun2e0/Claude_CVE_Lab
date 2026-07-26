# Vulnerability Scan Report — `easy-paypal-events-tickets` v1.4.2

- Generated: 2026-07-26 13:36:35Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a22c093ba4886173ae535283330ccc43d7b5253e3676600a7ae48bad413b6b82`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 32 |

## Findings (candidates / confirmed)

### 🔵 XSS — `includes/private_orders.php:504` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/private_orders.php
+++ b/includes/private_orders.php
@@ -504 +504 @@
+					// FIX: esc_html( $_GET['status'] )   /* or esc_attr / wp_kses_post depending on context */
 					<br /><?php if(isset($_GET['status']) && $_GET['status'] == "1") { echo "<b>Email Sent</b>"; } if(isset($_GET['status']) && $_GET['status'] == "2") { echo "<b>Enter email address</b>"; } ?>
```

## Cross-verified false positives

### ⚫ LFI — `includes/public_ipn.php:24` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/public_ipn.php
+++ b/includes/public_ipn.php
@@ -24 +24 @@
+	// FIX: use an allowlist; validate_file($raw_post_data) and restrict to a known base dir
 	$raw_post_data = file_get_contents('php://input');
```

### ⚫ XSS — `includes/private_buttons.php:245` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/private_buttons.php
+++ b/includes/private_buttons.php
@@ -245 +245 @@
+					// FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="hidden" name="page" value="<?php echo esc_attr($_REQUEST['page']); ?>" />
```

### ⚫ XSS — `includes/private_buttons_new.php:212` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/private_buttons_new.php
+++ b/includes/private_buttons_new.php
@@ -212 +212 @@
+						// FIX: esc_html( $_POST['wpeevent_button_name'] )   /* or esc_attr / wp_kses_post depending on context */
 						Event Name: </td><td><input type="text" name="wpeevent_button_name" value="<?php if(isset($_POST['wpeevent_button_name'])) { echo esc_attr($_POST['wpeevent_button_name']); } ?>"></td><td> Required - The purpose of the Event. </td></tr><tr><td>
```

### ⚫ XSS — `includes/private_buttons_new.php:366` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/private_buttons_new.php
+++ b/includes/private_buttons_new.php
@@ -366 +366 @@
+								// FIX: esc_html( $_POST['wpeevent_button_name_a'] )   /* or esc_attr / wp_kses_post depending on context */
 								1 - Name: </td><td><input type="text" name="wpeevent_button_name_a" value="<?php if(isset($_POST['wpeevent_button_name_a'])) { echo esc_attr($_POST['wpeevent_button_name_a']); } ?>" style="width:94px;">
```

### ⚫ XSS — `includes/private_buttons_new.php:367` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/private_buttons_new.php
+++ b/includes/private_buttons_new.php
@@ -367 +367 @@
+								// FIX: esc_html( $_POST['wpeevent_button_price_a'] )   /* or esc_attr / wp_kses_post depending on context */
 								Price: <input style="width:57px;" type="text" name="wpeevent_button_price_a" value="<?php if(isset($_POST['wpeevent_button_price_a'])) { echo esc_attr($_POST['wpeevent_button_price_a']); } ?>">
```

### ⚫ XSS — `includes/private_buttons_new.php:368` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/private_buttons_new.php
+++ b/includes/private_buttons_new.php
@@ -368 +368 @@
+								// FIX: esc_html( $_POST['wpeevent_button_id_a'] )   /* or esc_attr / wp_kses_post depending on context */
 								ID: <input style="width:45px;" type="text" name="wpeevent_button_id_a" value="<?php if(isset($_POST['wpeevent_button_id_a'])) { echo esc_attr($_POST['wpeevent_button_id_a']); } ?>">
```

### ⚫ XSS — `includes/private_buttons_new.php:369` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/private_buttons_new.php
+++ b/includes/private_buttons_new.php
@@ -369 +369 @@
+								// FIX: esc_html( $_POST['wpeevent_button_qty_a'] )   /* or esc_attr / wp_kses_post depending on context */
 								Quantity: <input style="width:45px;" type="text" name="wpeevent_button_qty_a" value="<?php if(isset($_POST['wpeevent_button_qty_a'])) { echo esc_attr($_POST['wpeevent_button_qty_a']); } ?>">
```

### ⚫ XSS — `includes/private_buttons_new.php:370` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/private_buttons_new.php
+++ b/includes/private_buttons_new.php
@@ -370 +370 @@
+								// FIX: esc_html( $_POST['wpeevent_button_desc_a'] )   /* or esc_attr / wp_kses_post depending on context */
 								Description: <input style="width:200px;" type="text" name="wpeevent_button_desc_a" value="<?php if(isset($_POST['wpeevent_button_desc_a'])) { echo esc_attr($_POST['wpeevent_button_desc_a']); } ?>">
```

### ⚫ XSS — `includes/private_buttons_new.php:373` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/private_buttons_new.php
+++ b/includes/private_buttons_new.php
@@ -373 +373 @@
+								// FIX: esc_html( $_POST['wpeevent_button_name_b'] )   /* or esc_attr / wp_kses_post depending on context */
 								2  - Name: </td><td><input type="text" name="wpeevent_button_name_b" value="<?php if(isset($_POST['wpeevent_button_name_b'])) { echo esc_attr($_POST['wpeevent_button_name_b']); } ?>" style="width:94px;">
```

### ⚫ XSS — `includes/private_buttons_new.php:374` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/private_buttons_new.php
+++ b/includes/private_buttons_new.php
@@ -374 +374 @@
+								// FIX: esc_html( $_POST['wpeevent_button_price_b'] )   /* or esc_attr / wp_kses_post depending on context */
 								Price: <input style="width:57px;" type="text" name="wpeevent_button_price_b" value="<?php if(isset($_POST['wpeevent_button_price_b'])) { echo esc_attr($_POST['wpeevent_button_price_b']); } ?>">
```

### ⚫ XSS — `includes/private_buttons_new.php:375` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/private_buttons_new.php
+++ b/includes/private_buttons_new.php
@@ -375 +375 @@
+								// FIX: esc_html( $_POST['wpeevent_button_id_b'] )   /* or esc_attr / wp_kses_post depending on context */
 								ID: <input style="width:45px;" type="text" name="wpeevent_button_id_b" value="<?php if(isset($_POST['wpeevent_button_id_b'])) { echo esc_attr($_POST['wpeevent_button_id_b']); } ?>">
```

### ⚫ XSS — `includes/private_buttons_new.php:376` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/private_buttons_new.php
+++ b/includes/private_buttons_new.php
@@ -376 +376 @@
+								// FIX: esc_html( $_POST['wpeevent_button_qty_b'] )   /* or esc_attr / wp_kses_post depending on context */
 								Quantity: <input style="width:45px;" type="text" name="wpeevent_button_qty_b" value="<?php if(isset($_POST['wpeevent_button_qty_b'])) { echo esc_attr($_POST['wpeevent_button_qty_b']); } ?>">
```

### ⚫ XSS — `includes/private_buttons_new.php:377` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/private_buttons_new.php
+++ b/includes/private_buttons_new.php
@@ -377 +377 @@
+								// FIX: esc_html( $_POST['wpeevent_button_desc_b'] )   /* or esc_attr / wp_kses_post depending on context */
 								Description: <input style="width:200px;" type="text" name="wpeevent_button_desc_b" value="<?php if(isset($_POST['wpeevent_button_desc_b'])) { echo esc_attr($_POST['wpeevent_button_desc_b']); } ?>">
```

### ⚫ XSS — `includes/private_buttons_new.php:380` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/private_buttons_new.php
+++ b/includes/private_buttons_new.php
@@ -380 +380 @@
+								// FIX: esc_html( $_POST['wpeevent_button_name_c'] )   /* or esc_attr / wp_kses_post depending on context */
 								3  - Name: </td><td><input type="text" name="wpeevent_button_name_c" value="<?php if(isset($_POST['wpeevent_button_name_c'])) { echo esc_attr($_POST['wpeevent_button_name_c']); } ?>" style="width:94px;">
```

### ⚫ XSS — `includes/private_buttons_new.php:381` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/private_buttons_new.php
+++ b/includes/private_buttons_new.php
@@ -381 +381 @@
+								// FIX: esc_html( $_POST['wpeevent_button_price_c'] )   /* or esc_attr / wp_kses_post depending on context */
 								Price: <input style="width:57px;" type="text" name="wpeevent_button_price_c" value="<?php if(isset($_POST['wpeevent_button_price_c'])) { echo esc_attr($_POST['wpeevent_button_price_c']); } ?>">
```

### ⚫ XSS — `includes/private_buttons_new.php:382` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/private_buttons_new.php
+++ b/includes/private_buttons_new.php
@@ -382 +382 @@
+								// FIX: esc_html( $_POST['wpeevent_button_id_c'] )   /* or esc_attr / wp_kses_post depending on context */
 								ID: <input style="width:45px;" type="text" name="wpeevent_button_id_c" value="<?php if(isset($_POST['wpeevent_button_id_c'])) { echo esc_attr($_POST['wpeevent_button_id_c']); } ?>">
```

### ⚫ XSS — `includes/private_buttons_new.php:383` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/private_buttons_new.php
+++ b/includes/private_buttons_new.php
@@ -383 +383 @@
+								// FIX: esc_html( $_POST['wpeevent_button_qty_c'] )   /* or esc_attr / wp_kses_post depending on context */
 								Quantity: <input style="width:45px;" type="text" name="wpeevent_button_qty_c" value="<?php if(isset($_POST['wpeevent_button_qty_c'])) { echo esc_attr($_POST['wpeevent_button_qty_c']); } ?>">
```

### ⚫ XSS — `includes/private_buttons_new.php:384` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/private_buttons_new.php
+++ b/includes/private_buttons_new.php
@@ -384 +384 @@
+								// FIX: esc_html( $_POST['wpeevent_button_desc_c'] )   /* or esc_attr / wp_kses_post depending on context */
 								Description: <input style="width:200px;" type="text" name="wpeevent_button_desc_c" value="<?php if(isset($_POST['wpeevent_button_desc_c'])) { echo esc_attr($_POST['wpeevent_button_desc_c']); } ?>">
```

### ⚫ XSS — `includes/private_orders.php:374` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/private_orders.php
+++ b/includes/private_orders.php
@@ -374 +374 @@
+					// FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="hidden" name="page" value="<?php echo esc_attr($_REQUEST['page']) ?>" />
```

### ⚫ XSS — `includes/private_orders.php:502` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/private_orders.php
+++ b/includes/private_orders.php
@@ -502 +502 @@
+					// FIX: esc_html( $_SERVER["REQUEST_URI"] )   /* or esc_attr / wp_kses_post depending on context */
 					<form action='<?php echo esc_url($_SERVER["REQUEST_URI"]); ?>' method="POST">
```

### ⚫ XSS — `includes/private_orders.php:523` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/private_orders.php
+++ b/includes/private_orders.php
@@ -523 +523 @@
+							// FIX: esc_html( $post_id )   /* or esc_attr / wp_kses_post depending on context */
 							window.location = "?page=wpeevent_menu&action=view&status=2&order=<?php echo esc_attr($post_id); ?>&_wpnonce=<?php echo esc_attr($_GET['_wpnonce']); ?>"
```

### ⚫ XSS — `includes/private_orders.php:584` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/private_orders.php
+++ b/includes/private_orders.php
@@ -584 +584 @@
+							// FIX: esc_html( $post_id )   /* or esc_attr / wp_kses_post depending on context */
 							window.location = "?page=wpeevent_menu&action=view&status=1&order=<?php echo esc_attr($post_id); ?>&_wpnonce=<?php echo esc_attr($_GET['_wpnonce']); ?>"
```

### ⚫ XSS — `includes/public_redirect.php:21` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/public_redirect.php
+++ b/includes/public_redirect.php
@@ -21 +21 @@
+// FIX: esc_html( $_POST['path'] )   /* or esc_attr / wp_kses_post depending on context */
 <form action='https://www.<?php echo esc_attr($_POST['path']); ?>.com/cgi-bin/webscr' method='post' name="wpeevent">
```

### ⚫ XSS — `includes/public_redirect.php:23` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/public_redirect.php
+++ b/includes/public_redirect.php
@@ -23 +23 @@
+// FIX: esc_html( $_POST['business'] )   /* or esc_attr / wp_kses_post depending on context */
 <input type='hidden' name='business' value='<?php echo esc_attr($_POST['business']); ?>' />
```

### ⚫ XSS — `includes/public_redirect.php:24` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/public_redirect.php
+++ b/includes/public_redirect.php
@@ -24 +24 @@
+// FIX: esc_html( $_POST['item_name'] )   /* or esc_attr / wp_kses_post depending on context */
 <input type='hidden' name='item_name' value='<?php echo esc_attr($_POST['item_name']); ?>' />
```

### ⚫ XSS — `includes/public_redirect.php:25` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/public_redirect.php
+++ b/includes/public_redirect.php
@@ -25 +25 @@
+// FIX: esc_html( $_POST['currency_code'] )   /* or esc_attr / wp_kses_post depending on context */
 <input type='hidden' name='currency_code' value='<?php echo esc_attr($_POST['currency_code']); ?>' />
```

### ⚫ XSS — `includes/public_redirect.php:27` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/public_redirect.php
+++ b/includes/public_redirect.php
@@ -27 +27 @@
+// FIX: esc_html( $_POST['notify_url'] )   /* or esc_attr / wp_kses_post depending on context */
 <input type='hidden' name='notify_url' value='<?php echo esc_attr($_POST['notify_url']); ?>'>
```

### ⚫ XSS — `includes/public_redirect.php:28` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/public_redirect.php
+++ b/includes/public_redirect.php
@@ -28 +28 @@
+// FIX: esc_html( $_POST['lc'] )   /* or esc_attr / wp_kses_post depending on context */
 <input type='hidden' name='lc' value='<?php echo esc_attr($_POST['lc']); ?>'>
```

### ⚫ XSS — `includes/public_redirect.php:29` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/public_redirect.php
+++ b/includes/public_redirect.php
@@ -29 +29 @@
+// FIX: esc_html( $_POST['cancel_return'] )   /* or esc_attr / wp_kses_post depending on context */
 <input type='hidden' name='cancel_return' value='<?php echo esc_attr($_POST['cancel_return']); ?>' />
```

### ⚫ XSS — `includes/public_redirect.php:30` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/public_redirect.php
+++ b/includes/public_redirect.php
@@ -30 +30 @@
+// FIX: esc_html( $_POST['return'] )   /* or esc_attr / wp_kses_post depending on context */
 <input type='hidden' name='return' value='<?php echo esc_attr($_POST['return']); ?>' />
```

### ⚫ XSS — `includes/public_redirect.php:31` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/public_redirect.php
+++ b/includes/public_redirect.php
@@ -31 +31 @@
+// FIX: esc_html( $_POST['no_shipping'] )   /* or esc_attr / wp_kses_post depending on context */
 <input type='hidden' name='no_shipping' value='<?php echo esc_attr($_POST['no_shipping']); ?>'>
```

### ⚫ XSS — `includes/public_redirect.php:32` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/public_redirect.php
+++ b/includes/public_redirect.php
@@ -32 +32 @@
+// FIX: esc_html( $_POST['no_note'] )   /* or esc_attr / wp_kses_post depending on context */
 <input type='hidden' name='no_note' value='<?php echo esc_attr($_POST['no_note']); ?>'>
```

---

```
======================================
Round Summary

Target:          easy-paypal-events-tickets
Version:         1.4.2
Finding:         xss via echo
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 32
Root Cause:      <br /><?php if(isset($_GET['status']) && $_GET['status'] == "1") { echo "<b>Emai
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
