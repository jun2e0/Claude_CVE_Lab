# Vulnerability Scan Report — `wpdm-premium-packages` v7.0.5

- Generated: 2026-07-25 15:34:17Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8a9bf40bc16e83a7235a1e63b121cf54338e7f5ddc95f330eb840e7f45ebd856`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 4 |
| 🟡 likely_true_positive_semgrep | 12 |
| 🟣 authz_review | 10 |
| ⚪ needs_review | 27 |
| ⚫ likely_false_positive | 15 |

## Findings (candidates / confirmed)

### 🟠 XSS — `src/Api/Endpoints/OrderEndpoint.php:540` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/src/Api/Endpoints/OrderEndpoint.php
+++ b/src/Api/Endpoints/OrderEndpoint.php
@@ -540 +540 @@
+// FIX: esc_html( $data['note'] )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo strip_tags(wpautop(stripslashes_deep($data['note'])), "<a><strong><b><img><br><p>"); ?>
```

### 🟠 XSS — `src/Api/Endpoints/OrderEndpoint.php:556` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/src/Api/Endpoints/OrderEndpoint.php
+++ b/src/Api/Endpoints/OrderEndpoint.php
@@ -556 +556 @@
+// FIX: esc_html( $time )   /* or esc_attr / wp_kses_post depending on context */
 <span class="wpdmpp-od__note-meta-item"><?php echo \WPDMPP\UI\Icons::get('clock', 12); ?> <?php echo wp_date(get_option('date_format') . " h:i", $time); ?></span>
```

### 🟠 XSS — `src/Api/Endpoints/OrderEndpoint.php:770` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/src/Api/Endpoints/OrderEndpoint.php
+++ b/src/Api/Endpoints/OrderEndpoint.php
@@ -770 +770 @@
+// FIX: esc_html( $noteHtml )   /* or esc_attr / wp_kses_post depending on context */
 echo preg_replace('/((http|ftp|https):\/\/[\w-]+(\.[\w-]+)+([\w.,@?^=%&amp;:\/~+#-]*[\w@?^=%&amp;\/~+#-])?)/', '<a target="_blank" href="\1">\1</a>', $noteHtml);
```

### 🟠 XSS — `src/Api/Endpoints/OrderEndpoint.php:781` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/src/Api/Endpoints/OrderEndpoint.php
+++ b/src/Api/Endpoints/OrderEndpoint.php
@@ -781 +781 @@
+// FIX: esc_html( $time )   /* or esc_attr / wp_kses_post depending on context */
 <small><em><?php echo \WPDMPP\UI\Icons::get('clock', 12); ?> <?php echo wp_date(get_option('date_format') . ' h:i', $time); ?></em></small>
```

### 🟡 LFI — `includes/libs/cart-functions.php:24` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/libs/cart-functions.php
+++ b/includes/libs/cart-functions.php
@@ -24 +24 @@
+// FIX: use an allowlist; validate_file($cartfile) and restrict to a known base dir
 if(file_exists($cartfile)) $saved_cart_data = file_get_contents($cartfile);
```

### 🟡 DESERIALIZE — `includes/libs/cart-functions.php:131` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/libs/cart-functions.php
+++ b/includes/libs/cart-functions.php
@@ -131 +131 @@
+// FIX: json_decode($license_prices) OR unserialize($license_prices, ['allowed_classes' => false])
 $license_prices = maybe_unserialize($license_prices);
```

### 🟡 DESERIALIZE — `includes/libs/cart-functions.php:136` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/libs/cart-functions.php
+++ b/includes/libs/cart-functions.php
@@ -136 +136 @@
+// FIX: json_decode($fileinfo) OR unserialize($fileinfo, ['allowed_classes' => false])
 $fileinfo = maybe_unserialize($fileinfo);
```

### 🟡 DESERIALIZE — `includes/libs/cart-functions.php:186` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/libs/cart-functions.php
+++ b/includes/libs/cart-functions.php
@@ -186 +186 @@
+// FIX: json_decode($cart_data[$pid]) OR unserialize($cart_data[$pid], ['allowed_classes' => false])
 $cart_data[$pid]['files'] = maybe_unserialize($cart_data[$pid]['files']);
```

### 🟡 DESERIALIZE — `includes/libs/cart-functions.php:203` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/libs/cart-functions.php
+++ b/includes/libs/cart-functions.php
@@ -203 +203 @@
+// FIX: json_decode($cart_data[$pid]) OR unserialize($cart_data[$pid], ['allowed_classes' => false])
 $cart_data[$pid]['files'] = maybe_unserialize($cart_data[$pid]['files']);
```

### 🟡 DESERIALIZE — `includes/libs/cart-functions.php:305` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/libs/cart-functions.php
+++ b/includes/libs/cart-functions.php
@@ -305 +305 @@
+// FIX: json_decode($license_prices) OR unserialize($license_prices, ['allowed_classes' => false])
 $license_prices = maybe_unserialize($license_prices);
```

### 🟡 DESERIALIZE — `includes/libs/cart-functions.php:310` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/libs/cart-functions.php
+++ b/includes/libs/cart-functions.php
@@ -310 +310 @@
+// FIX: json_decode($fileinfo) OR unserialize($fileinfo, ['allowed_classes' => false])
 $fileinfo = maybe_unserialize($fileinfo);
```

### 🟡 DESERIALIZE — `includes/libs/cart-functions.php:363` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/libs/cart-functions.php
+++ b/includes/libs/cart-functions.php
@@ -363 +363 @@
+// FIX: json_decode($cart_data[$pid]) OR unserialize($cart_data[$pid], ['allowed_classes' => false])
 $cart_data[$pid]['files'] = maybe_unserialize($cart_data[$pid]['files']);
```

### 🟡 DESERIALIZE — `includes/libs/cart-functions.php:380` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/libs/cart-functions.php
+++ b/includes/libs/cart-functions.php
@@ -380 +380 @@
+// FIX: json_decode($cart_data[$pid]) OR unserialize($cart_data[$pid], ['allowed_classes' => false])
 $cart_data[$pid]['files'] = maybe_unserialize($cart_data[$pid]['files']);
```

### 🟡 XSS — `src/Admin/Order/OrderAdminService.php:591` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Order/OrderAdminService.php
+++ b/src/Admin/Order/OrderAdminService.php
@@ -591 +591 @@
+// FIX: esc_html( $noteHtml )   /* or esc_attr / wp_kses_post depending on context */
 echo preg_replace('/((http|ftp|https):\/\/[\w-]+(\.[\w-]+)+([\w.,@?^=%&amp;:\/~+#-]*[\w@?^=%&amp;\/~+#-])?)/', '<a target="_blank" href="\1">\1</a>', $noteHtml); ?>
```

### 🟡 XSS — `src/Admin/Order/OrderAdminService.php:600` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Order/OrderAdminService.php
+++ b/src/Admin/Order/OrderAdminService.php
@@ -600 +600 @@
+// FIX: esc_html( $time )   /* or esc_attr / wp_kses_post depending on context */
 <div class="panel-footer card-footer text-right"><small><em><?php echo \WPDMPP\UI\Icons::get('clock', 12); ?> <?php echo date(get_option('date_format') . " h:i", $time); ?></em></small>
```

### 🟡 DESERIALIZE — `templates/invoices/default/invoice.php:44` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/templates/invoices/default/invoice.php
+++ b/templates/invoices/default/invoice.php
@@ -44 +44 @@
+// FIX: json_decode($user_billing) OR unserialize($user_billing, ['allowed_classes' => false])
 $user_billing = maybe_unserialize(get_user_meta($order->getUserId(), 'user_billing_shipping', true));
```

### ⚪ XSS — `src/Admin/Order/views/list-order-renews.php:374` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Order/views/list-order-renews.php
+++ b/src/Admin/Order/views/list-order-renews.php
@@ -374 +374 @@
+							// FIX: esc_html( $_REQUEST['ost'] )   /* or esc_attr / wp_kses_post depending on context */
 							<option value="Pending" <?php if(isset($_REQUEST['ost'])) echo $_REQUEST['ost']=='Pending'?'selected=selected':''; ?>>Pending</option>
```

### ⚪ XSS — `src/Admin/Order/views/list-order-renews.php:375` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Order/views/list-order-renews.php
+++ b/src/Admin/Order/views/list-order-renews.php
@@ -375 +375 @@
+							// FIX: esc_html( $_REQUEST['ost'] )   /* or esc_attr / wp_kses_post depending on context */
 							<option value="Processing" <?php if(isset($_REQUEST['ost'])) echo $_REQUEST['ost']=='Processing'?'selected=selected':''; ?>>Processing</option>
```

### ⚪ XSS — `src/Admin/Order/views/list-order-renews.php:376` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Order/views/list-order-renews.php
+++ b/src/Admin/Order/views/list-order-renews.php
@@ -376 +376 @@
+							// FIX: esc_html( $_REQUEST['ost'] )   /* or esc_attr / wp_kses_post depending on context */
 							<option value="Completed" <?php if(isset($_REQUEST['ost'])) echo $_REQUEST['ost']=='Completed'?'selected=selected':''; ?>>Completed</option>
```

### ⚪ XSS — `src/Admin/Order/views/list-order-renews.php:377` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Order/views/list-order-renews.php
+++ b/src/Admin/Order/views/list-order-renews.php
@@ -377 +377 @@
+							// FIX: esc_html( $_REQUEST['ost'] )   /* or esc_attr / wp_kses_post depending on context */
 							<option value="Cancelled" <?php if(isset($_REQUEST['ost'])) echo $_REQUEST['ost']=='Cancelled'?'selected=selected':''; ?>>Cancelled</option>
```

### ⚪ XSS — `src/Admin/Order/views/list-order-renews.php:378` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Order/views/list-order-renews.php
+++ b/src/Admin/Order/views/list-order-renews.php
@@ -378 +378 @@
+							// FIX: esc_html( $_REQUEST['ost'] )   /* or esc_attr / wp_kses_post depending on context */
 							<option value="Expiring" <?php if(isset($_REQUEST['ost'])) echo $_REQUEST['ost']=='Expiring'?'selected=selected':''; ?>><?php _e('Expiring ( On Selected Period )','wpdm-premium-packages'); ?></option>
```

### ⚪ XSS — `src/Admin/Order/views/list-order-renews.php:385` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Order/views/list-order-renews.php
+++ b/src/Admin/Order/views/list-order-renews.php
@@ -385 +385 @@
+							// FIX: esc_html( $_REQUEST['pst'] )   /* or esc_attr / wp_kses_post depending on context */
 							<option value="Pending" <?php if(isset($_REQUEST['pst'])) echo $_REQUEST['pst']=='Pending'?'selected=selected':''; ?>>Pending</option>
```

### ⚪ XSS — `src/Admin/Order/views/list-order-renews.php:386` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Order/views/list-order-renews.php
+++ b/src/Admin/Order/views/list-order-renews.php
@@ -386 +386 @@
+							// FIX: esc_html( $_REQUEST['pst'] )   /* or esc_attr / wp_kses_post depending on context */
 							<option value="Processing" <?php if(isset($_REQUEST['pst'])) echo $_REQUEST['pst']=='Processing'?'selected=selected':''; ?>>Processing</option>
```

### ⚪ XSS — `src/Admin/Order/views/list-order-renews.php:387` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Order/views/list-order-renews.php
+++ b/src/Admin/Order/views/list-order-renews.php
@@ -387 +387 @@
+							// FIX: esc_html( $_REQUEST['pst'] )   /* or esc_attr / wp_kses_post depending on context */
 							<option value="Completed" <?php if(isset($_REQUEST['pst'])) echo $_REQUEST['pst']=='Completed'?'selected=selected':''; ?>>Completed</option>
```

### ⚪ XSS — `src/Admin/Order/views/list-order-renews.php:388` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Order/views/list-order-renews.php
+++ b/src/Admin/Order/views/list-order-renews.php
@@ -388 +388 @@
+							// FIX: esc_html( $_REQUEST['pst'] )   /* or esc_attr / wp_kses_post depending on context */
 							<option value="Bonus" <?php if(isset($_REQUEST['pst'])) echo $_REQUEST['pst']=='Bonus'?'selected=selected':''; ?>>Bonus</option>
```

### ⚪ XSS — `src/Admin/Order/views/list-order-renews.php:389` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Order/views/list-order-renews.php
+++ b/src/Admin/Order/views/list-order-renews.php
@@ -389 +389 @@
+							// FIX: esc_html( $_REQUEST['pst'] )   /* or esc_attr / wp_kses_post depending on context */
 							<option value="Gifted" <?php if(isset($_REQUEST['pst'])) echo $_REQUEST['pst']=='Gifted'?'selected=selected':''; ?>>Gifted</option>
```

### ⚪ XSS — `src/Admin/Order/views/list-order-renews.php:390` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Order/views/list-order-renews.php
+++ b/src/Admin/Order/views/list-order-renews.php
@@ -390 +390 @@
+							// FIX: esc_html( $_REQUEST['pst'] )   /* or esc_attr / wp_kses_post depending on context */
 							<option value="Cancelled" <?php if(isset($_REQUEST['pst'])) echo $_REQUEST['pst']=='Cancelled'?'selected=selected':''; ?>>Cancelled</option>
```

### ⚪ XSS — `src/Admin/Order/views/list-order-renews.php:391` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Order/views/list-order-renews.php
+++ b/src/Admin/Order/views/list-order-renews.php
@@ -391 +391 @@
+							// FIX: esc_html( $_REQUEST['pst'] )   /* or esc_attr / wp_kses_post depending on context */
 							<option value="Disputed" <?php if(isset($_REQUEST['pst'])) echo $_REQUEST['pst']=='Disputed'?'selected=selected':''; ?>>Disputed</option>
```

### ⚪ XSS — `src/Admin/Order/views/list-order-renews.php:392` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Order/views/list-order-renews.php
+++ b/src/Admin/Order/views/list-order-renews.php
@@ -392 +392 @@
+							// FIX: esc_html( $_REQUEST['pst'] )   /* or esc_attr / wp_kses_post depending on context */
 							<option value="Refunded" <?php if(isset($_REQUEST['pst'])) echo $_REQUEST['pst']=='Refunded'?'selected=selected':''; ?>>Refunded</option>
```

### ⚪ XSS — `src/Admin/Order/views/list-orders.php:449` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Order/views/list-orders.php
+++ b/src/Admin/Order/views/list-orders.php
@@ -449 +449 @@
+							// FIX: esc_html( $_REQUEST['ost'] )   /* or esc_attr / wp_kses_post depending on context */
 							<option value="Pending" <?php if(isset($_REQUEST['ost'])) echo $_REQUEST['ost']=='Pending'?'selected=selected':''; ?>>Pending</option>
```

### ⚪ XSS — `src/Admin/Order/views/list-orders.php:450` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Order/views/list-orders.php
+++ b/src/Admin/Order/views/list-orders.php
@@ -450 +450 @@
+							// FIX: esc_html( $_REQUEST['ost'] )   /* or esc_attr / wp_kses_post depending on context */
 							<option value="Processing" <?php if(isset($_REQUEST['ost'])) echo $_REQUEST['ost']=='Processing'?'selected=selected':''; ?>>Processing</option>
```

### ⚪ XSS — `src/Admin/Order/views/list-orders.php:451` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Order/views/list-orders.php
+++ b/src/Admin/Order/views/list-orders.php
@@ -451 +451 @@
+							// FIX: esc_html( $_REQUEST['ost'] )   /* or esc_attr / wp_kses_post depending on context */
 							<option value="Completed" <?php if(isset($_REQUEST['ost'])) echo $_REQUEST['ost']=='Completed'?'selected=selected':''; ?>>Completed</option>
```

### ⚪ XSS — `src/Admin/Order/views/list-orders.php:452` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Order/views/list-orders.php
+++ b/src/Admin/Order/views/list-orders.php
@@ -452 +452 @@
+							// FIX: esc_html( $_REQUEST['ost'] )   /* or esc_attr / wp_kses_post depending on context */
 							<option value="Cancelled" <?php if(isset($_REQUEST['ost'])) echo $_REQUEST['ost']=='Cancelled'?'selected=selected':''; ?>>Cancelled</option>
```

### ⚪ XSS — `src/Admin/Order/views/list-orders.php:453` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Order/views/list-orders.php
+++ b/src/Admin/Order/views/list-orders.php
@@ -453 +453 @@
+							// FIX: esc_html( $_REQUEST['ost'] )   /* or esc_attr / wp_kses_post depending on context */
 							<option value="Expiring" <?php if(isset($_REQUEST['ost'])) echo $_REQUEST['ost']=='Expiring'?'selected=selected':''; ?>>Expiring ( On Selected Period )</option>
```

### ⚪ XSS — `src/Admin/Order/views/list-orders.php:460` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Order/views/list-orders.php
+++ b/src/Admin/Order/views/list-orders.php
@@ -460 +460 @@
+							// FIX: esc_html( $_REQUEST['pst'] )   /* or esc_attr / wp_kses_post depending on context */
 							<option value="Pending" <?php if(isset($_REQUEST['pst'])) echo $_REQUEST['pst']=='Pending'?'selected=selected':''; ?>>Pending</option>
```

### ⚪ XSS — `src/Admin/Order/views/list-orders.php:461` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Order/views/list-orders.php
+++ b/src/Admin/Order/views/list-orders.php
@@ -461 +461 @@
+							// FIX: esc_html( $_REQUEST['pst'] )   /* or esc_attr / wp_kses_post depending on context */
 							<option value="Processing" <?php if(isset($_REQUEST['pst'])) echo $_REQUEST['pst']=='Processing'?'selected=selected':''; ?>>Processing</option>
```

### ⚪ XSS — `src/Admin/Order/views/list-orders.php:462` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Order/views/list-orders.php
+++ b/src/Admin/Order/views/list-orders.php
@@ -462 +462 @@
+							// FIX: esc_html( $_REQUEST['pst'] )   /* or esc_attr / wp_kses_post depending on context */
 							<option value="Completed" <?php if(isset($_REQUEST['pst'])) echo $_REQUEST['pst']=='Completed'?'selected=selected':''; ?>>Completed</option>
```

### ⚪ XSS — `src/Admin/Order/views/list-orders.php:463` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Order/views/list-orders.php
+++ b/src/Admin/Order/views/list-orders.php
@@ -463 +463 @@
+							// FIX: esc_html( $_REQUEST['pst'] )   /* or esc_attr / wp_kses_post depending on context */
 							<option value="Bonus" <?php if(isset($_REQUEST['pst'])) echo $_REQUEST['pst']=='Bonus'?'selected=selected':''; ?>>Bonus</option>
```

### ⚪ XSS — `src/Admin/Order/views/list-orders.php:464` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Order/views/list-orders.php
+++ b/src/Admin/Order/views/list-orders.php
@@ -464 +464 @@
+							// FIX: esc_html( $_REQUEST['pst'] )   /* or esc_attr / wp_kses_post depending on context */
 							<option value="Gifted" <?php if(isset($_REQUEST['pst'])) echo $_REQUEST['pst']=='Gifted'?'selected=selected':''; ?>>Gifted</option>
```

### ⚪ XSS — `src/Admin/Order/views/list-orders.php:465` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Order/views/list-orders.php
+++ b/src/Admin/Order/views/list-orders.php
@@ -465 +465 @@
+							// FIX: esc_html( $_REQUEST['pst'] )   /* or esc_attr / wp_kses_post depending on context */
 							<option value="Cancelled" <?php if(isset($_REQUEST['pst'])) echo $_REQUEST['pst']=='Cancelled'?'selected=selected':''; ?>>Cancelled</option>
```

### ⚪ XSS — `src/Admin/Order/views/list-orders.php:466` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Order/views/list-orders.php
+++ b/src/Admin/Order/views/list-orders.php
@@ -466 +466 @@
+							// FIX: esc_html( $_REQUEST['pst'] )   /* or esc_attr / wp_kses_post depending on context */
 							<option value="Disputed" <?php if(isset($_REQUEST['pst'])) echo $_REQUEST['pst']=='Disputed'?'selected=selected':''; ?>>Disputed</option>
```

### ⚪ XSS — `src/Admin/Order/views/list-orders.php:467` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Order/views/list-orders.php
+++ b/src/Admin/Order/views/list-orders.php
@@ -467 +467 @@
+							// FIX: esc_html( $_REQUEST['pst'] )   /* or esc_attr / wp_kses_post depending on context */
 							<option value="Refunded" <?php if(isset($_REQUEST['pst'])) echo $_REQUEST['pst']=='Refunded'?'selected=selected':''; ?>>Refunded</option>
```

### ⚪ XSS — `src/Cart/MiniCart/MiniCartService.php:506` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Cart/MiniCart/MiniCartService.php
+++ b/src/Cart/MiniCart/MiniCartService.php
@@ -506 +506 @@
+                            // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
                             <?php echo $this->renderCartItems($settings); ?>
```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Admin/Customer/CustomerAdminService.php:63` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpdmpp_recalculateCustomerValue`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax recalculateCustomerValue() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Admin/Order/OrderAdminService.php:71` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpdmpp_add_refund`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax addRefund() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Admin/Order/OrderAdminService.php:72` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpdmpp_update_order_status`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax updateOrderStatus() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Admin/Order/OrderAdminService.php:73` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpdmpp_update_payment_method`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax updatePaymentMethod() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Admin/Order/OrderAdminService.php:74` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpdmpp_update_payment_status`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax updatePaymentStatus() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Admin/Order/OrderAdminService.php:79` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpdmpp_change_transection_id`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax changeTransactionId() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Admin/Order/OrderAdminService.php:80` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpdmpp_updateOrderExpiryDate`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax updateOrderExpiryDate() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Admin/Order/OrderAdminService.php:82` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpdmpp_updateOrderRenews`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax updateOrderRenews() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Admin/Order/OrderAdminService.php:83` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpdmpp_edit_order`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax editOrder() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Admin/Payout/PayoutAdminService.php:63` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpdmpp_payout_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax payoutSettings() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `src/Payment/Gateways/PayPalGateway.php:677` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/Payment/Gateways/PayPalGateway.php
+++ b/src/Payment/Gateways/PayPalGateway.php
@@ -677 +677 @@
+        // FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
         $payload = json_decode(file_get_contents('php://input'), true);
```

### ⚫ DESERIALIZE — `includes/libs/hooks.php:212` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/libs/hooks.php
+++ b/includes/libs/hooks.php
@@ -212 +212 @@
+// FIX: json_decode($billing) OR unserialize($billing, ['allowed_classes' => false])
 $billing = maybe_unserialize($order->billing_info);
```

### ⚫ DESERIALIZE — `includes/libs/hooks.php:251` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/libs/hooks.php
+++ b/includes/libs/hooks.php
@@ -251 +251 @@
+// FIX: json_decode($license_data) OR unserialize($license_data, ['allowed_classes' => false])
 $license_data = maybe_unserialize($order->license_info);
```

### ⚫ SQLI — `src/Admin/License/LicenseAdminService.php:122` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Admin/License/LicenseAdminService.php
+++ b/src/Admin/License/LicenseAdminService.php
@@ -122 +122 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
         $wpdb->query($wpdb->prepare("DELETE FROM {$wpdb->prefix}ahm_licenses WHERE id IN ($placeholders)", $ids));
```

### ⚫ XSS — `src/Admin/Order/views/list-order-renews.php:397` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Order/views/list-order-renews.php
+++ b/src/Admin/Order/views/list-order-renews.php
@@ -397 +397 @@
+						// FIX: esc_html( $_REQUEST['sdate'] )   /* or esc_attr / wp_kses_post depending on context */
 						<input class="form-control datep" type="text" placeholder="<?php _e("Start date","wpdm-premium-packages");?>" id="ol-f-sdate" name="sdate" value="<?php if(isset($_REQUEST['sdate'])) echo esc_attr($_REQUEST['sdate']); ?>">
```

### ⚫ XSS — `src/Admin/Order/views/list-order-renews.php:401` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Order/views/list-order-renews.php
+++ b/src/Admin/Order/views/list-order-renews.php
@@ -401 +401 @@
+						// FIX: esc_html( $_REQUEST['edate'] )   /* or esc_attr / wp_kses_post depending on context */
 						<input class="form-control datep" type="text" placeholder="<?php _e("End date","wpdm-premium-packages");?>" id="ol-f-edate" name="edate" value="<?php if(isset($_REQUEST['edate'])) echo esc_attr($_REQUEST['edate']); ?>">
```

### ⚫ XSS — `src/Admin/Order/views/list-order-renews.php:405` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Order/views/list-order-renews.php
+++ b/src/Admin/Order/views/list-order-renews.php
@@ -405 +405 @@
+						// FIX: esc_html( $_REQUEST['oid'] )   /* or esc_attr / wp_kses_post depending on context */
 						<input class="form-control" type="text" placeholder="<?php _e("e.g. WPDMPP65A4B3C2","wpdm-premium-packages");?>" id="ol-f-oid" name="oid" value="<?php if(isset($_REQUEST['oid'])) echo esc_attr($_REQUEST['oid']); ?>">
```

### ⚫ XSS — `src/Admin/Order/views/list-order-renews.php:409` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Order/views/list-order-renews.php
+++ b/src/Admin/Order/views/list-order-renews.php
@@ -409 +409 @@
+						// FIX: esc_html( $_REQUEST['customer'] )   /* or esc_attr / wp_kses_post depending on context */
 						<input class="form-control" type="text" placeholder="<?php _e("ID, email or username","wpdm-premium-packages");?>" id="ol-f-customer" name="customer" value="<?php if(isset($_REQUEST['customer'])) echo esc_attr($_REQUEST['customer']); ?>">
```

### ⚫ XSS — `src/Admin/Order/views/list-orders.php:472` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Order/views/list-orders.php
+++ b/src/Admin/Order/views/list-orders.php
@@ -472 +472 @@
+						// FIX: esc_html( $_REQUEST['sdate'] )   /* or esc_attr / wp_kses_post depending on context */
 						<input class="form-control datep" type="text" placeholder="<?php _e("Start date","wpdm-premium-packages");?>" id="ol-f-sdate" name="sdate" value="<?php if(isset($_REQUEST['sdate'])) echo esc_attr($_REQUEST['sdate']); ?>">
```

### ⚫ XSS — `src/Admin/Order/views/list-orders.php:476` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Order/views/list-orders.php
+++ b/src/Admin/Order/views/list-orders.php
@@ -476 +476 @@
+						// FIX: esc_html( $_REQUEST['edate'] )   /* or esc_attr / wp_kses_post depending on context */
 						<input class="form-control datep" type="text" placeholder="<?php _e("End date","wpdm-premium-packages");?>" id="ol-f-edate" name="edate" value="<?php if(isset($_REQUEST['edate'])) echo esc_attr($_REQUEST['edate']); ?>">
```

### ⚫ XSS — `src/Admin/Order/views/list-orders.php:480` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Order/views/list-orders.php
+++ b/src/Admin/Order/views/list-orders.php
@@ -480 +480 @@
+						// FIX: esc_html( $_REQUEST['oid'] )   /* or esc_attr / wp_kses_post depending on context */
 						<input class="form-control" type="text" placeholder="<?php _e("e.g. WPDMPP65A4B3C2","wpdm-premium-packages");?>" id="ol-f-oid" name="oid" value="<?php if(isset($_REQUEST['oid'])) echo esc_attr($_REQUEST['oid']); ?>">
```

### ⚫ XSS — `src/Admin/Order/views/list-orders.php:484` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Order/views/list-orders.php
+++ b/src/Admin/Order/views/list-orders.php
@@ -484 +484 @@
+						// FIX: esc_html( $_REQUEST['customer'] )   /* or esc_attr / wp_kses_post depending on context */
 						<input class="form-control" type="text" placeholder="<?php _e("ID, email or username","wpdm-premium-packages");?>" id="ol-f-customer" name="customer" value="<?php if(isset($_REQUEST['customer'])) echo esc_attr($_REQUEST['customer']); ?>">
```

### ⚫ XSS — `src/Api/Endpoints/OrderEndpoint.php:547` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Api/Endpoints/OrderEndpoint.php
+++ b/src/Api/Endpoints/OrderEndpoint.php
@@ -547 +547 @@
+                    // FIX: esc_html( $orderId )   /* or esc_attr / wp_kses_post depending on context */
                     <a href="<?php echo esc_url(home_url("/?oid=" . $orderId . "&_atcdl=" . $aid)); ?>">
```

### ⚫ XSS — `templates/invoices/default/invoice.php:242` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/invoices/default/invoice.php
+++ b/templates/invoices/default/invoice.php
@@ -242 +242 @@
+                            // FIX: esc_html( $_GET['renew'] )   /* or esc_attr / wp_kses_post depending on context */
                             <p><?php _e('Date', WPDMPP_TEXT_DOMAIN); ?>: <?php echo wp_date(get_option('date_format'),(isset($_GET['renew']) ? (int)$_GET['renew'] : $order->getDate())); ?></p>
```

### ⚫ XSS — `templates/invoices/default/invoice.php:245` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/invoices/default/invoice.php
+++ b/templates/invoices/default/invoice.php
@@ -245 +245 @@
+	                                // FIX: esc_html( $_GET['renew'] )   /* or esc_attr / wp_kses_post depending on context */
 	                                <?php echo wp_date(get_option('date_format'),(int)$_GET['renew']); ?>
```

---

```
======================================
Round Summary

Target:          wpdm-premium-packages
Version:         7.0.5
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      53  FalsePositives(x-verified): 15
Root Cause:      <?php echo strip_tags(wpautop(stripslashes_deep($data['note'])), "<a><strong><b>
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
