# Vulnerability Scan Report — `wppizza` v3.20.1

- Generated: 2026-08-07 09:52:38Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a41314e997c9e999b54e895ad501a95f699e365aee17fe92633daf44a03a554c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 5 |
| 🟡 likely_true_positive_semgrep | 9 |
| 🔶 axis_review | 7 |
| 🟢 likely_true_positive_dataflow | 3 |
| 🔵 inconclusive_authgated | 11 |
| ⚪ needs_review | 4 |
| ⚫ likely_false_positive | 32 |

## Findings (candidates / confirmed)

### 🟠 XSS — `classes/subpages/subpage.customers.php:194` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/subpages/subpage.customers.php
+++ b/classes/subpages/subpage.customers.php
@@ -194 +194 @@
+						// FIX: esc_html( $search_term )   /* or esc_attr / wp_kses_post depending on context */
 						echo' - "'.$search_term.'"';
```

### 🟠 XSS — `classes/subpages/subpage.customers.php:215` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/subpages/subpage.customers.php
+++ b/classes/subpages/subpage.customers.php
@@ -215 +215 @@
+										// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 										echo "<input type='text' id='".WPPIZZA_SLUG."_".$this->class_key."_search_value' name='s' size='20' value='".$s."' />";
```

### 🟠 XSS — `classes/subpages/subpage.order_history.php:210` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/subpages/subpage.order_history.php
+++ b/classes/subpages/subpage.order_history.php
@@ -210 +210 @@
+										// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 										echo"<option value='".$key."' class='".WPPIZZA_SLUG."-".$this->class_key."-orderstatus-".strtolower($key)."' ".selected(strtoupper($selected_status),$key,false).">".$label."</option>".PHP_EOL;
```

### 🟠 XSS — `classes/subpages/subpage.order_history.php:212` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/subpages/subpage.order_history.php
+++ b/classes/subpages/subpage.order_history.php
@@ -212 +212 @@
+									// FIX: esc_html( $selected_status )   /* or esc_attr / wp_kses_post depending on context */
 									echo"<option value='FAILED' class='wppizza-orderhistory-orderstatus-failed' ".selected($selected_status,'FAILED',false).">".__('Failed', 'wppizza-admin')."</option>";
```

### 🟠 XSS — `classes/subpages/subpage.order_history.php:226` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/subpages/subpage.order_history.php
+++ b/classes/subpages/subpage.order_history.php
@@ -226 +226 @@
+								// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 								echo WPPIZZA()->admin_helper->orderhistory_custom_options_select($this->class_key, 'select', false, $selected_custom_option , true);
```

### 🟡 SQLI — `classes/class.wppizza.sales_data.php:1065` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/class.wppizza.sales_data.php
+++ b/classes/class.wppizza.sales_data.php
@@ -1065 +1065 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $ordersQuery )   /* never interpolate raw */
 $ordersQuery = $wpdb->get_results($ordersQuery);
```

### 🟡 SQLI — `classes/class.wppizza.sales_data.php:1118` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/class.wppizza.sales_data.php
+++ b/classes/class.wppizza.sales_data.php
@@ -1118 +1118 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $ordersQueryRes )   /* never interpolate raw */
 $ordersQueryRes = $wpdb->get_results($ordersQuery);
```

### 🟡 DESERIALIZE — `classes/class.wppizza.sales_data.php:1203` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/class.wppizza.sales_data.php
+++ b/classes/class.wppizza.sales_data.php
@@ -1203 +1203 @@
+// FIX: json_decode($order) OR unserialize($order, ['allowed_classes' => false])
 if(empty(maybe_unserialize($order->order_ini))){
```

### 🟡 DESERIALIZE — `classes/class.wppizza.sales_data.php:1212` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/class.wppizza.sales_data.php
+++ b/classes/class.wppizza.sales_data.php
@@ -1212 +1212 @@
+// FIX: json_decode($order) OR unserialize($order, ['allowed_classes' => false])
 $order -> initiator = (array) maybe_unserialize($order -> initiator);
```

### 🟡 DESERIALIZE — `classes/class.wppizza.sales_data.php:1249` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/class.wppizza.sales_data.php
+++ b/classes/class.wppizza.sales_data.php
@@ -1249 +1249 @@
+// FIX: json_decode($orderDetails['initiator']) OR unserialize($orderDetails['initiator'], ['allowed_classes' => false])
 $orderDetails['initiator']= maybe_unserialize($order->initiator);
```

### 🟡 XSS — `classes/modules/mod.tools.sysinfo.overview.php:163` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/modules/mod.tools.sysinfo.overview.php
+++ b/classes/modules/mod.tools.sysinfo.overview.php
@@ -163 +163 @@
+// FIX: esc_html( $_SERVER['SERVER_SOFTWARE'] )   /* or esc_attr / wp_kses_post depending on context */
 Web Server Info:          <?php echo $_SERVER['SERVER_SOFTWARE'] . "\n"; ?>
```

### 🟡 SSRF — `classes/shared/wppizza.edd.plugin.updater.latest.php:548` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/shared/wppizza.edd.plugin.updater.latest.php
+++ b/classes/shared/wppizza.edd.plugin.updater.latest.php
@@ -548 +548 @@
+// FIX: wp_http_validate_url( $request ) + host allowlist before the request
 $request    = wp_remote_post( $this->api_url, array( 'timeout' => 15, 'sslverify' => $verify_ssl, 'body' => $api_params ) );
```

### 🟡 DESERIALIZE — `classes/shared/wppizza.edd.plugin.updater.latest.php:555` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/shared/wppizza.edd.plugin.updater.latest.php
+++ b/classes/shared/wppizza.edd.plugin.updater.latest.php
@@ -555 +555 @@
+// FIX: json_decode($version_info) OR unserialize($version_info, ['allowed_classes' => false])
 $version_info->sections = maybe_unserialize( $version_info->sections );
```

### 🟡 XSS — `classes/subpages/subpage.order_history.php:238` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/subpages/subpage.order_history.php
+++ b/classes/subpages/subpage.order_history.php
@@ -238 +238 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 echo'<label id="'.WPPIZZA_SLUG.'_'.$this->class_key.'_search">
```

### 🟢 OPEN_REDIRECT — `classes/class.wppizza.actions.php:107` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/classes/class.wppizza.actions.php
+++ b/classes/class.wppizza.actions.php
@@ -107 +107 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $redirect_url, home_url() ) )
 header("Location: ".htmlspecialchars($redirect_url)."");
```

### 🟢 HEADER_INJECTION — `classes/class.wppizza.actions.php:107` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/classes/class.wppizza.actions.php
+++ b/classes/class.wppizza.actions.php
@@ -107 +107 @@
+// FIX: strip CR/LF and sanitize before header( $redirect_url )
 header("Location: ".htmlspecialchars($redirect_url)."");
```

### 🟢 XSS — `classes/subpages/subpage.templates.php:826` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches print

**Suggested fix (diff):**

```diff
--- a/classes/subpages/subpage.templates.php
+++ b/classes/subpages/subpage.templates.php
@@ -826 +826 @@
+// FIX: esc_html( $tabs['tab'] )   /* or esc_attr / wp_kses_post depending on context */
 $tabs['tab']['print']=array('lbl'=>__('Print Order','wppizza-admin'), 'slug'=>'print', 'sections'=>array($this->tab_print), 'save_options' => true);
```

### 🔵 XSS — `classes/modules/mod.additives.additives.php:87` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 engines agree input reaches print, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/modules/mod.additives.additives.php
+++ b/classes/modules/mod.additives.additives.php
@@ -87 +87 @@
+			// FIX: esc_html( $output )   /* or esc_attr / wp_kses_post depending on context */
 			print"".$output."";
```

### 🔵 XSS — `classes/modules/mod.additives.allergens.php:88` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 engines agree input reaches print, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/modules/mod.additives.allergens.php
+++ b/classes/modules/mod.additives.allergens.php
@@ -88 +88 @@
+			// FIX: esc_html( $output )   /* or esc_attr / wp_kses_post depending on context */
 			print"".$output."";
```

### 🔵 XSS — `classes/modules/mod.additives.foodtype.php:88` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 engines agree input reaches print, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/modules/mod.additives.foodtype.php
+++ b/classes/modules/mod.additives.foodtype.php
@@ -88 +88 @@
+			// FIX: esc_html( $output )   /* or esc_attr / wp_kses_post depending on context */
 			print"".$output."";
```

### 🔵 XSS — `classes/modules/mod.meal_sizes.sizes.php:115` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 engines agree input reaches print, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/modules/mod.meal_sizes.sizes.php
+++ b/classes/modules/mod.meal_sizes.sizes.php
@@ -115 +115 @@
+			// FIX: esc_html( $output )   /* or esc_attr / wp_kses_post depending on context */
 			print"".$output."";
```

### 🔵 XSS — `classes/modules/mod.openingtimes.closed.php:89` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 engines agree input reaches print, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/modules/mod.openingtimes.closed.php
+++ b/classes/modules/mod.openingtimes.closed.php
@@ -89 +89 @@
+			// FIX: esc_html( $markup )   /* or esc_attr / wp_kses_post depending on context */
 			print $markup ;
```

### 🔵 XSS — `classes/modules/mod.openingtimes.custom.php:101` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 engines agree input reaches print, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/modules/mod.openingtimes.custom.php
+++ b/classes/modules/mod.openingtimes.custom.php
@@ -101 +101 @@
+			// FIX: esc_html( $markup )   /* or esc_attr / wp_kses_post depending on context */
 			print $markup ;
```

### 🔵 XSS — `classes/modules/mod.openingtimes.holidays.php:151` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 engines agree input reaches print, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/modules/mod.openingtimes.holidays.php
+++ b/classes/modules/mod.openingtimes.holidays.php
@@ -151 +151 @@
+			// FIX: esc_html( $markup )   /* or esc_attr / wp_kses_post depending on context */
 			print $markup ;
```

### 🔵 DESERIALIZE — `classes/modules/mod.orderhistory.orderhistory.php:324` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classes/modules/mod.orderhistory.orderhistory.php
+++ b/classes/modules/mod.orderhistory.orderhistory.php
@@ -324 +324 @@
+			// FIX: json_decode($order_status) OR unserialize($order_status, ['allowed_classes' => false])
 			if(in_array($order_status, unserialize(WPPIZZA_ADMIN_ORDER_DELIVERED_STATUS))){
```

### 🔵 XSS — `classes/modules/mod.orderhistory.orderhistory.php:654` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classes/modules/mod.orderhistory.orderhistory.php
+++ b/classes/modules/mod.orderhistory.orderhistory.php
@@ -654 +654 @@
+		// FIX: esc_html( $_POST['vars'] )   /* or esc_attr / wp_kses_post depending on context */
 		if($_POST['vars']['field']=='print-order' && $_POST['vars']['id']>=0){
```

### 🔵 XSS — `classes/modules/mod.settings.smtp.php:182` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 engines agree input reaches print, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/modules/mod.settings.smtp.php
+++ b/classes/modules/mod.settings.smtp.php
@@ -182 +182 @@
+			// FIX: esc_html( $smtp_test_results )   /* or esc_attr / wp_kses_post depending on context */
 			print"".$smtp_test_results."";
```

### 🔵 XSS — `classes/shared/wppizza.edd.plugin.updater.1.6.php:346` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 engines agree input reaches echo, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/shared/wppizza.edd.plugin.updater.1.6.php
+++ b/classes/shared/wppizza.edd.plugin.updater.1.6.php
@@ -346 +346 @@
+            // FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
             echo '<div style="background:#fff;padding:10px;">' . $response->sections['changelog'] . '</div>';
```

### ⚪ DESERIALIZE — `classes/class.wppizza.user.php:1289` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/class.wppizza.user.php
+++ b/classes/class.wppizza.user.php
@@ -1289 +1289 @@
+	    				// FIX: json_decode($savedValue) OR unserialize($savedValue, ['allowed_classes' => false])
 	    				$savedValue = maybe_unserialize($metaValue);
```

### ⚪ OPTIONS_WRITE — `classes/shared/wppizza.edd.plugin.updater.latest.php:627` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/shared/wppizza.edd.plugin.updater.latest.php
+++ b/classes/shared/wppizza.edd.plugin.updater.latest.php
@@ -627 +627 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( $cache_key, $data, 'no' );
```

### ⚪ XSS — `includes/global.plugin_dev.helpers.inc.php:1309` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/global.plugin_dev.helpers.inc.php
+++ b/includes/global.plugin_dev.helpers.inc.php
@@ -1309 +1309 @@
+			// FIX: esc_html( $option_name )   /* or esc_attr / wp_kses_post depending on context */
 			echo'<form id="'.$option_name.'_'.$current.'_form" action="options.php" method="post">';
```

### ⚪ XSS — `includes/global.plugin_dev.helpers.inc.php:1311` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/global.plugin_dev.helpers.inc.php
+++ b/includes/global.plugin_dev.helpers.inc.php
@@ -1311 +1311 @@
+				// FIX: esc_html( $option_name )   /* or esc_attr / wp_kses_post depending on context */
 				echo'<input type="hidden" name="'.$option_name.'_tab" value="'.$current.'" />';//add hidden element to be able to identify current tab too on save to be able to check capabilities
```

### 🔶 SQL_INJECTION — `classes/class.wppizza.db.php:272` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $update_order reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `classes/class.wppizza.db.php:289` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $get_cancelled_order reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `classes/class.wppizza.scripts_styles.php:71` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in wppizza_register_enqueue_scripts_and_styles (reach=FRONTEND) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `classes/class.wppizza.wpml.php:265` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in options_validate (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `includes/global.validation.functions.inc.php:549` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `variable function call`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: variable function call (HIGH) reached from SLASHED-REQUEST in wppizza_validate_array - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `includes/global.validation.functions.inc.php:551` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `variable function call`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: variable function call (HIGH) reached from SLASHED-REQUEST in wppizza_validate_array - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `includes/global.validation.functions.inc.php:553` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `variable function call`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: variable function call (HIGH) reached from SLASHED-REQUEST in wppizza_validate_array - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `classes/class.wppizza.gateways.php:92` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/classes/class.wppizza.gateways.php
+++ b/classes/class.wppizza.gateways.php
@@ -92 +92 @@
+			// FIX: use an allowlist; validate_file($body) and restrict to a known base dir
 			$body = @file_get_contents( 'php://input' );
```

### ⚫ DESERIALIZE — `classes/class.wppizza.sales_data.php:1230` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/class.wppizza.sales_data.php
+++ b/classes/class.wppizza.sales_data.php
@@ -1230 +1230 @@
+// FIX: json_decode($orderItems) OR unserialize($orderItems, ['allowed_classes' => false])
 $orderItems = maybe_unserialize($order->order_ini);/**unserialize order details**/
```

### ⚫ XSS — `css/wppizza.grid.css.php:55` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/css/wppizza.grid.css.php
+++ b/css/wppizza.grid.css.php
@@ -55 +55 @@
+// FIX: esc_html( $margin )   /* or esc_attr / wp_kses_post depending on context */
 .wppizza-article-grid{display: block; float:left; margin: 1% 0 1% <?php echo $margin ?>% !important; padding:5px 5px !important; width: <?php echo $colwidth ?>% ; border:1px dotted #CECECE; border-radius: 5px; position:relative; /*flex:1;*/}
```

### ⚫ XSS — `ajax/ajax.wppizza.php:84` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ajax/ajax.wppizza.php
+++ b/ajax/ajax.wppizza.php
@@ -84 +84 @@
+		// FIX: esc_html( $obj )   /* or esc_attr / wp_kses_post depending on context */
 		print"".json_encode($obj)."";
```

### ⚫ XSS — `ajax/ajax.wppizza.php:96` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ajax/ajax.wppizza.php
+++ b/ajax/ajax.wppizza.php
@@ -96 +96 @@
+		// FIX: esc_html( $obj )   /* or esc_attr / wp_kses_post depending on context */
 		print"".json_encode($obj)."";
```

### ⚫ XSS — `ajax/ajax.wppizza.php:108` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ajax/ajax.wppizza.php
+++ b/ajax/ajax.wppizza.php
@@ -108 +108 @@
+		// FIX: esc_html( $obj )   /* or esc_attr / wp_kses_post depending on context */
 		print"".json_encode($obj)."";
```

### ⚫ XSS — `ajax/ajax.wppizza.php:188` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ajax/ajax.wppizza.php
+++ b/ajax/ajax.wppizza.php
@@ -188 +188 @@
+	// FIX: esc_html( $obj )   /* or esc_attr / wp_kses_post depending on context */
 	print"".json_encode($obj)."";
```

### ⚫ XSS — `ajax/ajax.wppizza.php:306` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ajax/ajax.wppizza.php
+++ b/ajax/ajax.wppizza.php
@@ -306 +306 @@
+	// FIX: esc_html( $obj )   /* or esc_attr / wp_kses_post depending on context */
 	print"".json_encode($obj)."";
```

### ⚫ XSS — `ajax/ajax.wppizza.php:382` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ajax/ajax.wppizza.php
+++ b/ajax/ajax.wppizza.php
@@ -382 +382 @@
+	// FIX: esc_html( $obj )   /* or esc_attr / wp_kses_post depending on context */
 	print"".json_encode($obj)."";
```

### ⚫ XSS — `ajax/ajax.wppizza.php:453` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ajax/ajax.wppizza.php
+++ b/ajax/ajax.wppizza.php
@@ -453 +453 @@
+	// FIX: esc_html( $obj )   /* or esc_attr / wp_kses_post depending on context */
 	print"".json_encode($obj)."";
```

### ⚫ XSS — `ajax/ajax.wppizza.php:533` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ajax/ajax.wppizza.php
+++ b/ajax/ajax.wppizza.php
@@ -533 +533 @@
+	// FIX: esc_html( $obj )   /* or esc_attr / wp_kses_post depending on context */
 	print"".json_encode($obj)."";
```

### ⚫ XSS — `ajax/ajax.wppizza.php:631` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ajax/ajax.wppizza.php
+++ b/ajax/ajax.wppizza.php
@@ -631 +631 @@
+	// FIX: esc_html( $obj )   /* or esc_attr / wp_kses_post depending on context */
 	print"".json_encode($obj)."";
```

### ⚫ XSS — `ajax/ajax.wppizza.php:744` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ajax/ajax.wppizza.php
+++ b/ajax/ajax.wppizza.php
@@ -744 +744 @@
+	// FIX: esc_html( $obj )   /* or esc_attr / wp_kses_post depending on context */
 	print"".json_encode($obj)."";
```

### ⚫ XSS — `ajax/ajax.wppizza.php:841` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ajax/ajax.wppizza.php
+++ b/ajax/ajax.wppizza.php
@@ -841 +841 @@
+	// FIX: esc_html( $obj )   /* or esc_attr / wp_kses_post depending on context */
 	print"".json_encode($obj)."";
```

### ⚫ XSS — `ajax/ajax.wppizza.php:921` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ajax/ajax.wppizza.php
+++ b/ajax/ajax.wppizza.php
@@ -921 +921 @@
+	// FIX: esc_html( $obj )   /* or esc_attr / wp_kses_post depending on context */
 	print"".json_encode($obj)."";
```

### ⚫ XSS — `ajax/ajax.wppizza.php:1020` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ajax/ajax.wppizza.php
+++ b/ajax/ajax.wppizza.php
@@ -1020 +1020 @@
+	// FIX: esc_html( $obj )   /* or esc_attr / wp_kses_post depending on context */
 	print"".json_encode($obj)."";
```

### ⚫ XSS — `ajax/ajax.wppizza.php:1059` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ajax/ajax.wppizza.php
+++ b/ajax/ajax.wppizza.php
@@ -1059 +1059 @@
+	// FIX: esc_html( $obj )   /* or esc_attr / wp_kses_post depending on context */
 	print"".json_encode($obj)."";
```

### ⚫ XSS — `ajax/ajax.wppizza.php:1100` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ajax/ajax.wppizza.php
+++ b/ajax/ajax.wppizza.php
@@ -1100 +1100 @@
+	// FIX: esc_html( $obj )   /* or esc_attr / wp_kses_post depending on context */
 	print"".json_encode($obj)."";
```

### ⚫ XSS — `ajax/ajax.wppizza.php:1172` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ajax/ajax.wppizza.php
+++ b/ajax/ajax.wppizza.php
@@ -1172 +1172 @@
+	// FIX: esc_html( $obj )   /* or esc_attr / wp_kses_post depending on context */
 	print"".json_encode($obj)."";
```

### ⚫ XSS — `ajax/ajax.wppizza.php:1222` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ajax/ajax.wppizza.php
+++ b/ajax/ajax.wppizza.php
@@ -1222 +1222 @@
+	// FIX: esc_html( $results )   /* or esc_attr / wp_kses_post depending on context */
 	print"".json_encode($results)."";
```

### ⚫ XSS — `ajax/ajax.wppizza.php:1306` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ajax/ajax.wppizza.php
+++ b/ajax/ajax.wppizza.php
@@ -1306 +1306 @@
+	// FIX: esc_html( $obj )   /* or esc_attr / wp_kses_post depending on context */
 	print"".json_encode($obj)."";
```

### ⚫ XSS — `ajax/ajax.wppizza.php:1425` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ajax/ajax.wppizza.php
+++ b/ajax/ajax.wppizza.php
@@ -1425 +1425 @@
+		// FIX: esc_html( $results )   /* or esc_attr / wp_kses_post depending on context */
 		print"".json_encode($results)."";
```

### ⚫ XSS — `ajax/ajax.wppizza.php:1440` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ajax/ajax.wppizza.php
+++ b/ajax/ajax.wppizza.php
@@ -1440 +1440 @@
+	// FIX: esc_html( $results )   /* or esc_attr / wp_kses_post depending on context */
 	print"".json_encode($results)."";
```

### ⚫ XSS — `ajax/ajax.wppizza.php:1507` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ajax/ajax.wppizza.php
+++ b/ajax/ajax.wppizza.php
@@ -1507 +1507 @@
+		// FIX: esc_html( $results )   /* or esc_attr / wp_kses_post depending on context */
 		print"".json_encode($results)."";
```

### ⚫ XSS — `ajax/ajax.wppizza.php:1621` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ajax/ajax.wppizza.php
+++ b/ajax/ajax.wppizza.php
@@ -1621 +1621 @@
+		// FIX: esc_html( $obj )   /* or esc_attr / wp_kses_post depending on context */
 		print"".json_encode($obj)."";
```

### ⚫ XSS — `ajax/ajax.wppizza.php:1717` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ajax/ajax.wppizza.php
+++ b/ajax/ajax.wppizza.php
@@ -1717 +1717 @@
+	// FIX: esc_html( $obj )   /* or esc_attr / wp_kses_post depending on context */
 	print"".json_encode($obj)."";
```

### ⚫ XSS — `ajax/ajax.wppizza.php:1749` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ajax/ajax.wppizza.php
+++ b/ajax/ajax.wppizza.php
@@ -1749 +1749 @@
+	// FIX: esc_html( $obj )   /* or esc_attr / wp_kses_post depending on context */
 	print"".json_encode($obj)."";
```

### ⚫ XSS — `classes/class.wppizza.user.php:350` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/class.wppizza.user.php
+++ b/classes/class.wppizza.user.php
@@ -350 +350 @@
+	 				// FIX: esc_html( $name_id )   /* or esc_attr / wp_kses_post depending on context */
 	 				echo'<input type="text" name="' . esc_attr($name_id) . '" id="' . esc_attr($name_id) . '" class="' . esc_attr($class) . '" value="'. esc_attr($input_value) . '" size="20" />';
```

### ⚫ XSS — `classes/class.wppizza.user.php:355` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/class.wppizza.user.php
+++ b/classes/class.wppizza.user.php
@@ -355 +355 @@
+					// FIX: esc_html( $name_id )   /* or esc_attr / wp_kses_post depending on context */
 					print'<textarea name="' . esc_attr($name_id) . '" id="' . esc_attr($name_id) . '" class="' . esc_attr($class) . '" rows="5" cols="30">' . esc_textarea($input_value) . '</textarea>';
```

### ⚫ XSS — `classes/modules/mod.tools.sysinfo.overview.php:350` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/mod.tools.sysinfo.overview.php
+++ b/classes/modules/mod.tools.sysinfo.overview.php
@@ -350 +350 @@
+// FIX: esc_html( $wppizza_sess_check_val )   /* or esc_attr / wp_kses_post depending on context */
 Session Write Value: <b> - <?php echo $wppizza_sess_check_val ?> - </b> <?php echo"<a href='".htmlspecialchars($_SERVER['PHP_SELF'])."?post_type=".WPPIZZA_POST_TYPE."&page=tools&tab=sysinfo&session_test'>test</a> | <a href='".htmlspecialchars($_SERVER['PHP_SELF'])."?post_type=wppizza&page=tools&tab=sysinfo&session_reset'>reset</a>"; ?><?php echo "\n"; ?>
```

### ⚫ OPTIONS_WRITE — `classes/shared/wppizza.edd.plugin.updater.latest.php:569` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/shared/wppizza.edd.plugin.updater.latest.php
+++ b/classes/shared/wppizza.edd.plugin.updater.latest.php
@@ -569 +569 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			delete_option( md5( 'edd_plugin_' . sanitize_key( $_REQUEST['plugin'] ) . '_' . $this->beta . '_version_info' ) );
```

### ⚫ XSS — `classes/subpages/subpage.customers.php:207` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/subpages/subpage.customers.php
+++ b/classes/subpages/subpage.customers.php
@@ -207 +207 @@
+								// FIX: esc_html( $_SERVER['PHP_SELF'] )   /* or esc_attr / wp_kses_post depending on context */
 								echo"<form action='".htmlspecialchars($_SERVER['PHP_SELF'])."' method='GET'>";
```

---

```
======================================
Round Summary

Target:          wppizza
Version:         3.20.1
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      39  FalsePositives(x-verified): 32
Root Cause:      echo' - "'.$search_term.'"';
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
