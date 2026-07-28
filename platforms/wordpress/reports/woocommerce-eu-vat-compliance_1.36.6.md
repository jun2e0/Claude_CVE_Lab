# Vulnerability Scan Report — `woocommerce-eu-vat-compliance` v1.36.6

- Generated: 2026-07-28 01:00:16Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `accccace68d65aa6ec9751708b0e67a561f67bc7726967b207df2106964cc90e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟡 likely_true_positive_semgrep | 3 |
| 🔵 inconclusive_authgated | 4 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 XSS — `control-centre.php:564` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/control-centre.php
+++ b/control-centre.php
@@ -564 +564 @@
+			// FIX: esc_html( $slug )   /* or esc_attr / wp_kses_post depending on context */
 			if ($slug != $active_tab) echo ' style="display:none;"';
```

### 🟠 XSS — `includes/reports-ui.php:315` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/reports-ui.php
+++ b/includes/reports-ui.php
@@ -315 +315 @@
+					// FIX: esc_html( $checked )   /* or esc_attr / wp_kses_post depending on context */
 					echo "\n".'<input type="checkbox"'.$checked.' class="wceuvat_report_status" name="order_statuses[]" id="order_status_'.$use_label.'" value="'.$use_label.'"><label for="order_status_'.$use_label.'" style="margin-right: 10px;">'.$text.'</label> ';
```

### 🟡 XSS — `includes/reports-ui.php:174` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/reports-ui.php
+++ b/includes/reports-ui.php
@@ -174 +174 @@
+// FIX: esc_html( $reporting_currency )   /* or esc_attr / wp_kses_post depending on context */
 echo "<tr data-reporting-currency=\"".esc_attr($reporting_currency)."\" data-vatable-supplies=\"".esc_attr($compliance->round_amount($vatable_supplies))."\" data-vat-items=\"".esc_attr($compliance->round_amount($vat_items_amount))."\" data-vat-refunds=\"".esc_attr($compliance->round_amount($vat_refund_amount))."\" data-vat-shipping=\"".esc_attr($compliance->round_amount($vat_shipping_amount))."\" data-items=\"".esc_attr($compliance->round_amount($items_amount))."\" class=\"statusrow status-$order_status\">
```

### 🟡 XSS — `includes/reports-ui.php:196` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/reports-ui.php
+++ b/includes/reports-ui.php
@@ -196 +196 @@
+// FIX: esc_html( $reporting_currency_symbol )   /* or esc_attr / wp_kses_post depending on context */
 <td class="wceuvat_itemsdata"><strong><?php echo $reporting_currency_symbol.' '.sprintf('%.2f', $total_items[$reporting_currency]); ?></strong></td>
```

### 🟡 XSS — `includes/reports-ui.php:200` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/reports-ui.php
+++ b/includes/reports-ui.php
@@ -200 +200 @@
+// FIX: esc_html( $reporting_currency_symbol )   /* or esc_attr / wp_kses_post depending on context */
 <td><strong><?php echo $reporting_currency_symbol.' '.sprintf('%.2f', $total_vat_shipping[$reporting_currency]); ?></strong></td>
```

### 🔵 XSS — `control-centre.php:159` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches die/exit, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/control-centre.php
+++ b/control-centre.php
@@ -159 +159 @@
+		// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 		if (empty($_POST) || empty($_POST['subaction']) || !isset($_POST['_wpnonce']) || !wp_verify_nonce($_POST['_wpnonce'], 'wc_eu_vat_nonce')) die('Security check');
```

### 🔵 XSS — `number-lookups/hmrc.php:109` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches die/exit, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/number-lookups/hmrc.php
+++ b/number-lookups/hmrc.php
@@ -109 +109 @@
+				// FIX: esc_html( $nonce )   /* or esc_attr / wp_kses_post depending on context */
 				if (!wp_verify_nonce($nonce, 'uk_vat_deauth_nonce')) die('Security check');
```

### 🔵 XSS — `record-order-details.php:43` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches die/exit, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/record-order-details.php
+++ b/record-order-details.php
@@ -43 +43 @@
+		// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 		if (empty($_POST) || !isset($_POST['_wpnonce']) || !wp_verify_nonce($_POST['_wpnonce'], 'wc_vat_meta_box_nonce') || empty($_POST['order_id'])  || !is_numeric($_POST['order_id'])) die('Security check');
```

### 🔵 XSS — `record-order-details.php:55` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches die/exit, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/record-order-details.php
+++ b/record-order-details.php
@@ -55 +55 @@
+		// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 		if (empty($_POST) || !isset($_POST['_wpnonce']) || !wp_verify_nonce($_POST['_wpnonce'], 'wc_vat_get_export_order_info_nonce') || empty($_POST['order_id']) || !is_numeric($_POST['order_id'])) die('Security check');
```

## Cross-verified false positives

### ⚫ XSS — `control-centre.php:556` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/control-centre.php
+++ b/control-centre.php
@@ -556 +556 @@
+				// FIX: esc_html( $slug )   /* or esc_attr / wp_kses_post depending on context */
 				<a class="nav-tab <?php if ($slug == $active_tab) echo 'nav-tab-active'; ?>" href="#wceuvat-navtab-<?php echo esc_attr($slug);?>-content" id="wceuvat-navtab-<?php echo esc_attr($slug);?>"><?php echo esc_html($title);?></a>
```

### ⚫ XSS — `includes/reports-ui.php:284` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/reports-ui.php
+++ b/includes/reports-ui.php
@@ -284 +284 @@
+					// FIX: esc_html( $field )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<input type="hidden" name="'.esc_attr($field).'" value="'.esc_attr(stripslashes($_REQUEST[$field])).'">'."\n";
```

---

```
======================================
Round Summary

Target:          woocommerce-eu-vat-compliance
Version:         1.36.6
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      9  FalsePositives(x-verified): 2
Root Cause:      if ($slug != $active_tab) echo ' style="display:none;"';
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
