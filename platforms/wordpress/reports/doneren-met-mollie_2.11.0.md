# Vulnerability Scan Report — `doneren-met-mollie` v2.11.0

- Generated: 2026-07-25 05:26:40Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `66451947f096a419b99e13dd735dc8f7e6fd576061efc061dfc49889e78c9245`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 5 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 27 |

## Findings (candidates / confirmed)

### 🟡 XSS — `includes/class-admin.php:411` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-admin.php
+++ b/includes/class-admin.php
@@ -411 +411 @@
+// FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
 <td class="column-b"><?php echo dmm_get_currency_symbol($donation->dm_currency) . ' ' . number_format($donation->dm_amount, dmm_get_currencies($donation->dm_currency), ',', '');?></td>
```

### 🟡 XSS — `includes/class-admin.php:416` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-admin.php
+++ b/includes/class-admin.php
@@ -416 +416 @@
+// FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
 <td class="column-b"><?php echo dmm_get_currency_symbol($donation->dm_settlement_currency) . ' ' . number_format($donation->dm_settlement_amount, dmm_get_currencies($donation->dm_settlement_currency ?: 'EUR'), ',', '');?></td>
```

### 🟡 XSS — `includes/class-admin.php:457` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-admin.php
+++ b/includes/class-admin.php
@@ -457 +457 @@
+// FIX: esc_html( $url_cancel )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo sprintf('<a href="%s" style="color:#a00;" onclick="return confirm(\'' . __('Are you sure?', 'doneren-met-mollie') . '\')">' . esc_html__('Cancel', 'doneren-met-mollie') . '</a>', $url_cancel);?>
```

### 🟡 XSS — `includes/class-admin.php:470` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-admin.php
+++ b/includes/class-admin.php
@@ -470 +470 @@
+// FIX: esc_html( $subscription['sub_currency'] )   /* or esc_attr / wp_kses_post depending on context */
 <td class="column-b"><?php echo dmm_get_currency_symbol($subscription['sub_currency']) . ' ' . number_format($subscription['sub_amount'], dmm_get_currencies($subscription['sub_currency']), ',', '');?></td>
```

### 🟡 SSRF — `includes/class-start.php:341` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-start.php
+++ b/includes/class-start.php
@@ -341 +341 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_request(
```

### ⚪ XSS — `includes/class-start.php:747` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-start.php
+++ b/includes/class-start.php
@@ -747 +747 @@
+                            // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
                             <?php echo $this->dmm_projects(isset($_POST["dmm_project"]) ?
```

### ⚪ XSS — `includes/class-start.php:763` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-start.php
+++ b/includes/class-start.php
@@ -763 +763 @@
+                                      // FIX: esc_html( $_POST["dmm_message"] )   /* or esc_attr / wp_kses_post depending on context */
                                       style="width: 100%"><?php echo(isset($_POST["dmm_message"]) ?
```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `includes/class-donations-table.php:124` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/includes/class-donations-table.php
+++ b/includes/class-donations-table.php
@@ -124 +124 @@
+            // FIX: wp_safe_redirect( wp_validate_redirect( $_REQUEST['page'], home_url() ) )
             wp_redirect('?page=' . sanitize_text_field($_REQUEST['page']) . '&msg=delete-ok');
```

### ⚫ OPEN_REDIRECT — `includes/class-donors-table.php:93` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/includes/class-donors-table.php
+++ b/includes/class-donors-table.php
@@ -93 +93 @@
+            // FIX: wp_safe_redirect( wp_validate_redirect( $_REQUEST['page'], home_url() ) )
             wp_redirect('?page=' . sanitize_text_field($_REQUEST['page']) . '&msg=delete-ok');
```

### ⚫ OPEN_REDIRECT — `includes/class-admin.php:196` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-admin.php
+++ b/includes/class-admin.php
@@ -196 +196 @@
+                // FIX: wp_safe_redirect( wp_validate_redirect( $_REQUEST['page'], home_url() ) )
                 wp_redirect('?page=' . sanitize_text_field($_REQUEST['page']) . '&msg=refund-ok');
```

### ⚫ OPEN_REDIRECT — `includes/class-admin.php:198` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-admin.php
+++ b/includes/class-admin.php
@@ -198 +198 @@
+                // FIX: wp_safe_redirect( wp_validate_redirect( $_REQUEST['page'], home_url() ) )
                 wp_redirect('?page=' . sanitize_text_field($_REQUEST['page']) . '&msg=refund-nok');
```

### ⚫ OPEN_REDIRECT — `includes/class-admin.php:209` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-admin.php
+++ b/includes/class-admin.php
@@ -209 +209 @@
+                // FIX: wp_safe_redirect( wp_validate_redirect( $_REQUEST['page'], home_url() ) )
                 wp_redirect('?page=' . sanitize_text_field($_REQUEST['page']) . '&msg=delete-ok');
```

### ⚫ OPEN_REDIRECT — `includes/class-admin.php:211` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-admin.php
+++ b/includes/class-admin.php
@@ -211 +211 @@
+                // FIX: wp_safe_redirect( wp_validate_redirect( $_REQUEST['page'], home_url() ) )
                 wp_redirect('?page=' . sanitize_text_field($_REQUEST['page']) . '&msg=delete-nok');
```

### ⚫ OPEN_REDIRECT — `includes/class-admin.php:523` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-admin.php
+++ b/includes/class-admin.php
@@ -523 +523 @@
+                // FIX: wp_safe_redirect( wp_validate_redirect( $_REQUEST['page'], home_url() ) )
                 wp_redirect('?page=' . sanitize_text_field($_REQUEST['page']));
```

### ⚫ OPEN_REDIRECT — `includes/class-admin.php:575` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-admin.php
+++ b/includes/class-admin.php
@@ -575 +575 @@
+						// FIX: wp_safe_redirect( wp_validate_redirect( $_REQUEST['page'], home_url() ) )
 						wp_redirect('?page=' . sanitize_text_field($_REQUEST['page']) . '&msg=cancel-ok');
```

### ⚫ OPEN_REDIRECT — `includes/class-admin.php:579` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-admin.php
+++ b/includes/class-admin.php
@@ -579 +579 @@
+                // FIX: wp_safe_redirect( wp_validate_redirect( $_REQUEST['page'], home_url() ) )
                 wp_redirect('?page=' . sanitize_text_field($_REQUEST['page']) . '&msg=cancel-nok&status=unknown');
```

### ⚫ OPEN_REDIRECT — `includes/class-admin.php:588` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-admin.php
+++ b/includes/class-admin.php
@@ -588 +588 @@
+                // FIX: wp_safe_redirect( wp_validate_redirect( $_REQUEST['page'], home_url() ) )
                 wp_redirect('?page=' . sanitize_text_field($_REQUEST['page']) . '&msg=cancel-ok');
```

### ⚫ OPEN_REDIRECT — `includes/class-admin.php:590` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-admin.php
+++ b/includes/class-admin.php
@@ -590 +590 @@
+	            // FIX: wp_safe_redirect( wp_validate_redirect( $_REQUEST['page'], home_url() ) )
 	            wp_redirect('?page=' . sanitize_text_field($_REQUEST['page']) . '&msg=cancel-nok&status=' . $cancelledSub->status);
```

### ⚫ XSS — `includes/class-admin.php:248` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-admin.php
+++ b/includes/class-admin.php
@@ -248 +248 @@
+                    // FIX: esc_html( $_GET['subscription'] )   /* or esc_attr / wp_kses_post depending on context */
                     <a href="<?php echo admin_url('admin-post.php?action=dmm_export' . (isset($_GET['subscription']) ? '&subscription=' . esc_url($_GET['subscription']) : '') . (isset($_GET['search']) ? '&search=' . esc_url($_GET['search']) : ''));?>"><?php esc_html_e('Export', 'doneren-met-mollie') ?></a>
```

### ⚫ XSS — `includes/class-admin.php:251` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-admin.php
+++ b/includes/class-admin.php
@@ -251 +251 @@
+                // FIX: esc_html( $_GET['search'] )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="text" name="search" value="<?php echo esc_attr(isset($_GET['search']) ? $_GET['search'] : '');?>" placeholder="<?php esc_html_e('Search') ?>">
```

### ⚫ XSS — `includes/class-admin.php:261` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-admin.php
+++ b/includes/class-admin.php
@@ -261 +261 @@
+                    // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="hidden" name="page" value="<?php echo esc_attr($_REQUEST['page']) ?>" />
```

### ⚫ SQLI — `includes/class-admin.php:353` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-admin.php
+++ b/includes/class-admin.php
@@ -353 +353 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $donation )   /* never interpolate raw */
         $donation = $this->wpdb->get_row("SELECT * FROM " . DMM_TABLE_DONATIONS . " WHERE id = '" . esc_sql($_REQUEST['id']) . "'");
```

### ⚫ XSS — `includes/class-admin.php:541` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-admin.php
+++ b/includes/class-admin.php
@@ -541 +541 @@
+                    // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="hidden" name="page" value="<?php echo esc_attr($_REQUEST['page']) ?>" />
```

### ⚫ SQLI — `includes/class-admin.php:562` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-admin.php
+++ b/includes/class-admin.php
@@ -562 +562 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $customer )   /* never interpolate raw */
             $customer = $this->wpdb->get_row("SELECT * FROM " . DMM_TABLE_DONORS . " WHERE id = '" . esc_sql(sanitize_title_for_query($_GET['customer'])) . "'");
```

### ⚫ SQLI — `includes/class-start.php:528` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-start.php
+++ b/includes/class-start.php
@@ -528 +528 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $donation )   /* never interpolate raw */
                 $donation = $this->wpdb->get_row("SELECT * FROM " . DMM_TABLE_DONATIONS . " WHERE donation_id = '" . esc_sql($_GET['dmm_id']) . "'");
```

### ⚫ XSS — `includes/class-start.php:580` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-start.php
+++ b/includes/class-start.php
@@ -580 +580 @@
+                // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
                 <form id="dmm_form" action="<?php echo esc_attr($_SERVER['REQUEST_URI']); ?>"
```

### ⚫ XSS — `includes/class-start.php:623` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-start.php
+++ b/includes/class-start.php
@@ -623 +623 @@
+                                   // FIX: esc_html( $_POST["dmm_name"] )   /* or esc_attr / wp_kses_post depending on context */
                                    value="<?php echo(isset($_POST["dmm_name"]) ? esc_attr($_POST["dmm_name"]) : ''); ?>"
```

### ⚫ XSS — `includes/class-start.php:640` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-start.php
+++ b/includes/class-start.php
@@ -640 +640 @@
+                                   // FIX: esc_html( $_POST["dmm_company"] )   /* or esc_attr / wp_kses_post depending on context */
                                    value="<?php echo(isset($_POST["dmm_company"]) ? esc_attr($_POST["dmm_company"]) :
```

### ⚫ XSS — `includes/class-start.php:658` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-start.php
+++ b/includes/class-start.php
@@ -658 +658 @@
+                                   // FIX: esc_html( $_POST["dmm_email"] )   /* or esc_attr / wp_kses_post depending on context */
                                    value="<?php echo(isset($_POST["dmm_email"]) ? esc_attr($_POST["dmm_email"]) :
```

### ⚫ XSS — `includes/class-start.php:676` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-start.php
+++ b/includes/class-start.php
@@ -676 +676 @@
+                                   // FIX: esc_html( $_POST["dmm_phone"] )   /* or esc_attr / wp_kses_post depending on context */
                                    value="<?php echo(isset($_POST["dmm_phone"]) ? esc_attr($_POST["dmm_phone"]) :
```

### ⚫ XSS — `includes/class-start.php:693` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-start.php
+++ b/includes/class-start.php
@@ -693 +693 @@
+                                   // FIX: esc_html( $_POST["dmm_address"] )   /* or esc_attr / wp_kses_post depending on context */
                                    value="<?php echo(isset($_POST["dmm_address"]) ? esc_attr($_POST["dmm_address"]) :
```

### ⚫ XSS — `includes/class-start.php:707` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-start.php
+++ b/includes/class-start.php
@@ -707 +707 @@
+                                   // FIX: esc_html( $_POST["dmm_zipcode"] )   /* or esc_attr / wp_kses_post depending on context */
                                    value="<?php echo(isset($_POST["dmm_zipcode"]) ? esc_attr($_POST["dmm_zipcode"]) :
```

### ⚫ XSS — `includes/class-start.php:721` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-start.php
+++ b/includes/class-start.php
@@ -721 +721 @@
+                                   // FIX: esc_html( $_POST["dmm_city"] )   /* or esc_attr / wp_kses_post depending on context */
                                    value="<?php echo(isset($_POST["dmm_city"]) ? esc_attr($_POST["dmm_city"]) : ''); ?>"
```

### ⚫ XSS — `includes/class-start.php:734` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-start.php
+++ b/includes/class-start.php
@@ -734 +734 @@
+                                   // FIX: esc_html( $_POST["dmm_country"] )   /* or esc_attr / wp_kses_post depending on context */
                                    value="<?php echo(isset($_POST["dmm_country"]) ? esc_attr($_POST["dmm_country"]) :
```

---

```
======================================
Round Summary

Target:          doneren-met-mollie
Version:         2.11.0
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      7  FalsePositives(x-verified): 27
Root Cause:      <td class="column-b"><?php echo dmm_get_currency_symbol($donation->dm_currency) 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
